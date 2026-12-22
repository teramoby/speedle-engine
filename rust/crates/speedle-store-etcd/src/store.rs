use crate::{
    config_error, decode, duplicate, embedded::Embedded, encode, invalid, missing, rpc,
    serialization, snapshot::end, tls, unavailable, EtcdConfig, STORE_TYPE, TIMEOUT,
};
use async_trait::async_trait;
use etcd_client::{
    Client, Compare, CompareOp, ConnectOptions, DeleteOptions, GetOptions, GetResponse, Txn, TxnOp,
    TxnOpResponse, TxnResponse,
};
use parking_lot::Mutex;
use serde::{de::DeserializeOwned, Serialize};
use speedle_api::{
    discover::DiscoverRequestManager,
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, PolicyStoreWatcher, RolePolicy, RolePolicyManager, Service,
        ServiceManager, StoreHealthChecker, StoreManager,
    },
    suid::Suid,
    Result,
};
use std::collections::{BTreeMap, HashSet};
use tokio::task::JoinSet;

#[derive(Clone)]
pub(crate) struct Db {
    pub(crate) client: Client,
    pub(crate) prefix: String,
}

struct Resources {
    db: Db,
    transport: JoinSet<()>,
    embedded: Option<Embedded>,
}

/// Share via Arc. Dropping the last owner cancels subscriptions and owned subprocesses.
pub struct EtcdStore {
    resources: Mutex<Option<Resources>>,
    pub(crate) watchers: tokio::sync::Mutex<JoinSet<()>>,
}

impl std::fmt::Debug for EtcdStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtcdStore")
            .field("closed", &self.resources.lock().is_none())
            .finish_non_exhaustive()
    }
}

impl EtcdStore {
    pub async fn connect(cfg: EtcdConfig) -> Result<Self> {
        let (mut endpoints, secure) = cfg.endpoints()?;
        let mut transport = JoinSet::new();
        let mut embedded = if cfg.is_embedded {
            if secure || endpoints.len() != 1 {
                return Err(config_error(
                    "embedded etcd needs one plaintext loopback endpoint",
                ));
            }
            Some(Embedded::start(&cfg.embedded_data_dir, &mut endpoints[0]).await?)
        } else {
            None
        };
        let opts = ConnectOptions::new().with_connect_timeout(TIMEOUT);
        let client = if secure {
            tls::connect(&cfg, endpoints, opts, &mut transport).await?
        } else {
            Client::connect(endpoints, Some(opts))
                .await
                .map_err(|e| config_error(format!("invalid etcd connection: {e}")))?
        };
        let prefix = if cfg.key_prefix.is_empty() {
            crate::DEFAULT_KEY_PREFIX.into()
        } else {
            format!("{}/", cfg.key_prefix.trim_end_matches('/'))
        };
        let db = Db { client, prefix };
        if let Some(server) = &mut embedded {
            server.wait_ready(&db).await?;
        }
        Ok(Self {
            resources: Mutex::new(Some(Resources {
                db,
                transport,
                embedded,
            })),
            watchers: Default::default(),
        })
    }

    pub(crate) fn db(&self) -> Result<Db> {
        self.resources
            .lock()
            .as_ref()
            .map(|r| r.db.clone())
            .ok_or_else(|| unavailable("etcd store closed"))
    }

    pub async fn close(&self) -> Result<()> {
        let resources = self.resources.lock().take();
        self.stop_watch().await;
        if let Some(mut resources) = resources {
            resources.transport.shutdown().await;
            if let Some(mut server) = resources.embedded.take() {
                server.stop_forwarding().await;
                // Reaping the subprocess and removing a large data directory
                // are synchronous even on Tokio's single-threaded runtime.
                tokio::task::spawn_blocking(move || drop(server))
                    .await
                    .map_err(|_| unavailable("failed to stop embedded etcd"))?;
            }
        }
        Ok(())
    }
}

pub(crate) fn segment(s: &str) -> Result<&str> {
    if s.is_empty() || s.contains(['/', '\0']) {
        Err(invalid("invalid etcd key component"))
    } else {
        Ok(s)
    }
}

pub(crate) fn absent(key: &str) -> Compare {
    Compare::version(key, CompareOp::Equal, 0)
}
fn exists(key: &str) -> Compare {
    Compare::version(key, CompareOp::Greater, 0)
}
fn delete_tree(key: &str) -> TxnOp {
    TxnOp::delete(key, Some(DeleteOptions::new().with_prefix()))
}

impl Db {
    pub(crate) fn services(&self) -> String {
        format!("{}services/", self.prefix)
    }
    pub(crate) fn functions(&self) -> String {
        format!("{}functions/", self.prefix)
    }
    pub(crate) fn marker(&self, name: &str) -> Result<String> {
        Ok(format!("{}{}/", self.services(), segment(name)?))
    }
    pub(crate) async fn get(
        &self,
        key: impl Into<Vec<u8>>,
        opts: GetOptions,
    ) -> Result<GetResponse> {
        rpc(self
            .client
            .kv_client()
            .max_decoding_message_size(64 * 1024 * 1024)
            .get(key, Some(opts)))
        .await
    }
    pub(crate) async fn txn(&self, txn: Txn) -> Result<TxnResponse> {
        rpc(self.client.kv_client().txn(txn)).await
    }
    async fn count(&self, prefix: &str) -> Result<i64> {
        Ok(self
            .get(prefix, GetOptions::new().with_prefix().with_count_only())
            .await?
            .count())
    }
    async fn one<T: DeserializeOwned>(&self, key: &str, kind: &str, name: &str) -> Result<T> {
        let resp = self.get(key, GetOptions::new()).await?;
        decode(resp.kvs().first().ok_or_else(|| missing(kind, name))?)
    }

    async fn delete(&self, key: &str, kind: &str, name: &str, tree: bool) -> Result<()> {
        let op = if tree {
            delete_tree(key)
        } else {
            TxnOp::delete(key, None)
        };
        if !self
            .txn(Txn::new().when([exists(key)]).and_then([op]))
            .await?
            .succeeded()
        {
            return Err(missing(kind, name));
        }
        Ok(())
    }

    fn function_put(&self, f: &Function) -> Result<(String, TxnOp)> {
        if f.func_url.is_empty() {
            return Err(invalid("function name and funcURL are required"));
        }
        f.validate_type_declarations()?;
        let key = format!("{}{}", self.functions(), segment(&f.name)?);
        Ok((key.clone(), TxnOp::put(key, encode(f)?, None)))
    }

    fn service_puts(&self, s: &Service, puts: &mut BTreeMap<String, Vec<u8>>) -> Result<String> {
        let marker = self.marker(&s.name)?;
        for policy in &s.policies {
            add_policy(puts, &marker, policy)?;
        }
        for policy in &s.role_policies {
            add_policy(puts, &marker, policy)?;
        }
        puts.insert(format!("{marker}type"), s.service_type.as_bytes().to_vec());
        if puts.insert(marker.clone(), vec![]).is_some() {
            return Err(duplicate(&s.name));
        }
        Ok(marker)
    }
}

// Keep one atomic commit for large services. etcd's default operation budget
// is 128 along each nested transaction path. A 32-way tree also preserves order.
fn grouped(mut ops: Vec<TxnOp>) -> Vec<TxnOp> {
    while ops.len() > 64 {
        let mut next = Vec::new();
        let mut iter = ops.into_iter();
        while iter.len() > 0 {
            next.push(TxnOp::txn(
                Txn::new().and_then(iter.by_ref().take(32).collect::<Vec<_>>()),
            ));
        }
        ops = next;
    }
    ops
}

fn ordered_puts(puts: BTreeMap<String, Vec<u8>>) -> Vec<TxnOp> {
    let (markers, mut children): (Vec<_>, Vec<_>) =
        puts.into_iter().partition(|(k, _)| k.ends_with('/'));
    children.extend(markers);
    children
        .into_iter()
        .map(|(k, v)| TxnOp::put(k, v, None))
        .collect()
}

#[async_trait]
impl PolicyStoreManager for EtcdStore {
    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        Some(self)
    }
    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        Some(self)
    }
}

#[async_trait]
impl StoreManager for EtcdStore {
    fn store_type(&self) -> &str {
        STORE_TYPE
    }
    async fn read_policy_store(&self) -> Result<PolicyStore> {
        self.read_snapshot().await
    }

    async fn write_policy_store(&self, store: &PolicyStore) -> Result<()> {
        let db = self.db()?;
        let mut puts = BTreeMap::new();
        for s in &store.services {
            db.service_puts(s, &mut puts)?;
        }
        // Go replaces services and creates the supplied functions. Unmentioned
        // functions survive and a duplicate function must not be overwritten.
        let mut functions = HashSet::new();
        let mut checks = vec![];
        let mut ops = vec![];
        for f in &store.functions {
            let (key, put) = db.function_put(f)?;
            if !functions.insert(key.clone()) {
                return Err(duplicate(&key));
            }

            ops.push(put);
        }
        // etcd forbids overlapping range-deletes and puts in a transaction.
        // Delete only stale keys and reject concurrent additions/modifications.
        let prefix = db.services();
        let rev = db
            .scan(&prefix, 0, GetOptions::new().with_keys_only(), |kv| {
                let key = kv.key_str().map_err(serialization)?;
                if !puts.contains_key(key) {
                    ops.push(TxnOp::delete(key, None));
                }
                Ok(())
            })
            .await?;
        checks.push(Compare::mod_revision(prefix, CompareOp::Less, rev + 1).with_prefix());
        if !functions.is_empty() {
            let prefix = db.functions();
            db.scan(&prefix, rev, GetOptions::new().with_keys_only(), |kv| {
                let key = kv.key_str().map_err(serialization)?;
                if functions.contains(key) {
                    return Err(duplicate(key));
                }
                Ok(())
            })
            .await?;
            checks.push(Compare::mod_revision(prefix, CompareOp::Less, rev + 1).with_prefix());
        }
        ops.extend(ordered_puts(puts));
        if !db
            .txn(Txn::new().when(checks).and_then(grouped(ops)))
            .await?
            .succeeded()
        {
            return Err(unavailable("concurrent etcd policy store update"));
        }
        Ok(())
    }
}

#[async_trait]
impl ServiceManager for EtcdStore {
    async fn create_service(&self, s: &Service) -> Result<()> {
        let db = self.db()?;
        let mut puts = BTreeMap::new();
        let marker = db.service_puts(s, &mut puts)?;
        if !db
            .txn(
                Txn::new()
                    .when([absent(&marker).with_prefix()])
                    .and_then(grouped(ordered_puts(puts))),
            )
            .await?
            .succeeded()
        {
            return Err(duplicate(&s.name));
        }
        Ok(())
    }
    async fn delete_service(&self, name: &str) -> Result<()> {
        let db = self.db()?;
        db.delete(&db.marker(name)?, "service", name, true).await
    }
    async fn delete_services(&self) -> Result<()> {
        let db = self.db()?;
        db.txn(Txn::new().and_then([delete_tree(&db.services())]))
            .await?;
        Ok(())
    }
    async fn get_service(&self, name: &str) -> Result<Service> {
        self.db()?.service_at(name, 0, true).await
    }
    async fn list_all_services(&self) -> Result<Vec<Service>> {
        let db = self.db()?;
        Ok(db.read_services(&db.services(), 0).await?.0)
    }
    async fn get_service_count(&self) -> Result<i64> {
        Ok(self.db()?.counts().await?.0.len() as i64)
    }
    async fn get_service_names(&self) -> Result<Vec<String>> {
        Ok(self.db()?.counts().await?.0.into_keys().collect())
    }
    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>> {
        Ok(self.db()?.counts().await?.0)
    }
}

fn filter_name(filter: &str) -> impl Fn(&str) -> bool + '_ {
    let mut words = filter.split(' ');
    let op = if words.next() == Some("name") {
        words.next()
    } else {
        None
    };
    let target = words.next().unwrap_or_default();
    move |name| match op {
        Some("eq") => name == target,
        Some("co") => name.contains(target),
        Some("sw") => name.starts_with(target),
        Some("pr") => !name.is_empty(),
        Some("gt") => name > target,
        Some("ge") => name >= target,
        Some("lt") => name < target,
        Some("le") => name <= target,
        _ => true,
    }
}

#[async_trait]
impl FunctionManager for EtcdStore {
    async fn create_function(&self, f: &Function) -> Result<Function> {
        let db = self.db()?;
        let (key, put) = db.function_put(f)?;
        if !db
            .txn(Txn::new().when([absent(&key)]).and_then([put]))
            .await?
            .succeeded()
        {
            return Err(duplicate(&f.name));
        }
        Ok(f.clone())
    }
    async fn delete_function(&self, name: &str) -> Result<()> {
        let db = self.db()?;
        db.delete(
            &format!("{}{}", db.functions(), segment(name)?),
            "function",
            name,
            false,
        )
        .await
    }
    async fn delete_functions(&self) -> Result<()> {
        let db = self.db()?;
        db.txn(Txn::new().and_then([delete_tree(&db.functions())]))
            .await?;
        Ok(())
    }
    async fn get_function(&self, name: &str) -> Result<Function> {
        let db = self.db()?;
        db.one(
            &format!("{}{}", db.functions(), segment(name)?),
            "function",
            name,
        )
        .await
    }
    async fn list_all_functions(&self, filter: &str) -> Result<Vec<Function>> {
        let db = self.db()?;
        let mut items = vec![];
        let accept = filter_name(filter);
        db.scan(&db.functions(), 0, GetOptions::new(), |kv| {
            let f: Function = decode(kv)?;
            if accept(&f.name) {
                items.push(f)
            }
            Ok(())
        })
        .await?;
        Ok(items)
    }
    async fn get_function_count(&self) -> Result<i64> {
        let db = self.db()?;
        db.count(&db.functions()).await
    }
}

trait Rule: Clone + Serialize + DeserializeOwned {
    const DIR: &'static str;
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    fn assign_id(&mut self);
    fn count(c: &PolicyAndRolePolicyCount) -> i64;
    fn prepared(&self) -> Result<Self> {
        let mut rule = self.clone();
        if rule.id().is_empty() {
            rule.assign_id();
        }
        segment(rule.id())?;
        Ok(rule)
    }
}

impl Rule for Policy {
    const DIR: &'static str = "policies/";
    fn id(&self) -> &str {
        &self.id
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn assign_id(&mut self) {
        self.id = Suid::new().to_string();
    }
    fn count(c: &PolicyAndRolePolicyCount) -> i64 {
        c.policy_count
    }
}
impl Rule for RolePolicy {
    const DIR: &'static str = "role_policies/";
    fn id(&self) -> &str {
        &self.id
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn assign_id(&mut self) {
        self.id = Suid::new().to_string();
    }
    fn count(c: &PolicyAndRolePolicyCount) -> i64 {
        c.role_policy_count
    }
}

fn add_policy<T: Rule>(puts: &mut BTreeMap<String, Vec<u8>>, marker: &str, rule: &T) -> Result<()> {
    let rule = rule.prepared()?;
    let key = format!("{marker}{}{}", T::DIR, rule.id());
    if puts.insert(key, encode(&rule)?).is_some() {
        return Err(duplicate(rule.id()));
    }
    Ok(())
}

impl Db {
    async fn create_rule<T: Rule>(&self, name: &str, rule: &T) -> Result<T> {
        let rule = rule.prepared()?;
        let marker = self.marker(name)?;
        let key = format!("{marker}{}{}", T::DIR, rule.id());
        let resp = self
            .txn(
                Txn::new()
                    .when([exists(&marker), absent(&key)])
                    .and_then([
                        TxnOp::put(key, encode(&rule)?, None),
                        TxnOp::put(&marker[..], "", None),
                    ])
                    .or_else([TxnOp::get(
                        marker,
                        Some(GetOptions::new().with_count_only()),
                    )]),
            )
            .await?;
        if !resp.succeeded() {
            if matches!(resp.op_responses().first(),Some(TxnOpResponse::Get(r)) if r.count()==0) {
                return Err(missing("service", name));
            }
            return Err(duplicate(rule.id()));
        }
        Ok(rule)
    }

    async fn delete_rules<T: Rule>(&self, name: &str, id: Option<&str>) -> Result<()> {
        let marker = self.marker(name)?;
        let prefix = format!("{marker}{}", T::DIR);
        let mut checks = vec![exists(&marker)];
        let delete = if let Some(id) = id {
            let key = format!("{prefix}{}", segment(id)?);
            checks.push(exists(&key));
            TxnOp::delete(key, None)
        } else {
            delete_tree(&prefix)
        };
        if !self
            .txn(
                Txn::new()
                    .when(checks)
                    .and_then([delete, TxnOp::put(marker, "", None)]),
            )
            .await?
            .succeeded()
        {
            return Err(if let Some(id) = id {
                missing("policy", id)
            } else {
                missing("service", name)
            });
        }
        Ok(())
    }

    async fn get_rule<T: Rule>(&self, name: &str, id: &str) -> Result<T> {
        self.one(
            &format!("{}{}{}", self.marker(name)?, T::DIR, segment(id)?),
            "policy",
            id,
        )
        .await
    }

    async fn list_rules<T: Rule>(&self, name: &str, filter: &str) -> Result<Vec<T>> {
        let marker = self.marker(name)?;
        let response = self
            .get(marker.clone(), GetOptions::new().with_keys_only())
            .await?;
        if response.kvs().is_empty() {
            return Err(missing("service", name));
        }
        let rev = response
            .header()
            .ok_or_else(|| unavailable("missing revision"))?
            .revision();
        let accept = filter_name(filter);
        let mut rules = vec![];
        self.scan(
            &format!("{marker}{}", T::DIR),
            rev,
            GetOptions::new(),
            |kv| {
                let rule: T = decode(kv)?;
                if accept(rule.name()) {
                    rules.push(rule)
                }
                Ok(())
            },
        )
        .await?;
        Ok(rules)
    }

    async fn rule_count<T: Rule>(&self, name: &str) -> Result<i64> {
        if name.is_empty() {
            return Ok(self.counts().await?.0.values().map(T::count).sum());
        }
        self.count(&format!("{}{}", self.marker(name)?, T::DIR))
            .await
    }

    async fn page<T: Rule>(
        &self,
        name: &str,
        start: &str,
        amount: i64,
    ) -> Result<(Vec<T>, String)> {
        if amount <= 0 {
            return Err(invalid(format!("invalid amount {amount}")));
        }
        let prefix = format!("{}{}", self.marker(name)?, T::DIR);
        let mut cursor = format!("{prefix}{start}").into_bytes();
        let mut out = vec![];
        let mut rev = 0;
        loop {
            let remaining = amount - out.len() as i64;
            let opts = GetOptions::new()
                .with_range(end(&prefix))
                .with_revision(rev)
                .with_limit(remaining.min(999) + 1);
            let page = self.get(cursor, opts).await?;
            if rev == 0 {
                rev = page
                    .header()
                    .ok_or_else(|| unavailable("missing revision"))?
                    .revision();
            }
            for kv in page.kvs() {
                if out.len() as i64 == amount {
                    return Ok((
                        out,
                        kv.key_str().map_err(serialization)?[prefix.len()..].into(),
                    ));
                }
                out.push(decode(kv)?);
            }
            if !page.more() {
                return Ok((out, String::new()));
            }
            cursor = page
                .kvs()
                .last()
                .ok_or_else(|| unavailable("empty page"))?
                .key()
                .to_vec();
            cursor.push(0);
        }
    }
}

impl EtcdStore {
    pub async fn get_policies(
        &self,
        name: &str,
        start_id: &str,
        amount: i64,
    ) -> Result<(Vec<Policy>, String)> {
        self.db()?.page(name, start_id, amount).await
    }
    pub async fn get_role_policies(
        &self,
        name: &str,
        start_id: &str,
        amount: i64,
    ) -> Result<(Vec<RolePolicy>, String)> {
        self.db()?.page(name, start_id, amount).await
    }
}

#[async_trait]
impl PolicyManager for EtcdStore {
    async fn create_policy(&self, name: &str, p: &Policy) -> Result<Policy> {
        self.db()?.create_rule(name, p).await
    }
    async fn delete_policy(&self, name: &str, id: &str) -> Result<()> {
        self.db()?.delete_rules::<Policy>(name, Some(id)).await
    }
    async fn delete_policies(&self, name: &str) -> Result<()> {
        self.db()?.delete_rules::<Policy>(name, None).await
    }
    async fn get_policy(&self, name: &str, id: &str) -> Result<Policy> {
        self.db()?.get_rule(name, id).await
    }
    async fn list_all_policies(&self, name: &str, filter: &str) -> Result<Vec<Policy>> {
        self.db()?.list_rules(name, filter).await
    }
    async fn get_policy_count(&self, name: &str) -> Result<i64> {
        self.db()?.rule_count::<Policy>(name).await
    }
}

#[async_trait]
impl RolePolicyManager for EtcdStore {
    async fn create_role_policy(&self, name: &str, p: &RolePolicy) -> Result<RolePolicy> {
        self.db()?.create_rule(name, p).await
    }
    async fn delete_role_policy(&self, name: &str, id: &str) -> Result<()> {
        self.db()?.delete_rules::<RolePolicy>(name, Some(id)).await
    }
    async fn delete_role_policies(&self, name: &str) -> Result<()> {
        self.db()?.delete_rules::<RolePolicy>(name, None).await
    }
    async fn get_role_policy(&self, name: &str, id: &str) -> Result<RolePolicy> {
        self.db()?.get_rule(name, id).await
    }
    async fn list_all_role_policies(&self, name: &str, filter: &str) -> Result<Vec<RolePolicy>> {
        self.db()?.list_rules(name, filter).await
    }
    async fn get_role_policy_count(&self, name: &str) -> Result<i64> {
        self.db()?.rule_count::<RolePolicy>(name).await
    }
}
