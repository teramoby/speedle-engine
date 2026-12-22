//! Linearizable first read followed by historical reads at exactly that revision.
use crate::{decode, missing, serialization, store::Db, unavailable, EtcdStore, TIMEOUT};
use etcd_client::{GetOptions, KeyValue};
use speedle_api::{
    pms::{PolicyAndRolePolicyCount, PolicyStore, Service},
    Result,
};
use std::collections::BTreeMap;

const PAGE: i64 = 1000;

/// All our ranges are namespaces ending in ASCII '/'.
pub(crate) fn end(prefix: &str) -> String {
    format!(
        "{}0",
        prefix.strip_suffix('/').expect("namespace separator")
    )
}

impl Db {
    pub(crate) async fn scan(
        &self,
        prefix: &str,
        revision: i64,
        opts: GetOptions,
        mut visit: impl FnMut(&KeyValue) -> Result<()>,
    ) -> Result<i64> {
        let mut start = prefix.as_bytes().to_vec();
        let mut rev = revision;
        let opts = opts.with_range(end(prefix)).with_limit(PAGE);
        loop {
            let page = self.get(start, opts.clone().with_revision(rev)).await?;
            if rev == 0 {
                rev = page
                    .header()
                    .ok_or_else(|| unavailable("missing etcd revision"))?
                    .revision();
            }
            for kv in page.kvs() {
                visit(kv)?;
            }
            if !page.more() {
                return Ok(rev);
            }
            // Incrementing the final byte would skip e.g. "ab" following "a".
            start = page
                .kvs()
                .last()
                .ok_or_else(|| unavailable("empty etcd continuation page"))?
                .key()
                .to_vec();
            start.push(0);
        }
    }

    pub(crate) async fn counts(&self) -> Result<(BTreeMap<String, PolicyAndRolePolicyCount>, i64)> {
        let mut counts = BTreeMap::new();
        let prefix = self.services();
        let rev = self
            .scan(&prefix, 0, GetOptions::new().with_keys_only(), |kv| {
                if let Some((name, part)) = split_service(kv, &prefix)? {
                    if part.is_empty() {
                        counts.insert(name.to_owned(), PolicyAndRolePolicyCount::default());
                    } else if let Some(c) = counts.get_mut(name) {
                        if part.starts_with("policies/") {
                            c.policy_count += 1;
                        }
                        if part.starts_with("role_policies/") {
                            c.role_policy_count += 1;
                        }
                    }
                }
                Ok(())
            })
            .await?;
        Ok((counts, rev))
    }

    pub(crate) async fn read_services(
        &self,
        prefix: &str,
        rev: i64,
    ) -> Result<(Vec<Service>, i64)> {
        let base = self.services();
        let mut services = BTreeMap::new();
        let rev = self
            .scan(prefix, rev, GetOptions::new(), |kv| {
                let Some((name, part)) = split_service(kv, &base)? else {
                    return Ok(());
                };
                // Byte ordering puts the commit marker before all its child keys.
                if part.is_empty() {
                    services.insert(
                        name.to_owned(),
                        Service {
                            name: name.into(),
                            ..Default::default()
                        },
                    );
                } else if let Some(service) = services.get_mut(name) {
                    if part == "type" {
                        service.service_type = kv.value_str().map_err(serialization)?.into();
                    } else if part.starts_with("policies/") {
                        service.policies.push(decode(kv)?);
                    } else if part.starts_with("role_policies/") {
                        service.role_policies.push(decode(kv)?);
                    }
                }
                Ok(())
            })
            .await?;
        Ok((services.into_values().collect(), rev))
    }

    async fn snapshot_inner(&self) -> Result<(PolicyStore, i64)> {
        let (services, rev) = self.read_services(&self.services(), 0).await?;
        let mut functions = Vec::new();
        self.scan(&self.functions(), rev, GetOptions::new(), |kv| {
            functions.push(decode(kv)?);
            Ok(())
        })
        .await?;
        Ok((
            PolicyStore {
                services,
                functions,
            },
            rev,
        ))
    }

    pub(crate) async fn snapshot(&self) -> Result<(PolicyStore, i64)> {
        tokio::time::timeout(TIMEOUT, self.snapshot_inner())
            .await
            .map_err(|_| unavailable("etcd snapshot timed out"))?
    }

    pub(crate) async fn service_at(&self, name: &str, rev: i64, full: bool) -> Result<Service> {
        let key = self.marker(name)?;
        if full {
            return self
                .read_services(&key, rev)
                .await?
                .0
                .pop()
                .ok_or_else(|| missing("service", name));
        }
        let marker = self
            .get(
                key.clone(),
                GetOptions::new().with_revision(rev).with_keys_only(),
            )
            .await?;
        if marker.kvs().is_empty() {
            return Err(missing("service", name));
        }
        let rev = if rev == 0 {
            marker
                .header()
                .ok_or_else(|| unavailable("missing revision"))?
                .revision()
        } else {
            rev
        };
        let response = self
            .get(format!("{key}type"), GetOptions::new().with_revision(rev))
            .await?;
        let service_type = response
            .kvs()
            .first()
            .map(KeyValue::value_str)
            .transpose()
            .map_err(serialization)?
            .unwrap_or_default()
            .into();
        Ok(Service {
            name: name.into(),
            service_type,
            ..Default::default()
        })
    }
}

fn split_service<'a>(kv: &'a KeyValue, base: &str) -> Result<Option<(&'a str, &'a str)>> {
    Ok(kv
        .key_str()
        .map_err(serialization)?
        .strip_prefix(base)
        .and_then(|key| key.split_once('/'))
        .filter(|(name, _)| !name.is_empty()))
}

impl EtcdStore {
    pub async fn read_snapshot(&self) -> Result<PolicyStore> {
        Ok(self.db()?.snapshot().await?.0)
    }

    pub async fn get_service_itself(&self, name: &str) -> Result<Service> {
        self.db()?.service_at(name, 0, false).await
    }

    /// Inclusive start, negative amount means all. The cursor names the first omitted service.
    pub async fn get_services(
        &self,
        start: &str,
        amount: i64,
        retrieve_policies: bool,
    ) -> Result<(Vec<Service>, String)> {
        let db = self.db()?;
        let (counts, rev) = db.counts().await?;
        let mut page = vec![];
        for name in counts.into_keys().filter(|n| n.as_str() >= start) {
            if page.len() as i64 == amount {
                return Ok((page, name));
            }
            page.push(db.service_at(&name, rev, retrieve_policies).await?);
        }
        Ok((page, String::new()))
    }
}
