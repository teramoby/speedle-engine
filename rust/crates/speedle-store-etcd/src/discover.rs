use crate::{
    decode, encode, missing,
    store::{absent, segment, Db},
    unavailable, EtcdStore, DEFAULT_KEY_PREFIX,
};
use async_trait::async_trait;
use etcd_client::{
    Compare, CompareOp, DeleteOptions, GetOptions, SortOrder, SortTarget, Txn, TxnOp, TxnOpResponse,
};
use speedle_api::{
    ads::RequestContext,
    discover::{
        generate_policies_from_discover_requests, DiscoverPolicyGenerator, DiscoverRequestManager,
        DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST, DEFAULT_MAX_DISCOVER_REQUEST_NUM,
    },
    pms::Service,
    Result,
};
use std::collections::BTreeMap;

impl Db {
    fn discover_prefix(&self, name: &str) -> Result<String> {
        let base = if self.prefix == DEFAULT_KEY_PREFIX {
            "/"
        } else {
            &self.prefix
        };
        let mut path = format!("{base}isAllowedRequests/");
        if !name.is_empty() {
            path.push_str(segment(name)?);
            path.push('/');
        }
        Ok(path)
    }

    async fn prune(&self, prefix: &str, rev: i64) -> Result<()> {
        // Pin the selection to the insertion revision. Concurrent pruners
        // should select the same keys and must never delete a replacement.
        let opts = GetOptions::new()
            .with_prefix()
            .with_revision(rev)
            .with_keys_only()
            .with_sort(SortTarget::Create, SortOrder::Ascend)
            .with_limit(DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST);
        let page = self.get(prefix, opts).await?;
        let mut deletes = vec![];
        let mut checks = vec![];
        for kv in page.kvs() {
            checks.push(Compare::create_revision(kv.key(), CompareOp::Less, rev + 1));
            deletes.push(TxnOp::delete(kv.key(), None));
        }
        self.txn(Txn::new().when(checks).and_then(deletes)).await?;
        Ok(())
    }
}

impl EtcdStore {
    /// Count at insertion, before pruning.
    pub async fn put_request(&self, request: &RequestContext) -> Result<i64> {
        let db = self.db()?;
        let prefix = db.discover_prefix("")?;
        let name = segment(&request.service_name)?;
        let value = encode(request)?;
        for _ in 0..16 {
            let ts = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S%.9f +0000 UTC");
            let key = format!("{prefix}{name}/{ts}");
            let resp = db
                .txn(Txn::new().when([absent(&key)]).and_then([
                    TxnOp::put(key, value.clone(), None),
                    TxnOp::get(
                        &prefix[..],
                        Some(GetOptions::new().with_prefix().with_count_only()),
                    ),
                ]))
                .await?;
            if !resp.succeeded() {
                continue;
            }
            let Some(TxnOpResponse::Get(count)) = resp.op_responses().pop() else {
                return Err(unavailable("missing discover count"));
            };
            if count.count() >= DEFAULT_MAX_DISCOVER_REQUEST_NUM {
                db.prune(
                    &prefix,
                    resp.header()
                        .ok_or_else(|| unavailable("missing revision"))?
                        .revision(),
                )
                .await?;
            }
            return Ok(count.count());
        }
        Err(unavailable(
            "could not allocate a unique discover timestamp",
        ))
    }
}

#[async_trait]
impl DiscoverRequestManager for EtcdStore {
    async fn save_discover_request(&self, request: &RequestContext) -> Result<()> {
        self.put_request(request).await.map(|_| ())
    }
    async fn get_last_discover_request(&self, name: &str) -> Result<(Option<RequestContext>, i64)> {
        let db = self.db()?;
        let resp = db
            .get(
                db.discover_prefix(name)?,
                GetOptions::new()
                    .with_prefix()
                    .with_limit(1)
                    .with_sort(SortTarget::Create, SortOrder::Descend),
            )
            .await?;
        let kv = resp
            .kvs()
            .first()
            .ok_or_else(|| missing("discover request for service", name))?;
        Ok((
            Some(decode(kv)?),
            resp.header()
                .ok_or_else(|| unavailable("missing revision"))?
                .revision(),
        ))
    }

    async fn get_discover_requests_since_revision(
        &self,
        name: &str,
        revision: i64,
    ) -> Result<(Vec<RequestContext>, i64)> {
        let db = self.db()?;
        let mut rows = vec![];
        // Page by key so a batch with equal creation revisions cannot be split and lost.
        let opts = GetOptions::new().with_min_create_revision(revision.saturating_add(1).max(0));
        let rev = db
            .scan(&db.discover_prefix(name)?, 0, opts, |kv| {
                if kv.create_revision() > revision {
                    rows.push((kv.create_revision(), decode::<RequestContext>(kv)?));
                }
                Ok(())
            })
            .await?;
        rows.sort_by_key(|(rev, _)| *rev);
        Ok((rows.into_iter().map(|(_, r)| r).collect(), rev))
    }

    async fn get_discover_requests(&self, name: &str) -> Result<(Vec<RequestContext>, i64)> {
        self.get_discover_requests_since_revision(name, 0).await
    }
    async fn reset_discover_requests(&self, name: &str) -> Result<()> {
        let db = self.db()?;
        db.txn(Txn::new().and_then([TxnOp::delete(
            db.discover_prefix(name)?,
            Some(DeleteOptions::new().with_prefix()),
        )]))
        .await?;
        Ok(())
    }
}

#[async_trait]
impl DiscoverPolicyGenerator for EtcdStore {
    async fn generate_policies(
        &self,
        name: &str,
        kind: &str,
        principal: &str,
        idd: &str,
    ) -> Result<(BTreeMap<String, Service>, i64)> {
        let (requests, rev) = self.get_discover_requests(name).await?;
        Ok((
            generate_policies_from_discover_requests(&requests, kind, principal, idd)?,
            rev,
        ))
    }
}
