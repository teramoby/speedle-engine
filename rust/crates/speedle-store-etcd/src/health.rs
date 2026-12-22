use crate::{store::Db, unavailable, EtcdStore};
use async_trait::async_trait;
use etcd_client::GetOptions;
use speedle_api::{pms::StoreHealthChecker, Result};
use std::time::Duration;

impl Db {
    pub(crate) async fn health(&self) -> Result<()> {
        let opts = GetOptions::new()
            .with_prefix()
            .with_keys_only()
            .with_limit(1);
        tokio::time::timeout(Duration::from_secs(1), self.get(&self.prefix[..], opts))
            .await
            .map_err(|_| unavailable("etcd policy store unavailable"))??;
        Ok(())
    }
}

#[async_trait]
impl StoreHealthChecker for EtcdStore {
    async fn check_health(&self) -> Result<()> {
        self.db()?.health().await
    }
}
