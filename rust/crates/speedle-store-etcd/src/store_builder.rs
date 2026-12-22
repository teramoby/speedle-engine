use crate::{EtcdConfig, EtcdStore, STORE_TYPE};
use async_trait::async_trait;
use serde_json::Value;
use speedle_api::{pms::PolicyStoreManager, Result};
use speedle_runtime::store_registry::{StoreBuilder, StoreParam, StoreRegistry, STORE_PARAMS};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

#[derive(Default, Clone, Copy, Debug)]
pub struct EtcdStoreBuilder;

impl EtcdStoreBuilder {
    pub const fn new() -> Self {
        Self
    }

    pub async fn build(&self, props: &BTreeMap<String, Value>) -> Result<EtcdStore> {
        EtcdStore::connect(EtcdConfig::from_props(props)?).await
    }
}

pub(crate) fn params() -> &'static [StoreParam] {
    static PARAMS: OnceLock<Vec<StoreParam>> = OnceLock::new();
    PARAMS.get_or_init(|| {
        STORE_PARAMS
            .iter()
            .copied()
            .filter(|p| p.flag.starts_with("etcdstore-"))
            .collect()
    })
}

#[async_trait]
impl StoreBuilder for EtcdStoreBuilder {
    fn get_store_params(&self) -> &[StoreParam] {
        params()
    }

    async fn new_store(
        &self,
        props: &BTreeMap<String, Value>,
    ) -> Result<Arc<dyn PolicyStoreManager>> {
        Ok(Arc::new(self.build(props).await?))
    }
}

pub fn register(registry: &mut StoreRegistry) -> Result<()> {
    registry.register(STORE_TYPE, Arc::new(EtcdStoreBuilder))
}
