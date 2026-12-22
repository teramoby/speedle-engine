//! Backend registration is explicit. Binaries supply the actual store builders.
use crate::{cfg::StoreConfig, config_error};
use async_trait::async_trait;
use serde_json::Value;
use speedle_api::{
    pms::{PolicyStore, PolicyStoreManager},
    ErrorCode, Result, SpeedleError,
};
use std::{collections::BTreeMap, fs::File, io::BufReader, path::Path, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreParam {
    pub flag: &'static str,
    pub key: &'static str,
    pub default: &'static str,
    pub boolean: bool,
}

const fn param(flag: &'static str, key: &'static str, default: &'static str) -> StoreParam {
    StoreParam {
        flag,
        key,
        default,
        boolean: false,
    }
}

pub const STORE_PARAMS: &[StoreParam] = &[
    param(
        "filestore-loc",
        "FileLocation",
        "/tmp/speedle-test-file-store.json",
    ),
    StoreParam {
        boolean: true,
        ..param("etcdstore-isembedded", "IsEmbeddedEtcd", "false")
    },
    param("etcdstore-embeddedDataDir", "EmbeddedEtcdDataDir", ""),
    param("etcdstore-endpoint", "EtcdEndpoint", "localhost:2379"),
    param("etcdstore-keyprefix", "EtcdKeyPrefix", "/speedle_ps/"),
    param("etcdstore-tls-cert", "EtcdTLSCertFile", ""),
    param("etcdstore-tls-key", "EtcdTLSKeyFile", ""),
    param("etcdstore-tls-ca", "EtcdTLSTrustedCAFile", ""),
    param("etcdstore-tls-allowedCN", "EtcdTLSAllowedCN", ""),
    param("etcdstore-tls-serverName", "EtcdTLSServerName", ""),
    param("etcdstore-tls-crlFile", "EtcdTLSCRLFile", ""),
    StoreParam {
        boolean: true,
        ..param(
            "etcdstore-tls-insecureSkipVerify",
            "EtcdTLSInsecureSkipVerify",
            "false",
        )
    },
    param("mongostore_uri", "MongoURI", "mongodb://localhost:27017"),
    param("mongostore_database", "MongoDatabase", "speedleplus"),
    param("mysqlstore-dsn", "MySQLDSN", ""),
    param("mysqlstore-init-schema", "MySQLInitSchema", "true"),
    param("mysqlstore-poll-interval", "MySQLPollInterval", "1s"),
    param("mysqlstore-query-timeout", "MySQLQueryTimeout", "10s"),
];

pub fn get_all_store_params() -> BTreeMap<&'static str, &'static str> {
    STORE_PARAMS.iter().map(|p| (p.flag, p.key)).collect()
}

#[async_trait]
pub trait StoreBuilder: Send + Sync {
    fn get_store_params(&self) -> &[StoreParam];
    async fn new_store(
        &self,
        props: &BTreeMap<String, Value>,
    ) -> Result<Arc<dyn PolicyStoreManager>>;
}

#[derive(Default, Clone)]
pub struct StoreRegistry {
    builders: BTreeMap<String, Arc<dyn StoreBuilder>>,
}

impl StoreRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(
        &mut self,
        name: impl Into<String>,
        builder: Arc<dyn StoreBuilder>,
    ) -> Result<()> {
        let name = name.into();
        if self.builders.contains_key(&name) {
            return Err(config_error(format!(
                "Register called twice for storeBuilder {name}"
            )));
        }
        self.builders.insert(name, builder);
        Ok(())
    }
    pub fn store_builders(&self) -> Vec<&str> {
        self.builders.keys().map(String::as_str).collect()
    }
    pub fn params(&self) -> Vec<StoreParam> {
        self.builders
            .values()
            .flat_map(|b| b.get_store_params())
            .copied()
            .collect()
    }
    pub fn get_all_store_params(&self) -> BTreeMap<&'static str, &'static str> {
        self.params().iter().map(|p| (p.flag, p.key)).collect()
    }
    pub async fn new_store(&self, cfg: &StoreConfig) -> Result<Arc<dyn PolicyStoreManager>> {
        let name = &cfg.store_type;
        let builder=self.builders.get(name).ok_or_else(||if name=="policy-source" {
            config_error("store type \"policy-source\" was removed in v1.8.0; configure a supported policy store")
        }else{config_error(format!("unknown store type {name:?} (forgotten import?)"))})?;
        builder.new_store(&cfg.store_props).await
    }
}

pub fn read_file_policy_store(path: impl AsRef<Path>) -> Result<PolicyStore> {
    let path = path.as_ref();
    let f = File::open(path).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::StoreError,
            format!("unable to open file {path:?}"),
        )
    })?;
    serde_json::from_reader(BufReader::new(f)).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::SerializationError,
            "unable to decode policy store",
        )
    })
}
