use crate::{dsn, error::config, MysqlStore};
use async_trait::async_trait;
use serde_json::Value;
use speedle_api::{pms::PolicyStoreManager, Result};
use speedle_runtime::{
    flags::parse_grace_period,
    store_registry::{StoreBuilder, StoreParam, StoreRegistry},
};
use sqlx::{mysql::MySqlPoolOptions, Executor, MySqlPool};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub const STORE_TYPE: &str = "mysql";
pub const DSN_KEY: &str = "MySQLDSN";
pub const INIT_SCHEMA_KEY: &str = "MySQLInitSchema";
pub const POLL_INTERVAL_KEY: &str = "MySQLPollInterval";
pub const QUERY_TIMEOUT_KEY: &str = "MySQLQueryTimeout";
pub const MAX_OPEN_CONNS_KEY: &str = "MySQLMaxOpenConns";
pub const MAX_IDLE_CONNS_KEY: &str = "MySQLMaxIdleConns";
pub const CONN_MAX_LIFETIME_KEY: &str = "MySQLConnMaxLifetime";

const fn param(flag: &'static str, key: &'static str, default: &'static str) -> StoreParam {
    // Keep init-schema raw until validation, just like the Go string flag.
    StoreParam {
        flag,
        key,
        default,
        boolean: false,
    }
}

pub const STORE_PARAMS: &[StoreParam] = &[
    param("mysqlstore-dsn", DSN_KEY, ""),
    param("mysqlstore-init-schema", INIT_SCHEMA_KEY, "true"),
    param("mysqlstore-poll-interval", POLL_INTERVAL_KEY, "1s"),
    param("mysqlstore-query-timeout", QUERY_TIMEOUT_KEY, "10s"),
    param("mysqlstore-max-open-conns", MAX_OPEN_CONNS_KEY, "10"),
    param("mysqlstore-max-idle-conns", MAX_IDLE_CONNS_KEY, "5"),
    param("mysqlstore-conn-max-lifetime", CONN_MAX_LIFETIME_KEY, "3m"),
];

#[derive(Debug, Default, Clone, Copy)]
pub struct MysqlStoreBuilder;

impl MysqlStoreBuilder {
    pub const fn new() -> Self {
        Self
    }

    /// Construct a concrete store for callers that need explicit shutdown.
    pub async fn build(&self, props: &BTreeMap<String, Value>) -> Result<MysqlStore> {
        MysqlStore::new(props).await
    }
}

pub fn register(registry: &mut StoreRegistry) -> Result<()> {
    registry.register(STORE_TYPE, Arc::new(MysqlStoreBuilder))
}

#[async_trait]
impl StoreBuilder for MysqlStoreBuilder {
    fn get_store_params(&self) -> &[StoreParam] {
        STORE_PARAMS
    }

    async fn new_store(
        &self,
        props: &BTreeMap<String, Value>,
    ) -> Result<Arc<dyn PolicyStoreManager>> {
        Ok(Arc::new(self.build(props).await?))
    }
}

type Props = BTreeMap<String, Value>;

fn duration(props: &Props, key: &str, fallback: u64) -> Result<Duration> {
    match props.get(key) {
        None => Ok(Duration::from_secs(fallback)),
        Some(v) => v
            .as_str()
            .and_then(|s| parse_grace_period(s).ok())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| config(format!("{key} must be a positive duration"))),
    }
}

fn count(props: &Props, key: &str, fallback: u32) -> Result<u32> {
    let n = match props.get(key) {
        None => Some(fallback),
        Some(Value::String(s)) => s.parse().ok(),
        Some(v) => v.as_u64().and_then(|n| n.try_into().ok()),
    };
    n.filter(|n| key == MAX_IDLE_CONNS_KEY || *n > 0)
        .ok_or_else(|| config(format!("invalid {key} connection count")))
}

impl MysqlStore {
    /// Open and verify one database using the runtime's merged store properties.
    pub async fn new(props: &BTreeMap<String, Value>) -> Result<Self> {
        let dsn = props
            .get(DSN_KEY)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| config("MySQLDSN is required"))?;
        let connection = dsn::parse(&Zeroizing::new(dsn.to_owned()))?;
        let poll = duration(props, POLL_INTERVAL_KEY, 1)?;
        let timeout = duration(props, QUERY_TIMEOUT_KEY, 10)?;
        let create = match props.get(INIT_SCHEMA_KEY) {
            None => Some(true),
            Some(Value::Bool(v)) => Some(*v),
            Some(v) => v.as_str().and_then(dsn::boolean),
        }
        .ok_or_else(|| config("MySQLInitSchema must be a boolean"))?;
        let open = count(props, MAX_OPEN_CONNS_KEY, 10)?;
        let idle = count(props, MAX_IDLE_CONNS_KEY, 5)?.min(open) as usize;
        let lifetime = duration(props, CONN_MAX_LIFETIME_KEY, 180)?;
        let mut pool_options = MySqlPoolOptions::new()
            .max_connections(open)
            .idle_timeout(None)
            .max_lifetime(lifetime)
            .acquire_timeout(connection.connect_timeout.unwrap_or(timeout).min(timeout));
        if connection.binary_collation {
            pool_options = pool_options.after_connect(|conn, _| {
                Box::pin(async move {
                    // SQLx logs hook failures, so keep driver text out of this error too.
                    conn.execute("SET NAMES utf8mb4 COLLATE utf8mb4_0900_bin")
                        .await
                        .map_err(|_| {
                            sqlx::Error::Protocol("MySQL collation setup failed".into())
                        })?;
                    Ok(())
                })
            });
        }
        // SQLx's min_connections is a floor. Retire excess connections on
        // return instead, using a weak handle to avoid retaining the pool.
        let pool = Arc::<MySqlPool>::new_cyclic(|weak| {
            let weak = weak.clone();
            pool_options
                .after_release(move |_, _| {
                    let keep = weak.upgrade().is_some_and(|pool| pool.num_idle() < idle);
                    Box::pin(async move { Ok(keep) })
                })
                .connect_lazy_with(connection.options)
        });
        Self::initialize(
            pool,
            timeout.min(connection.io_timeout.unwrap_or(timeout)),
            poll,
            create,
        )
        .await
    }
}
