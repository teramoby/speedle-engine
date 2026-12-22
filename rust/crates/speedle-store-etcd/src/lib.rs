//! etcd v3 policy store backend with transactional writes, revision-pinned snapshots,
//! watch stream recovery, TLS/CRL validation, and discover request storage.

mod config;
mod discover;
mod embedded;
mod health;
mod snapshot;
mod store;
mod store_builder;
mod tls;
mod watch;

pub use config::{EtcdConfig, DEFAULT_ENDPOINT, DEFAULT_KEY_PREFIX};
pub use store::EtcdStore;
pub use store_builder::{register, EtcdStoreBuilder};

pub const STORE_TYPE: &str = "etcd";

use speedle_api::{ErrorCode, Result, SpeedleError};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

fn config_error(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::ConfigError, msg)
}

fn unavailable(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::StoreError, msg)
}

fn invalid(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::InvalidRequest, msg)
}

fn missing(kind: &str, name: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityNotFound,
        format!("{kind} {name:?} is not found"),
    )
}

fn duplicate(name: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityAlreadyExists,
        format!("{name:?} already exists"),
    )
}

fn serialization(e: impl std::error::Error + Send + Sync + 'static) -> SpeedleError {
    SpeedleError::by_error(ErrorCode::SerializationError, e)
}

fn decode<T: serde::de::DeserializeOwned>(kv: &etcd_client::KeyValue) -> Result<T> {
    serde_json::from_slice(kv.value()).map_err(serialization)
}

fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(serialization)
}

async fn rpc<T>(
    f: impl std::future::Future<Output = std::result::Result<T, etcd_client::Error>>,
) -> Result<T> {
    tokio::time::timeout(TIMEOUT, f)
        .await
        .map_err(|_| unavailable("etcd request timed out"))?
        .map_err(|e| SpeedleError::wrap(e, ErrorCode::StoreError, "etcd request failed"))
}
