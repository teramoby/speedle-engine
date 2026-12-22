//! File-backed JSON and read-only SPDL policy stores.
//!
//! Use [FileStore::new] for a path without doing I/O, [FileStore::open] to
//! initialize a JSON store, or [register_file_store] for runtime configuration.

mod atomic_write;
mod discover;
mod store;
mod watch;

use async_trait::async_trait;
use serde_json::Value;
use speedle_api::{pms::PolicyStoreManager, ErrorCode, Result, SpeedleError};
use speedle_runtime::store_registry::{StoreBuilder, StoreParam, StoreRegistry, STORE_PARAMS};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Weak},
};

pub use discover::DISCOVER_STORE_FILE_NAME;
pub use speedle_api::discover::{
    DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST, DEFAULT_MAX_DISCOVER_REQUEST_NUM,
};
pub use speedle_pdl::{check_json, check_spdl, read_spdl_store};
pub use speedle_runtime::store_registry::read_file_policy_store;
pub use store::FileStore;

pub const STORE_TYPE: &str = "file";
pub const FILE_LOCATION_KEY: &str = "FileLocation";
pub const FILE_LOCATION_FLAG_NAME: &str = "filestore-loc";
pub const DEFAULT_FILE_LOCATION: &str = "/tmp/speedle-test-file-store.json";

#[derive(Debug, Default, Clone, Copy)]
pub struct FileStoreBuilder;

#[async_trait]
impl StoreBuilder for FileStoreBuilder {
    fn get_store_params(&self) -> &[StoreParam] {
        STORE_PARAMS
            .iter()
            .find(|p| p.key == FILE_LOCATION_KEY)
            .map(std::slice::from_ref)
            .expect("runtime must declare FileLocation")
    }

    async fn new_store(
        &self,
        props: &BTreeMap<String, Value>,
    ) -> Result<Arc<dyn PolicyStoreManager>> {
        // The runtime resolves flag defaults before invoking the builder.
        let location = props
            .get(FILE_LOCATION_KEY)
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SpeedleError::new(
                    ErrorCode::ConfigError,
                    "configure item FileLocation is not found",
                )
            })?
            .to_owned();
        Ok(Arc::new(blocking(move || FileStore::open(location)).await?))
    }
}

pub fn register_file_store(registry: &mut StoreRegistry) -> Result<()> {
    registry.register(STORE_TYPE, Arc::new(FileStoreBuilder))
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| SpeedleError::wrap(e, ErrorCode::StoreError, "file store worker failed"))?
}

// Independently opened stores can share a JSON file or a discovery log.
// Serialize writers before PMS quota checks, which themselves take read
// locks. Only blocking file operations take the synchronous snapshot lock.
#[derive(Default)]
struct FileLocks {
    writers: Arc<tokio::sync::Mutex<()>>,
    snapshot: parking_lot::RwLock<()>,
}

fn file_locks(path: &Path) -> Arc<FileLocks> {
    static LOCKS: LazyLock<parking_lot::Mutex<HashMap<PathBuf, Weak<FileLocks>>>> =
        LazyLock::new(Default::default);
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut locks = LOCKS.lock();
    if let Some(existing) = locks.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    locks.retain(|_, lock| lock.strong_count() != 0);
    let new = Arc::new(FileLocks::default());
    locks.insert(key, Arc::downgrade(&new));
    new
}
