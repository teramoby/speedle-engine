use crate::{
    atomic_write, blocking, file_locks, FileLocks, FileStore,
    DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST, DEFAULT_MAX_DISCOVER_REQUEST_NUM,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use speedle_api::{
    ads::RequestContext,
    discover::{
        generate_policies_from_discover_requests, DiscoverPolicyGenerator, DiscoverRequestManager,
    },
    pms::Service,
    ErrorCode, Result, SpeedleError,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

pub const DISCOVER_STORE_FILE_NAME: &str = "speedle_discover_requests.json";

#[derive(Serialize, Deserialize)]
struct RequestItem {
    #[serde(default)]
    index: i64,
    request: RequestContext,
}

#[derive(Serialize, Deserialize)]
struct Contents {
    #[serde(default, deserialize_with = "requests_or_empty")]
    requests: Vec<RequestItem>,
}

fn requests_or_empty<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<RequestItem>, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

pub(super) struct DiscoverLog {
    path: PathBuf,
    locks: Arc<FileLocks>,
    initialized: OnceLock<()>,
}

impl DiscoverLog {
    pub(super) fn new(policy: &Path) -> Self {
        let path = policy.with_file_name(DISCOVER_STORE_FILE_NAME);
        Self {
            locks: file_locks(&path),
            path,
            initialized: OnceLock::new(),
        }
    }

    fn read(&self) -> Result<Contents> {
        // Discovery is optional. Do not require a writable directory until
        // the first discovery operation, or recreate a lost log silently.
        if self.initialized.get().is_none() {
            atomic_write::initialize(&self.path)?;
            let _ = self.initialized.set(());
        }
        let bytes = fs::read(&self.path).map_err(|e| {
            SpeedleError::wrap(
                e,
                ErrorCode::StoreError,
                format!("unable to read file {:?}", self.path),
            )
        })?;
        serde_json::from_slice(&bytes).map_err(|e| {
            SpeedleError::wrap(
                e,
                ErrorCode::SerializationError,
                "unable to decode discover request store",
            )
        })
    }
}

fn no_requests(name: &str, suffix: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityNotFound,
        format!("no discover request found for service {name:?}{suffix}"),
    )
}

impl FileStore {
    async fn read_requests(&self) -> Result<Vec<RequestItem>> {
        let log = self.discover.clone();
        blocking(move || {
            let _guard = log.locks.snapshot.read();
            Ok(log.read()?.requests)
        })
        .await
    }

    /// Count all requests for an empty name, or only requests for one service.
    pub async fn get_discover_request_count(&self, name: &str) -> Result<i64> {
        Ok(self
            .read_requests()
            .await?
            .iter()
            .filter(|r| name.is_empty() || r.request.service_name == name)
            .count() as i64)
    }

    async fn requests(&self, name: &str, since: Option<i64>) -> Result<(Vec<RequestContext>, i64)> {
        let items = self.read_requests().await?;
        // The cursor tracks the whole log, even when the filter matches nothing.
        let revision = items.last().ok_or_else(|| no_requests(name, "."))?.index;
        let requests = items
            .into_iter()
            .filter(|r| !since.is_some_and(|n| r.index <= n))
            .filter(|r| name.is_empty() || r.request.service_name == name)
            .map(|r| r.request)
            .collect();
        Ok((requests, revision))
    }
}

#[async_trait]
impl DiscoverRequestManager for FileStore {
    async fn save_discover_request(&self, request: &RequestContext) -> Result<()> {
        let log = self.discover.clone();
        let request = request.clone();
        blocking(move || {
            let _guard = log.locks.snapshot.write();
            let mut contents = log.read()?;
            let items = &mut contents.requests;
            let index = match items.last() {
                Some(r) => r.index.checked_add(1).ok_or_else(|| {
                    SpeedleError::new(ErrorCode::ExceedLimit, "reach largest revision number")
                })?,
                None => 0,
            };
            let cap = DEFAULT_MAX_DISCOVER_REQUEST_NUM as usize;
            if items.len() >= cap {
                // Also bound oversized logs imported from an uncapped Go store.
                let remove =
                    items.len() - cap + DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST as usize;
                items.drain(..remove);
            }
            items.push(RequestItem { index, request });
            atomic_write::replace(&log.path, &contents)
        })
        .await
    }

    async fn get_last_discover_request(&self, name: &str) -> Result<(Option<RequestContext>, i64)> {
        let item = self
            .read_requests()
            .await?
            .into_iter()
            .rev()
            .find(|r| name.is_empty() || r.request.service_name == name)
            .ok_or_else(|| no_requests(name, ""))?;
        Ok((Some(item.request), item.index))
    }

    async fn get_discover_requests_since_revision(
        &self,
        name: &str,
        revision: i64,
    ) -> Result<(Vec<RequestContext>, i64)> {
        self.requests(name, Some(revision)).await
    }

    async fn get_discover_requests(&self, name: &str) -> Result<(Vec<RequestContext>, i64)> {
        self.requests(name, None).await
    }

    async fn reset_discover_requests(&self, name: &str) -> Result<()> {
        let log = self.discover.clone();
        let name = name.to_owned();
        blocking(move || {
            let _guard = log.locks.snapshot.write();
            let mut contents = log.read()?;
            if contents.requests.is_empty() {
                return Ok(());
            }
            contents
                .requests
                .retain(|r| !name.is_empty() && r.request.service_name != name);
            atomic_write::replace(&log.path, &contents)
        })
        .await
    }
}

#[async_trait]
impl DiscoverPolicyGenerator for FileStore {
    async fn generate_policies(
        &self,
        name: &str,
        principal_type: &str,
        principal_name: &str,
        principal_idd: &str,
    ) -> Result<(BTreeMap<String, Service>, i64)> {
        let (requests, revision) = self.get_discover_requests(name).await?;
        let (kind, principal, idd) = (
            principal_type.to_owned(),
            principal_name.to_owned(),
            principal_idd.to_owned(),
        );
        let services = blocking(move || {
            generate_policies_from_discover_requests(&requests, &kind, &principal, &idd)
        })
        .await?;
        Ok((services, revision))
    }
}
