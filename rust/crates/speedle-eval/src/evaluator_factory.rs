use crate::{
    evaluator::State,
    recovery::{guard, recover},
    store_health::Health,
    HostFunctionCaller, PolicyEvalImpl, RuntimePolicyStore, TokenAsserter,
};
use chrono::{DateTime, FixedOffset};
use speedle_api::{pms::*, ErrorCode, Result, SpeedleError};
use std::{sync::Arc, time::Duration};

/// Supplies a local timestamp with an explicit offset, including on WASM.
pub type Clock = Arc<dyn Fn() -> DateTime<FixedOffset> + Send + Sync>;
pub(crate) fn now() -> DateTime<FixedOffset> {
    #[cfg(feature = "clock")]
    {
        chrono::Local::now().fixed_offset()
    }
    #[cfg(not(feature = "clock"))]
    {
        DateTime::UNIX_EPOCH.fixed_offset()
    }
}

#[derive(Clone)]
pub struct EvaluatorOptions {
    pub enable_watch: bool,
    pub store_failure_grace_period: Duration,
    pub funcsvc_endpoint: String,
    pub host_function_caller: Option<Arc<dyn HostFunctionCaller>>,
    pub token_asserter: Option<Arc<dyn TokenAsserter>>,
    pub drop_condition_tokens: bool,
    /// Used for request attributes and function TTLs. Defaults to the Unix
    /// epoch without the clock feature. Supply a clock for expiring results.
    pub clock: Clock,
}
impl Default for EvaluatorOptions {
    fn default() -> Self {
        Self {
            enable_watch: false,
            store_failure_grace_period: Duration::ZERO,
            funcsvc_endpoint: String::new(),
            host_function_caller: None,
            token_asserter: None,
            drop_condition_tokens: false,
            clock: Arc::new(now),
        }
    }
}
impl EvaluatorOptions {
    pub fn with_watch(mut self, enable: bool) -> Self {
        self.enable_watch = enable;
        self
    }
    pub fn with_store_failure_grace_period(mut self, period: Duration) -> Self {
        self.store_failure_grace_period = period;
        self
    }
    pub fn with_funcsvc_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.funcsvc_endpoint = endpoint.into();
        self
    }
    pub fn with_host_function_caller(mut self, caller: Arc<dyn HostFunctionCaller>) -> Self {
        self.host_function_caller = Some(caller);
        self
    }
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
}

fn build(
    ps: PolicyStore,
    store: Option<Arc<dyn PolicyStoreManagerADS>>,
    mut options: EvaluatorOptions,
) -> Result<PolicyEvalImpl> {
    let runtime = RuntimePolicyStore::new(ps, &options)?;
    Ok(PolicyEvalImpl(Arc::new(State {
        runtime: arc_swap::ArcSwap::from_pointee(runtime),
        store,
        asserter: parking_lot::RwLock::new(options.token_asserter.take()),
        health: Health::new(&options),
        updates: Default::default(),
        options,
    })))
}
fn config(message: &str) -> SpeedleError {
    SpeedleError::new(ErrorCode::ConfigError, message)
}
/// Compile an owned snapshot with default options. No async runtime is needed.
pub fn new_from_policy_store(ps: PolicyStore) -> Result<PolicyEvalImpl> {
    new_from_policy_store_with_options(ps, EvaluatorOptions::default())
}
/// Compile an owned snapshot with a caller-provided clock or function host.
pub fn new_from_policy_store_with_options(
    ps: PolicyStore,
    options: EvaluatorOptions,
) -> Result<PolicyEvalImpl> {
    if options.enable_watch {
        return Err(config("watching requires a live policy store"));
    }
    recover(|| build(ps, None, options))
}
/// Attach an ADS store with its mandatory watch requirements.
pub async fn new_from_store(store: Arc<dyn PolicyStoreManagerADS>) -> Result<PolicyEvalImpl> {
    new_with_store_and_options(store, EvaluatorOptions::default()).await
}
/// Subscribe before reading the authoritative snapshot if watching is enabled.
/// Call [PolicyEvalImpl::close] to stop the subscription explicitly.
pub async fn new_with_store_and_options(
    store: Arc<dyn PolicyStoreManagerADS>,
    mut options: EvaluatorOptions,
) -> Result<PolicyEvalImpl> {
    #[cfg(feature = "http-funcs")]
    let mut watching = false;
    let result = guard(async {
        if store.require_watch() {
            if !options.store_failure_grace_period.is_zero() {
                return Err(config(
                    "storeFailureGracePeriod must be 0s for a store that requires watching",
                ));
            }
            options.enable_watch = true;
        }
        let initial = store.read_policy_store().await?;
        if !options.enable_watch {
            return build(initial, Some(store.clone()), options);
        }
        #[cfg(not(feature = "http-funcs"))]
        return Err(config("watching requires Tokio support"));
        #[cfg(feature = "http-funcs")]
        {
            let handle = tokio::runtime::Handle::try_current()
                .map_err(|_| config("watching requires a Tokio runtime"))?;
            drop(initial);
            let stream = store.watch().await?;
            watching = true;
            // Close the read/subscribe race before exposing the first decision.
            let (ps, ack) = store.read_policy_store_for_reload().await?;
            let engine = build(ps, Some(store.clone()), options)?;
            if let Some(ack) = ack {
                ack()
            }
            engine.start_watch(handle, stream);
            Ok(engine)
        }
    })
    .await;
    #[cfg(feature = "http-funcs")]
    if watching && result.is_err() {
        let _ = guard(async {
            store.stop_watch().await;
            Ok(())
        })
        .await;
    }
    result
}

#[cfg(not(target_arch = "wasm32"))]
/// Load a JSON or .spdl file. Watching polls for changes every 100 ms.
pub async fn new_from_file(
    path: impl AsRef<std::path::Path>,
    enable_watch: bool,
) -> Result<PolicyEvalImpl> {
    new_with_store_and_options(
        Arc::new(FileSource(path.as_ref().to_owned())),
        EvaluatorOptions::default().with_watch(enable_watch),
    )
    .await
}

#[cfg(not(target_arch = "wasm32"))]
struct FileSource(std::path::PathBuf);
#[cfg(not(target_arch = "wasm32"))]
fn file_error(e: std::io::Error) -> SpeedleError {
    SpeedleError::by_error(ErrorCode::StoreError, e)
}
#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl PolicyStoreWatcher for FileSource {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        #[cfg(not(feature = "http-funcs"))]
        return Err(config("watching requires Tokio support"));
        #[cfg(feature = "http-funcs")]
        {
            let path = self.0.clone();
            let content = tokio::fs::read(&path).await.map_err(file_error)?;
            Ok(Box::pin(futures::stream::unfold(
                (path, content),
                |(path, mut content)| async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let event = match tokio::fs::read(&path).await {
                            Ok(next) if next == content => continue,
                            Ok(next) => {
                                content = next;
                                StoreChangeEvent::full_reload(0, None)
                            }
                            Err(_) => StoreChangeEvent::store_unavailable(),
                        };
                        return Some((event, (path, content)));
                    }
                },
            )))
        }
    }
    async fn stop_watch(&self) {}
}

#[cfg(not(target_arch = "wasm32"))]
fn missing() -> SpeedleError {
    SpeedleError::new(ErrorCode::EntityNotFound, "missing file store entry")
}
#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl StoreHealthChecker for FileSource {
    async fn check_health(&self) -> Result<()> {
        std::fs::File::open(&self.0).map(drop).map_err(file_error)
    }
}
#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl PolicyStoreManagerADS for FileSource {
    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        Some(self)
    }

    fn store_type(&self) -> &str {
        "file"
    }
    async fn read_policy_store(&self) -> Result<PolicyStore> {
        #[cfg(feature = "http-funcs")]
        let bytes = if tokio::runtime::Handle::try_current().is_ok() {
            tokio::fs::read(&self.0).await
        } else {
            std::fs::read(&self.0)
        }
        .map_err(file_error)?;
        #[cfg(not(feature = "http-funcs"))]
        let bytes = std::fs::read(&self.0).map_err(file_error)?;
        let name = self.0.to_string_lossy();
        if name.ends_with(".spdl") {
            return speedle_pdl::parse_spdl_reader(bytes.as_slice(), &name);
        }
        let (store, errors) = speedle_pdl::check_json(bytes.as_slice(), &name);
        store.ok_or_else(|| {
            SpeedleError::new(
                ErrorCode::SerializationError,
                errors
                    .first()
                    .map_or("invalid policy store", |e| &e.message),
            )
        })
    }
    async fn get_service(&self, name: &str) -> Result<Service> {
        self.read_policy_store()
            .await?
            .services
            .into_iter()
            .find(|s| s.name == name)
            .ok_or_else(missing)
    }
    async fn get_policy(&self, name: &str, id: &str) -> Result<Policy> {
        self.get_service(name)
            .await?
            .policies
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(missing)
    }
    async fn get_role_policy(&self, name: &str, id: &str) -> Result<RolePolicy> {
        self.get_service(name)
            .await?
            .role_policies
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(missing)
    }
    async fn get_function(&self, name: &str) -> Result<Function> {
        self.read_policy_store()
            .await?
            .functions
            .into_iter()
            .find(|f| f.name == name)
            .ok_or_else(missing)
    }
}
