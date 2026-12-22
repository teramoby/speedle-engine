#[cfg(feature = "http-funcs")]
use crate::PolicyEvaluator;
use crate::{
    recovery::guard, runtimeservice::cache_error, EvaluatorOptions, PolicyEvalImpl,
    RuntimePolicyStore,
};
#[cfg(feature = "http-funcs")]
use futures::StreamExt;
use speedle_api::{pms::*, Result};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        Arc,
    },
    time::Duration,
};

// A reader arriving during a sync must wait for either the new generation
// or the failure flag. Unwatched in-memory snapshots use ArcSwap directly.
#[cfg(feature = "http-funcs")]
#[derive(Default)]
pub(crate) struct Updates {
    // Tokio's reader releases contend on the same semaphore wait queue.
    // Spread readers across independent locks. A writer must own all of
    // them before touching the store, health flags or published snapshot.
    readers: [tokio::sync::RwLock<()>; 16],
    writers: tokio::sync::Mutex<()>,
}

#[cfg(feature = "http-funcs")]
impl Updates {
    async fn read(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        thread_local! {
            static SLOT: usize = {
                use std::sync::atomic::{AtomicUsize, Ordering};
                static NEXT: AtomicUsize = AtomicUsize::new(0);
                NEXT.fetch_add(1, Ordering::Relaxed)
            };
        }
        self.readers[SLOT.with(|slot| *slot) % self.readers.len()]
            .read()
            .await
    }

    async fn write(&self) -> Vec<tokio::sync::RwLockWriteGuard<'_, ()>> {
        // Queue on every lock together, so a slow reader on one stripe
        // doesn't allow new reads on the others to bypass a pending update.
        // Serialize acquisition to prevent writers from splitting the locks.
        let _writer = self.writers.lock().await;
        futures::future::join_all(self.readers.iter().map(|lock| lock.write())).await
    }
}

#[cfg(not(feature = "http-funcs"))]
pub(crate) type Updates = futures::lock::Mutex<()>;
#[cfg(feature = "http-funcs")]
type ReadGuard<'a> = Option<tokio::sync::RwLockReadGuard<'a, ()>>;
#[cfg(not(feature = "http-funcs"))]
type ReadGuard<'a> = Option<futures::lock::MutexGuard<'a, ()>>;

const SECOND: u64 = 1_000_000_000;
pub(crate) struct Health {
    #[cfg(not(target_arch = "wasm32"))]
    origin: std::time::Instant,
    #[cfg(target_arch = "wasm32")]
    clock: crate::Clock,
    last: AtomicU64,
    probe: futures::lock::Mutex<()>,
    failed_since: AtomicU64,
    invalid: AtomicBool,
    restart: AtomicBool,
    stopped: AtomicBool,
    closed: AtomicBool,
    #[cfg(feature = "http-funcs")]
    watch: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}
impl Health {
    pub fn new(options: &EvaluatorOptions) -> Self {
        let h = Self {
            #[cfg(not(target_arch = "wasm32"))]
            origin: std::time::Instant::now(),
            #[cfg(target_arch = "wasm32")]
            clock: options.clock.clone(),
            last: AtomicU64::new(0),
            probe: futures::lock::Mutex::new(()),
            failed_since: AtomicU64::new(0),
            invalid: AtomicBool::new(false),
            restart: AtomicBool::new(false),
            stopped: AtomicBool::new(!options.enable_watch),
            closed: AtomicBool::new(false),
            #[cfg(feature = "http-funcs")]
            watch: parking_lot::Mutex::default(),
        };
        h.last.store(h.tick(), SeqCst);
        h
    }
    fn tick(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.origin.elapsed().as_nanos() as u64 + 1
        }
        #[cfg(target_arch = "wasm32")]
        {
            (self.clock)()
                .timestamp_nanos_opt()
                .unwrap_or_default()
                .max(0) as u64
                + 1
        }
    }
    fn unavailable(&self) {
        if !self.stopped.load(SeqCst) {
            self.restart.store(true, SeqCst);
        }
        let _ = self
            .failed_since
            .compare_exchange(0, self.tick(), SeqCst, SeqCst);
    }
    fn available(&self) {
        if !self.restart.load(SeqCst) {
            self.failed_since.store(0, SeqCst);
        }
        self.invalid.store(false, SeqCst);
    }
    fn check(&self, grace: Duration) -> Result<()> {
        if self.closed.load(SeqCst) {
            return Err(cache_error("authorization engine is closed"));
        }
        if self.invalid.load(SeqCst) {
            return Err(cache_error(
                "authorization cache requires a successful full reload",
            ));
        }
        let since = self.failed_since.load(SeqCst);
        if since != 0 && Duration::from_nanos(self.tick().saturating_sub(since)) >= grace {
            return Err(cache_error(
                "policy store unavailable; a successful full reload is required",
            ));
        }
        Ok(())
    }
}
impl PolicyEvalImpl {
    pub(crate) async fn ensure_available(&self) -> Result<ReadGuard<'_>> {
        let h = &self.0.health;
        if !h.closed.load(SeqCst)
            && self.0.store.is_some()
            && h.tick().saturating_sub(h.last.load(SeqCst)) >= SECOND
        {
            self.probe().await;
        }
        let guard = if self.0.store.is_some() {
            #[cfg(feature = "http-funcs")]
            let guard = self.0.updates.read().await;
            #[cfg(not(feature = "http-funcs"))]
            let guard = self.0.updates.lock().await;
            Some(guard)
        } else {
            None
        };
        h.check(self.0.options.store_failure_grace_period)?;
        Ok(guard)
    }
    async fn probe(&self) {
        let h = &self.0.health;
        let Some(_probe) = h.probe.try_lock() else {
            return;
        };
        if h.tick().saturating_sub(h.last.load(SeqCst)) < SECOND {
            return;
        }
        let result = guard(async {
            let Some(checker) = self
                .distribution_store()
                .and_then(|s| s.as_health_checker())
            else {
                return Ok(false);
            };
            #[cfg(feature = "http-funcs")]
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::time::timeout(Duration::from_secs(1), checker.check_health())
                    .await
                    .map_err(|_| cache_error("store health check timed out"))??;
                return Ok(true);
            }
            checker.check_health().await?;
            Ok(true)
        })
        .await;
        h.last.store(h.tick(), SeqCst);
        match result {
            Err(_) => {
                #[cfg(feature = "http-funcs")]
                let _update = self.0.updates.write().await;
                #[cfg(not(feature = "http-funcs"))]
                let _update = self.0.updates.lock().await;
                h.unavailable();
            }
            Ok(true)
                if !h.restart.load(SeqCst)
                    && (h.invalid.load(SeqCst) || h.failed_since.load(SeqCst) != 0) =>
            {
                let _ = self
                    .apply_store_change(StoreChangeEvent::full_reload(0, None))
                    .await;
            }
            _ => {}
        }
    }

    pub async fn sync_runtime_cache(&self, data: SyncReloadData) -> Result<()> {
        self.apply_store_change(StoreChangeEvent::new(
            EventType::SyncReload,
            0,
            StoreEventContent::SyncReload(data),
        ))
        .await
    }
    /// Publish a complete generation at once. A failed incremental mutation
    /// poisons the cache until a complete snapshot has been installed.
    pub async fn apply_store_change(&self, event: StoreChangeEvent) -> Result<()> {
        #[cfg(feature = "http-funcs")]
        let _update = self.0.updates.write().await;
        #[cfg(not(feature = "http-funcs"))]
        let _update = self.0.updates.lock().await;
        let h = &self.0.health;
        if h.closed.load(SeqCst) {
            return Err(cache_error("authorization engine is closed"));
        }
        let mut read_failed = false;
        let result = guard(async {
            let old = self.runtime_policy_store();
            let options = &self.0.options;
            let mut acknowledge = None;
            let full = event.event_type == EventType::FullReload;
            let next = match event.event_type {
                EventType::StoreUnavailable => {
                    h.unavailable();
                    return Ok(());
                }
                EventType::FullReload => {
                    let ps = match event.content {
                        StoreEventContent::FullReload(Some(ps)) => *ps,
                        StoreEventContent::FullReload(None) | StoreEventContent::None => {
                            if let Some(store) = self.distribution_store() {
                                match store.read_policy_store_for_reload().await {
                                    Ok((ps, ack)) => {
                                        acknowledge = ack;
                                        ps
                                    }
                                    Err(e) => {
                                        h.unavailable();
                                        read_failed = true;
                                        return Err(e);
                                    }
                                }
                            } else {
                                old.to_policy_store()
                            }
                        }
                        _ => return Err(cache_error("invalid full reload data")),
                    };
                    RuntimePolicyStore::new(ps, options)?
                }
                EventType::SyncReload => {
                    let StoreEventContent::SyncReload(data) = event.content else {
                        return Err(cache_error("invalid sync data"));
                    };
                    let store = self
                        .distribution_store()
                        .ok_or_else(|| cache_error("sync requires a live store"))?;
                    old.sync_runtime_cache(data, store.as_ref(), options)
                        .await?
                }
                _ => old.apply_store_change(event, options)?,
            };
            self.0.runtime.store(Arc::new(next));
            if let Some(ack) = acknowledge {
                ack()
            }
            if full {
                h.available();
            }
            Ok(())
        })
        .await;
        if result.is_err() && !read_failed {
            h.invalid.store(true, SeqCst);
        }
        result
    }
    pub async fn stop_watch(&self) {
        let h = &self.0.health;
        if h.stopped.swap(true, SeqCst) {
            return;
        }
        #[cfg(feature = "http-funcs")]
        {
            let task = h.watch.lock().take();
            if let Some(task) = task {
                task.abort();
                let _ = task.await;
            }
        }
        if let Some(store) = self.distribution_store() {
            let _ = guard(async {
                store.stop_watch().await;
                Ok(())
            })
            .await;
        }
        h.restart.store(false, SeqCst);
    }
    pub async fn close(&self) -> Result<()> {
        self.0.health.closed.store(true, SeqCst);
        self.stop_watch().await;
        Ok(())
    }
}

#[cfg(feature = "http-funcs")]
impl PolicyEvalImpl {
    pub(crate) fn start_watch(
        &self,
        handle: tokio::runtime::Handle,
        mut stream: StorageChangeChannel,
    ) {
        let monitor = WatchLifetime(Arc::downgrade(&self.0));
        let task = handle.spawn(async move {
            let weak = &monitor.0;
            let mut timer = tokio::time::interval(Duration::from_secs(1));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            timer.tick().await;
            loop {
                let Some(state) = weak.upgrade() else { return };
                if state.health.stopped.load(SeqCst) {
                    return;
                }
                let restarting = state.health.restart.load(SeqCst);
                drop(state);
                if restarting {
                    // Release the failed receiver before StopWatch, which may
                    // itself be waiting for a blocked sender to finish.
                    stream = Box::pin(futures::stream::pending());
                }
                let invalidation = tokio::select! {
                    _ = timer.tick() => None,
                    event = next_event(&mut stream), if !restarting => {
                        let mut good = event;
                        if good {
                            let window = tokio::time::sleep(Duration::from_millis(5));
                            tokio::pin!(window);
                            while good {
                                tokio::select! {
                                    biased;
                                    _ = &mut window => break,
                                    next = next_event(&mut stream) => good = next,
                                }
                            }
                        }
                        Some(good)
                    }
                };
                let Some(state) = weak.upgrade() else { return };
                let engine = Self(state);
                let h = &engine.0.health;
                if h.stopped.load(SeqCst) {
                    return;
                }
                match invalidation {
                    Some(false) => {
                        let _ = engine
                            .apply_store_change(StoreChangeEvent::store_unavailable())
                            .await;
                    }
                    Some(true) if !h.restart.load(SeqCst) => {
                        let _ = engine.refresh().await;
                    }
                    Some(true) => {}
                    None => {
                        if h.restart.load(SeqCst) {
                            let Some(store) = engine.distribution_store() else {
                                return;
                            };
                            let Ok(new) = guard(async {
                                store.stop_watch().await;
                                store.watch().await
                            })
                            .await
                            else {
                                continue;
                            };
                            stream = new;
                            h.restart.store(false, SeqCst);
                            if engine.refresh().await.is_err() {
                                h.unavailable();
                            }
                        }
                        engine.probe().await;
                    }
                }
            }
        });
        *self.0.health.watch.lock() = Some(task);
    }
}

#[cfg(feature = "http-funcs")]
async fn next_event(stream: &mut StorageChangeChannel) -> bool {
    guard(async {
        Ok(stream
            .next()
            .await
            .is_some_and(|e| e.event_type != EventType::StoreUnavailable))
    })
    .await
    .unwrap_or(false)
}

// If the runtime shuts down or a background task unwinds unexpectedly,
// leaving a live evaluator with no subscriber must not preserve stale grants.
#[cfg(feature = "http-funcs")]
struct WatchLifetime(std::sync::Weak<crate::evaluator::State>);
#[cfg(feature = "http-funcs")]
impl Drop for WatchLifetime {
    fn drop(&mut self) {
        if let Some(state) = self.0.upgrade() {
            if !state.health.stopped.load(SeqCst) {
                state.health.restart.store(true, SeqCst);
                state.health.unavailable();
            }
        }
    }
}
