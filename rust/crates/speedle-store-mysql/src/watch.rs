use crate::{error::store_error, store::Database, MysqlStore};
use async_trait::async_trait;
use parking_lot::Mutex;
use speedle_api::{
    pms::{
        storage_change_channel, PolicyStoreWatcher, StorageChangeChannel, StorageChangeSender,
        StoreChangeEvent,
    },
    Result,
};
use std::{future::poll_fn, sync::Arc, task::Poll, time::Duration};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{interval, MissedTickBehavior},
};

#[derive(Default)]
pub(super) struct Watch {
    closed: bool,
    task: Option<JoinHandle<()>>,
    subscription: Arc<Subscription>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Watch {
    async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        self.subscription = Arc::default();
    }
}

// A BoxStream cannot be cloned. Repeated calls compete for events from one
// revision cursor, just as multiple readers of the Go channel do.
#[derive(Default)]
struct Subscription {
    readers: Mutex<Vec<StorageChangeSender>>,
    added: Notify,
}

impl Subscription {
    fn empty(&self) -> bool {
        let mut readers = self.readers.lock();
        readers.retain(|tx| !tx.is_closed());
        readers.is_empty()
    }

    // Attach only while another reader is still live. Keep the check and
    // insertion under one lock so the poller cannot exit between them.
    fn attach(&self) -> Option<StorageChangeChannel> {
        let mut readers = self.readers.lock();
        readers.retain(|tx| !tx.is_closed());
        if readers.is_empty() {
            return None;
        }
        let (tx, rx) = storage_change_channel(0);
        readers.push(tx);
        self.added.notify_one();
        Some(rx)
    }

    async fn send(&self, mut event: StoreChangeEvent) -> bool {
        loop {
            let send = poll_fn(|cx| {
                let mut readers = self.readers.lock();
                readers.retain(|tx| !tx.is_closed());
                for tx in readers.iter_mut() {
                    if let Poll::Ready(Ok(())) = tx.poll_ready(cx) {
                        match tx.try_send(std::mem::take(&mut event)) {
                            Ok(()) => return Poll::Ready(true),
                            Err(e) => event = e.into_inner(),
                        }
                    }
                }
                if readers.iter().all(StorageChangeSender::is_closed) {
                    Poll::Ready(false)
                } else {
                    Poll::Pending
                }
            });
            tokio::select! {
                sent = send => return sent,
                _ = self.added.notified() => {}
            }
        }
    }

    async fn poll(self: Arc<Self>, db: Database, period: Duration) {
        // The API sender exposes is_closed but no closed() future. Bound the
        // time to release an abandoned watch even with a very long interval.
        tokio::select! {
            _ = self.run(db, period) => {},
            _ = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if self.empty() { return; }
                }
            } => {}
        }
    }

    async fn run(&self, db: Database, period: Duration) {
        let mut ticker = interval(period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut seen = None;
        loop {
            // The first tick is immediate, closing the initial read/watch gap.
            ticker.tick().await;
            if self.empty() {
                return;
            }
            let event = match db.snapshot(seen).await {
                Ok(None) => continue,
                Ok(Some((revision, snapshot))) => {
                    seen = Some(revision);
                    StoreChangeEvent::full_reload(revision, Some(snapshot))
                }
                Err(error) => {
                    tracing::warn!(code = %error.code(), "MySQL watch will retry");
                    seen = None;
                    StoreChangeEvent::store_unavailable()
                }
            };
            if !self.send(event).await {
                return;
            }
        }
    }
}

#[async_trait]
impl PolicyStoreWatcher for MysqlStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let mut watch = self.watch.lock().await;
        if watch.closed {
            return Err(store_error("MySQL store is closed"));
        }
        if watch.task.as_ref().is_some_and(|task| !task.is_finished()) {
            if let Some(rx) = watch.subscription.attach() {
                return Ok(rx);
            }
        }
        watch.stop().await;
        // futures mpsc reserves one slot per sender in addition to its buffer.
        let (tx, rx) = storage_change_channel(0);
        watch.subscription.readers.lock().push(tx);
        watch.task = Some(tokio::spawn(
            watch
                .subscription
                .clone()
                .poll(self.db.clone(), self.poll_interval),
        ));
        Ok(rx)
    }

    async fn stop_watch(&self) {
        self.watch.lock().await.stop().await;
    }
}

impl MysqlStore {
    /// Stop the watcher and drain the pool. Safe to call repeatedly.
    pub async fn close(&self) -> Result<()> {
        let mut watch = self.watch.lock().await;
        watch.closed = true;
        watch.stop().await;
        self.db.pool.close().await;
        Ok(())
    }
}
