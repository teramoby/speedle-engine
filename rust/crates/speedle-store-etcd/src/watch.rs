use crate::{rpc, store::Db, unavailable, EtcdStore};
use async_trait::async_trait;
use etcd_client::{WatchOptions, WatchStream, Watcher};
use speedle_api::{
    pms::{PolicyStoreWatcher, StorageChangeChannel, StoreChangeEvent},
    Result,
};
use tokio::{
    sync::mpsc,
    time::{interval, sleep, Duration},
};
use tokio_stream::wrappers::ReceiverStream;

impl Db {
    async fn subscribe(&self) -> Result<(Watcher, WatchStream)> {
        rpc(self
            .client
            .watch_client()
            .max_decoding_message_size(64 * 1024 * 1024)
            .watch(&self.prefix[..], Some(WatchOptions::new().with_prefix())))
        .await
    }

    async fn follow(
        &self,
        (_watch, mut stream): (Watcher, WatchStream),
        tx: &mpsc::Sender<StoreChangeEvent>,
        mut reload: bool,
    ) -> Result<()> {
        let mut ticker = interval(Duration::from_secs(1));
        let mut revision = 0;
        let services = self.services();
        let functions = self.functions();
        loop {
            if reload {
                let (snapshot, rev) = self.snapshot().await?;
                revision = rev;
                tx.send(StoreChangeEvent::full_reload(rev, Some(snapshot)))
                    .await
                    .map_err(|_| unavailable("watch receiver closed"))?;
                reload = false;
            }
            tokio::select! {
                _ = ticker.tick() => self.health().await?,
                result = stream.message() => {
                    let response = result
                        .map_err(|e| unavailable(format!("etcd watch failed: {e}")))?
                        .ok_or_else(|| unavailable("etcd watch closed"))?;
                    if response.canceled() || response.compact_revision() > 0 {
                        return Err(unavailable("etcd watch cancelled or compacted"));
                    }
                    // Ignore discover traffic and intermediate Go batches.
                    // The commit marker is the last write for each service.
                    reload = response.events().iter().filter_map(|e| e.kv()).any(|kv| {
                        if kv.mod_revision() <= revision { return false; }
                        let key = kv.key();
                        key.starts_with(functions.as_bytes()) ||
                            key.strip_prefix(services.as_bytes())
                                .and_then(|k| k.strip_suffix(b"/"))
                                .is_some_and(|name| !name.is_empty() && !name.contains(&b'/'))
                    });
                }
            }
        }
    }

    async fn watch_loop(
        self,
        mut subscription: (Watcher, WatchStream),
        tx: mpsc::Sender<StoreChangeEvent>,
    ) {
        let mut recovering = false;
        loop {
            if let Err(e) = self.follow(subscription, &tx, recovering).await {
                tracing::warn!(error=%e,"etcd watch interrupted");
            }
            if tx
                .send(StoreChangeEvent::store_unavailable())
                .await
                .is_err()
            {
                return;
            }
            recovering = true;
            // Subscribe before reading the recovery snapshot to close the race
            // between a successful read and the stream becoming live.
            loop {
                sleep(Duration::from_millis(100)).await;
                if let Ok(next) = self.subscribe().await {
                    subscription = next;
                    break;
                }
            }
        }
    }
}

#[async_trait]
impl PolicyStoreWatcher for EtcdStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let mut watchers = self.watchers.lock().await;
        while watchers.try_join_next().is_some() {}
        let db = self.db()?;
        let sub = db.subscribe().await?;
        let (tx, rx) = mpsc::channel(1);
        watchers.spawn(async move {
            tokio::select! {
                _ = tx.closed() => {},
                _ = db.watch_loop(sub, tx.clone()) => {}
            }
        });
        Ok(Box::pin(ReceiverStream::new(rx)))
    }

    async fn stop_watch(&self) {
        self.watchers.lock().await.shutdown().await;
    }
}
