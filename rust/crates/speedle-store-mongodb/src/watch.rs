use super::{
    bson_model::{decode_function, decode_service},
    require_transactions, run, store_error, MongoStore, FUNCTIONS, SERVICES, SNAPSHOT_TIMEOUT,
};
use async_trait::async_trait;
use bson::Document;
use futures::{stream, StreamExt};
use mongodb::{
    change_stream::{
        event::{ChangeStreamEvent, OperationType},
        ChangeStream,
    },
    options::FullDocumentType,
    Database,
};
use speedle_api::{
    pms::{
        EventType, PolicyStoreWatcher, StorageChangeChannel, StoreChangeEvent, StoreEventContent,
    },
    Result,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    sync::mpsc,
    time::{sleep, Instant},
};

const MIN_DELAY: Duration = Duration::from_millis(100);
const MAX_DELAY: Duration = Duration::from_secs(30);

type Change = ChangeStreamEvent<Document>;
type Changes = ChangeStream<Change>;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

fn reload() -> StoreChangeEvent {
    StoreChangeEvent::full_reload(now(), None)
}

fn events(change: Change) -> bson::de::Result<Vec<StoreChangeEvent>> {
    use OperationType::*;
    use StoreEventContent::{Function, FunctionNames, Service, ServiceNames};

    let operation = change.operation_type;
    if matches!(operation, DropDatabase | Invalidate) {
        return Ok(vec![reload()]);
    }
    let collection = change.ns.as_ref().and_then(|ns| ns.coll.as_deref());
    if !matches!(collection, Some(SERVICES | FUNCTIONS)) {
        return Ok(Vec::new());
    }
    let function = collection == Some(FUNCTIONS);
    match operation {
        Drop | Rename => Ok(vec![reload()]),
        Delete => {
            let Some(id) = change
                .document_key
                .as_ref()
                .and_then(|key| key.get_str("_id").ok())
            else {
                return Ok(vec![reload()]);
            };
            let names = vec![id.to_owned()];
            Ok(vec![if function {
                StoreChangeEvent::new(EventType::FunctionDelete, now(), FunctionNames(names))
            } else {
                StoreChangeEvent::new(EventType::ServiceDelete, now(), ServiceNames(names))
            }])
        }
        Insert | Update | Replace => {
            // UpdateLookup may race with a subsequent deletion.
            let Some(document) = change.full_document else {
                return Ok(vec![reload()]);
            };
            if function {
                let value = decode_function(document)?;
                return Ok(vec![StoreChangeEvent::new(
                    EventType::FunctionAdd,
                    now(),
                    Function(Box::new(value)),
                )]);
            }
            let value = decode_service(document)?;
            let mut changes = Vec::new();
            if operation != Insert {
                changes.push(StoreChangeEvent::new(
                    EventType::ServiceDelete,
                    now(),
                    ServiceNames(vec![value.name.clone()]),
                ));
            }
            changes.push(StoreChangeEvent::new(
                EventType::ServiceAdd,
                now(),
                Service(Box::new(value)),
            ));
            Ok(changes)
        }
        _ => Ok(Vec::new()),
    }
}

async fn open(db: Database) -> Result<Changes> {
    run(SNAPSHOT_TIMEOUT, async move {
        require_transactions(&db).await?;
        db.watch()
            .full_document(FullDocumentType::UpdateLookup)
            .await
    })
    .await
}

async fn follow(mut changes: Changes, tx: &mpsc::Sender<StoreChangeEvent>) {
    let mut last_transaction = None;
    while let Some(result) = changes.next().await {
        let change = match result {
            Ok(change) => change,
            Err(error) => {
                tracing::warn!(%error, "MongoDB change stream failed");
                break;
            }
        };
        // Only committed events appear here. Replaying a replacement as
        // individual deletes and inserts would expose a partial store to ADS.
        let batch = if let Some(number) = change.txn_number {
            let transaction = (change.lsid, number);
            if last_transaction.as_ref() == Some(&transaction) {
                continue;
            }
            last_transaction = Some(transaction);
            vec![reload()]
        } else {
            match events(change) {
                Ok(batch) => batch,
                Err(error) => {
                    tracing::warn!(%error, "invalid MongoDB change document");
                    break;
                }
            }
        };
        for event in batch {
            if tx.send(event).await.is_err() {
                return;
            }
        }
    }
}

async fn watch_loop(db: Database, mut changes: Changes, tx: &mpsc::Sender<StoreChangeEvent>) {
    let mut delay = MIN_DELAY;
    loop {
        let opened = Instant::now();
        follow(changes, tx).await;
        if tx
            .send(StoreChangeEvent::store_unavailable())
            .await
            .is_err()
        {
            return;
        }
        if opened.elapsed() > MAX_DELAY {
            delay = MIN_DELAY;
        }
        changes = loop {
            sleep(delay).await;
            delay = (delay * 2).min(MAX_DELAY);
            match open(db.clone()).await {
                Ok(stream) => break stream,
                Err(error) => tracing::warn!(%error, "failed to reopen MongoDB change stream"),
            }
        };
        // Open first to cover changes committed during the reload itself.
        if tx.send(reload()).await.is_err() {
            return;
        }
    }
}

#[async_trait]
impl PolicyStoreWatcher for MongoStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let mut watcher = self.watcher.lock().await;
        if watcher.as_ref().is_some_and(|task| !task.is_finished()) {
            return Err(store_error("policy store is already being watched"));
        }
        let db = self.db.clone();
        let changes = open(db.clone()).await?;
        let (tx, rx) = mpsc::channel(1);
        *watcher = Some(tokio::spawn(async move {
            tokio::select! {
                _ = tx.closed() => (),
                _ = watch_loop(db, changes, &tx) => (),
            }
        }));
        Ok(Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|event| (event, rx))
        })))
    }

    async fn stop_watch(&self) {
        let mut watcher = self.watcher.lock().await;
        if let Some(task) = watcher.take() {
            task.abort();
            let _ = task.await;
        }
    }
}
