//! MongoDB policy store compatible with the Go services and functions collections.
//! Standalone servers support CRUD and reads. Snapshot replacement and change
//! streams require a replica set or a sharded cluster.

mod bson_model;
mod crud;
mod snapshot;
mod watch;

use async_trait::async_trait;
use bson::{doc, Document};
use mongodb::{
    error::{Error, ErrorKind, WriteFailure},
    options::ClientOptions,
    Client, Collection, Database,
};
use serde_json::Value;
use speedle_api::{
    pms::{Function, PolicyStoreManager, PolicyStoreWatcher, StoreHealthChecker},
    ErrorCode, Result, SpeedleError,
};
use speedle_runtime::store_registry::{StoreBuilder, StoreParam, StoreRegistry};
use std::{collections::BTreeMap, future::Future, sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinHandle, time::timeout};

pub const STORE_TYPE: &str = "mongodb";
pub const MONGO_URI_KEY: &str = "MongoURI";
pub const MONGO_DATABASE_NAME_KEY: &str = "MongoDatabase";
pub const MONGO_URI_FLAG: &str = "mongostore_uri";
pub const MONGO_DATABASE_NAME_FLAG: &str = "mongostore_database";
pub const DEFAULT_URI: &str = "mongodb://localhost:27017";
pub const DEFAULT_DATABASE_NAME: &str = "speedleplus";

const SERVICES: &str = "services";
const FUNCTIONS: &str = "functions";
const CRUD_TIMEOUT: Duration = Duration::from_secs(5);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Default)]
pub struct MongoStoreBuilder;

#[async_trait]
impl StoreBuilder for MongoStoreBuilder {
    fn get_store_params(&self) -> &[StoreParam] {
        &[
            StoreParam {
                flag: MONGO_URI_FLAG,
                key: MONGO_URI_KEY,
                default: DEFAULT_URI,
                boolean: false,
            },
            StoreParam {
                flag: MONGO_DATABASE_NAME_FLAG,
                key: MONGO_DATABASE_NAME_KEY,
                default: DEFAULT_DATABASE_NAME,
                boolean: false,
            },
        ]
    }

    async fn new_store(
        &self,
        props: &BTreeMap<String, Value>,
    ) -> Result<Arc<dyn PolicyStoreManager>> {
        let uri = props
            .get(MONGO_URI_KEY)
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_URI);
        let database = props
            .get(MONGO_DATABASE_NAME_KEY)
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_DATABASE_NAME);
        Ok(Arc::new(MongoStore::connect(uri, database).await?))
    }
}

pub fn register_mongo_store(registry: &mut StoreRegistry) -> Result<()> {
    registry.register(STORE_TYPE, Arc::new(MongoStoreBuilder))
}

pub struct MongoStore {
    db: Database,
    watcher: Mutex<Option<JoinHandle<()>>>,
}

impl MongoStore {
    /// Connect and verify server availability without requiring transaction support.
    pub async fn connect(uri: &str, database: &str) -> Result<Self> {
        if database.is_empty()
            || database.len() >= 64
            || database.contains(['\0', '/', '\\', '.', '"', '$', ' '])
        {
            return Err(SpeedleError::new(
                ErrorCode::ConfigError,
                "invalid MongoDB database name",
            ));
        }
        let invalid_uri = |_| {
            SpeedleError::new(
                ErrorCode::ConfigError,
                "invalid MongoDB connection settings",
            )
        };
        let mut options = ClientOptions::parse(uri).await.map_err(invalid_uri)?;
        options.retry_reads = Some(true);
        options.retry_writes = Some(true);
        // Don't queue a mutation for the driver's default 30s server selection
        // window after its caller has already timed out.
        options.server_selection_timeout = Some(
            options
                .server_selection_timeout
                .unwrap_or(CRUD_TIMEOUT)
                .min(CRUD_TIMEOUT),
        );
        let client = Client::with_options(options).map_err(invalid_uri)?;
        let db = client.database(database);
        run(SNAPSHOT_TIMEOUT, async move {
            client.database("admin").run_command(doc! {"ping": 1}).await
        })
        .await?;
        Ok(Self {
            db,
            watcher: Mutex::new(None),
        })
    }

    fn services(&self) -> Collection<Document> {
        self.db.collection(SERVICES)
    }

    fn functions(&self) -> Collection<Document> {
        self.db.collection(FUNCTIONS)
    }

    /// Stop the watcher and release this store's connection pool.
    pub async fn close(&self) -> Result<()> {
        self.stop_watch().await;
        let client = self.db.client().clone();
        run(CRUD_TIMEOUT, async move {
            client.shutdown().await;
            Ok(())
        })
        .await
    }
}

impl Drop for MongoStore {
    fn drop(&mut self) {
        if let Some(task) = self.watcher.get_mut().take() {
            task.abort();
        }
    }
}

impl PolicyStoreManager for MongoStore {
    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        Some(self)
    }
}

#[async_trait]
impl StoreHealthChecker for MongoStore {
    async fn check_health(&self) -> Result<()> {
        let services = self.services();
        run(CRUD_TIMEOUT, async move {
            services
                .find_one(doc! {})
                .projection(doc! { "_id": 1 })
                .await
        })
        .await
        .map(|_| ())
        .map_err(|_| store_error("MongoDB policy store unavailable"))
    }
}

fn validate_function(f: &Function) -> Result<()> {
    if f.name.is_empty() || f.func_url.is_empty() {
        return Err(SpeedleError::new(
            ErrorCode::InvalidRequest,
            r#""name" and "funcURL" in function definition can not be empty"#,
        ));
    }
    f.validate_type_declarations().map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::InvalidRequest,
            "invalid type declaration in function definition",
        )
    })
}

fn store_error(message: &str) -> SpeedleError {
    SpeedleError::new(ErrorCode::StoreError, message)
}

fn mongo_error(err: Error) -> SpeedleError {
    if let Some(message) = err.get_custom::<&str>() {
        return store_error(message);
    }
    let duplicate = |code| matches!(code, 11000 | 11001 | 12582);
    let is_duplicate = match err.kind.as_ref() {
        ErrorKind::Command(e) => duplicate(e.code),
        ErrorKind::Write(WriteFailure::WriteError(e)) => duplicate(e.code),
        ErrorKind::InsertMany(e) => e.write_errors.iter().flatten().any(|e| duplicate(e.code)),
        ErrorKind::BsonDeserialization(_) | ErrorKind::BsonSerialization(_) => {
            return SpeedleError::wrap(err, ErrorCode::SerializationError, "invalid MongoDB BSON")
        }
        _ => false,
    };
    if is_duplicate {
        return SpeedleError::new(
            ErrorCode::EntityAlreadyExists,
            "MongoDB document already exists",
        );
    }
    SpeedleError::wrap(err, ErrorCode::StoreError, "MongoDB operation failed")
}

// The driver requires polling operations to completion. Time out the wait on
// the task, leaving the driver free to finish network I/O and release resources.
async fn run<T: Send + 'static>(
    limit: Duration,
    work: impl Future<Output = mongodb::error::Result<T>> + Send + 'static,
) -> Result<T> {
    timeout(limit, tokio::spawn(work))
        .await
        .map_err(|_| store_error("MongoDB operation timed out"))?
        .map_err(|e| SpeedleError::wrap(e, ErrorCode::StoreError, "MongoDB worker failed"))?
        .map_err(mongo_error)
}

async fn supports_transactions(db: &Database) -> mongodb::error::Result<bool> {
    let admin = db.client().database("admin");
    let hello = match admin.run_command(doc! { "hello": 1 }).await {
        Err(err) if matches!(err.kind.as_ref(), ErrorKind::Command(e) if e.code == 59) => {
            admin.run_command(doc! { "isMaster": 1 }).await?
        }
        result => result?,
    };
    Ok(hello.get_str("setName").is_ok_and(|s| !s.is_empty())
        || hello.get_str("msg") == Ok("isdbgrid"))
}

async fn require_transactions(db: &Database) -> mongodb::error::Result<()> {
    if !supports_transactions(db).await? {
        return Err(Error::custom(
            "MongoDB requires a replica set or sharded cluster for this operation",
        ));
    }
    Ok(())
}
