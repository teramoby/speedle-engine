use super::{
    bson_model::{decode_function, decode_service, encode_function, encode_service, IdMode},
    require_transactions, run, supports_transactions, validate_function, MongoStore, FUNCTIONS,
    SERVICES, SNAPSHOT_TIMEOUT, STORE_TYPE,
};
use async_trait::async_trait;
use bson::{doc, Document, RawDocumentBuf};
use futures::{FutureExt, TryStreamExt};
use mongodb::{
    error::{Error, Result as MongoResult},
    options::ReadConcern,
    ClientSession, Collection, Database,
};
use speedle_api::{
    pms::{PolicyStore, StoreManager},
    ErrorCode, Result, SpeedleError,
};
use tokio::time::Instant;

pub(super) async fn find<T>(
    collection: Collection<Document>,
    query: Document,
    session: Option<&mut ClientSession>,
    decode: fn(Document) -> bson::de::Result<T>,
) -> MongoResult<Vec<T>> {
    let find = collection.find(query);
    let convert = |d| decode(d).map_err(Error::from);
    if let Some(session) = session {
        let mut cursor = find.session(&mut *session).await?;
        cursor
            .stream(session)
            .and_then(|d| futures::future::ready(convert(d)))
            .try_collect()
            .await
    } else {
        find.await?
            .and_then(|d| futures::future::ready(convert(d)))
            .try_collect()
            .await
    }
}

async fn read(db: &Database, mut session: Option<&mut ClientSession>) -> MongoResult<PolicyStore> {
    let services = find(
        db.collection(SERVICES),
        doc! {},
        session.as_deref_mut(),
        decode_service,
    )
    .await?;
    let functions = find(db.collection(FUNCTIONS), doc! {}, session, decode_function).await?;
    Ok(PolicyStore {
        services,
        functions,
    })
}

fn raw(document: Document) -> Result<RawDocumentBuf> {
    bson::to_raw_document_buf(&document).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::SerializationError,
            "cannot encode MongoDB snapshot",
        )
    })
}

struct Replacement {
    db: Database,
    services: Vec<RawDocumentBuf>,
    functions: Vec<RawDocumentBuf>,
    deadline: Instant,
}

impl Replacement {
    // The driver may retry the callback. Never begin a late retry or allow
    // an expired replacement to proceed to commit.
    fn check_deadline(&self) -> MongoResult<()> {
        if Instant::now() >= self.deadline {
            return Err(Error::custom("MongoDB snapshot write timed out"));
        }
        Ok(())
    }

    async fn replace(&self, session: &mut ClientSession) -> MongoResult<()> {
        let services = self.db.collection::<RawDocumentBuf>(SERVICES);
        let functions = self.db.collection::<RawDocumentBuf>(FUNCTIONS);
        self.check_deadline()?;
        services.delete_many(doc! {}).session(&mut *session).await?;
        functions
            .delete_many(doc! {})
            .session(&mut *session)
            .await?;
        if !self.services.is_empty() {
            services
                .insert_many(&self.services)
                .session(&mut *session)
                .await?;
        }
        if !self.functions.is_empty() {
            functions
                .insert_many(&self.functions)
                .session(session)
                .await?;
        }
        self.check_deadline()
    }
}

#[async_trait]
impl StoreManager for MongoStore {
    fn store_type(&self) -> &str {
        STORE_TYPE
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        let db = self.db.clone();
        run(SNAPSHOT_TIMEOUT, async move {
            if !supports_transactions(&db).await? {
                return read(&db, None).await;
            }
            let mut session = db.client().start_session().await?;
            session
                .start_transaction()
                .read_concern(ReadConcern::snapshot())
                .and_run(db, |session, db| read(db, Some(session)).boxed())
                .await
        })
        .await
    }

    async fn write_policy_store(&self, store: &PolicyStore) -> Result<()> {
        // Validate and serialize once, before either collection can be modified.
        let services = store
            .services
            .iter()
            .map(|s| raw(encode_service(s, IdMode::Restore)))
            .collect::<Result<_>>()?;
        let functions = store
            .functions
            .iter()
            .map(|f| {
                validate_function(f)?;
                raw(encode_function(f))
            })
            .collect::<Result<_>>()?;
        let replacement = Replacement {
            db: self.db.clone(),
            services,
            functions,
            deadline: Instant::now() + SNAPSHOT_TIMEOUT,
        };
        run(SNAPSHOT_TIMEOUT, async move {
            require_transactions(&replacement.db).await?;
            let mut session = replacement.db.client().start_session().await?;
            session
                .start_transaction()
                .and_run(replacement, |session, data| data.replace(session).boxed())
                .await
        })
        .await
    }
}
