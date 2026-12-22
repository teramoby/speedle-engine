use super::{
    bson_model::{
        decode_function, decode_service, encode_function, encode_policy, encode_role_policy,
        encode_service, IdMode,
    },
    run,
    snapshot::find,
    validate_function, MongoStore, CRUD_TIMEOUT,
};
use async_trait::async_trait;
use bson::{doc, Document};
use futures::TryStreamExt;
use mongodb::{error::Error, Collection};
use serde::Deserialize;
use speedle_api::{
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, RolePolicy,
        RolePolicyManager, Service, ServiceManager,
    },
    suid::Suid,
    ErrorCode, Result, SpeedleError,
};
use std::{collections::BTreeMap, time::Duration};

const LIST_LIMIT: Duration = Duration::from_secs(2);
const POLICIES: &str = "policies";
const ROLE_POLICIES: &str = "rolepolicies";

fn missing(kind: &str, name: &str) -> SpeedleError {
    SpeedleError::new(
        ErrorCode::EntityNotFound,
        format!("{kind} {name:?} is not found"),
    )
}

// Match Go's strings.Split(filter, " "), including empty fields. Aggregation
// treats strings beginning with '$' as paths unless they are wrapped in $literal.
fn name_filter(filter: &str, path: &str) -> Document {
    let mut words = filter.split(' ');
    let all = doc! { "$eq": [1, 1] };
    if words.next() != Some("name") {
        return all;
    }
    let operator = words.next();
    let target = doc! { "$literal": words.next().unwrap_or_default() };
    let value = doc! { "$ifNull": [path, ""] };
    match operator {
        Some("pr") => doc! { "$ne": [value, ""] },
        Some("eq") => doc! { "$eq": [value, target] },
        Some("co") => doc! { "$gte": [{"$indexOfBytes": [value, target]}, 0] },
        Some("sw") => doc! { "$eq": [0, {"$indexOfBytes": [value, target]}] },
        Some("gt") => doc! { "$gt": [value, target] },
        Some("ge") => doc! { "$gte": [value, target] },
        Some("lt") => doc! { "$lt": [value, target] },
        Some("le") => doc! { "$lte": [value, target] },
        _ => all,
    }
}

async fn insert(
    collection: Collection<Document>,
    kind: &str,
    name: &str,
    document: Document,
) -> Result<()> {
    match run(CRUD_TIMEOUT, async move {
        collection.insert_one(document).await
    })
    .await
    {
        Err(e) if e.code() == ErrorCode::EntityAlreadyExists => Err(SpeedleError::new(
            e.code(),
            format!("{kind} {name:?} already exists"),
        )),
        result => result.map(|_| ()),
    }
}

async fn get<T: Send + 'static>(
    collection: Collection<Document>,
    kind: &str,
    name: &str,
    decode: fn(Document) -> bson::de::Result<T>,
) -> Result<T> {
    let query = doc! {"_id": name};
    run(CRUD_TIMEOUT, async move {
        collection
            .find_one(query)
            .await?
            .map(decode)
            .transpose()
            .map_err(Error::from)
    })
    .await?
    .ok_or_else(|| missing(kind, name))
}

async fn delete(collection: Collection<Document>, kind: &str, name: &str) -> Result<()> {
    let query = doc! { "_id": name };
    let result = run(
        CRUD_TIMEOUT,
        async move { collection.delete_one(query).await },
    )
    .await?;
    if result.deleted_count == 0 {
        return Err(missing(kind, name));
    }
    Ok(())
}

async fn delete_all(collection: Collection<Document>) -> Result<()> {
    run(CRUD_TIMEOUT, async move {
        collection.delete_many(doc! {}).await
    })
    .await
    .map(|_| ())
}

async fn count(collection: Collection<Document>) -> Result<i64> {
    let n = run(CRUD_TIMEOUT, async move {
        collection.count_documents(doc! {}).await
    })
    .await?;
    i64::try_from(n).map_err(|_| super::store_error("MongoDB document count exceeds i64"))
}

#[async_trait]
impl FunctionManager for MongoStore {
    async fn create_function(&self, function: &Function) -> Result<Function> {
        validate_function(function)?;
        insert(
            self.functions(),
            "function",
            &function.name,
            encode_function(function),
        )
        .await?;
        Ok(function.clone())
    }

    async fn delete_function(&self, name: &str) -> Result<()> {
        delete(self.functions(), "function", name).await
    }

    async fn delete_functions(&self) -> Result<()> {
        delete_all(self.functions()).await
    }

    async fn get_function(&self, name: &str) -> Result<Function> {
        get(self.functions(), "function", name, decode_function).await
    }

    async fn list_all_functions(&self, filter: &str) -> Result<Vec<Function>> {
        let query = doc! { "$expr": name_filter(filter, "$_id") };
        run(
            CRUD_TIMEOUT,
            find(self.functions(), query, None, decode_function),
        )
        .await
    }

    async fn get_function_count(&self) -> Result<i64> {
        count(self.functions()).await
    }
}

fn size(field: &str) -> Document {
    doc! { "$size": { "$ifNull": [format!("${field}"), []] } }
}

#[derive(Deserialize)]
struct Counts {
    #[serde(rename = "_id")]
    name: String,
    #[serde(rename = "policyCount")]
    policies: i64,
    #[serde(rename = "rolepolicyCount")]
    roles: i64,
}

impl MongoStore {
    /// Filter on the service name (stored as _id). The ServiceManager trait
    /// exposes only the unfiltered list.
    pub async fn list_services(&self, filter: &str) -> Result<Vec<Service>> {
        let query = if filter.is_empty() {
            doc! {}
        } else {
            doc! { "$expr": name_filter(filter, "$_id") }
        };
        run(
            CRUD_TIMEOUT,
            find(self.services(), query, None, decode_service),
        )
        .await
    }

    async fn aggregate<T: Send + 'static>(
        &self,
        pipeline: Vec<Document>,
        max_time: Duration,
        decode: fn(Document) -> bson::de::Result<T>,
    ) -> Result<Vec<T>> {
        let collection = self.services();
        run(CRUD_TIMEOUT, async move {
            let mut cursor = collection.aggregate(pipeline).max_time(max_time).await?;
            let mut rows = Vec::new();
            while let Some(document) = cursor.try_next().await? {
                rows.push(decode(document)?);
            }
            Ok(rows)
        })
        .await
    }
}

#[async_trait]
impl ServiceManager for MongoStore {
    async fn create_service(&self, service: &Service) -> Result<()> {
        insert(
            self.services(),
            "service",
            &service.name,
            encode_service(service, IdMode::Create),
        )
        .await
    }

    async fn delete_service(&self, name: &str) -> Result<()> {
        delete(self.services(), "service", name).await
    }

    async fn delete_services(&self) -> Result<()> {
        delete_all(self.services()).await
    }

    async fn get_service(&self, name: &str) -> Result<Service> {
        get(self.services(), "service", name, decode_service).await
    }

    async fn list_all_services(&self) -> Result<Vec<Service>> {
        self.list_services("").await
    }

    async fn get_service_count(&self) -> Result<i64> {
        count(self.services()).await
    }

    async fn get_service_names(&self) -> Result<Vec<String>> {
        self.aggregate(vec![doc! { "$project": { "_id": 1 } }], LIST_LIMIT, |d| {
            decode_service(d).map(|s| s.name)
        })
        .await
    }

    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>> {
        let pipeline = vec![
            doc! { "$match": {} },
            doc! { "$project": {
                "policyCount": size(POLICIES),
                "rolepolicyCount": size(ROLE_POLICIES),
                "count": { "$sum": [size(POLICIES), size(ROLE_POLICIES)] }
            } },
        ];
        let rows = self
            .aggregate(pipeline, CRUD_TIMEOUT, bson::from_document::<Counts>)
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.name,
                    PolicyAndRolePolicyCount {
                        policy_count: row.policies,
                        role_policy_count: row.roles,
                    },
                )
            })
            .collect())
    }
}

impl MongoStore {
    async fn filtered(
        &self,
        name: &str,
        field: &str,
        condition: Document,
        limit: Duration,
    ) -> Result<Service> {
        let pipeline = vec![
            doc! { "$match": { "_id": name } },
            doc! { "$project": { field: { "$filter": {
                "input": format!("${field}"), "as": "p", "cond": condition
            } } } },
        ];
        self.aggregate(pipeline, limit, decode_service)
            .await?
            .pop()
            .ok_or_else(|| missing("service", name))
    }

    async fn policy_count(&self, name: &str, field: &str) -> Result<i64> {
        #[derive(Deserialize)]
        struct Count {
            policycount: i64,
        }
        let query = if name.is_empty() {
            doc! {}
        } else {
            doc! { "_id": name }
        };
        let pipeline = vec![
            doc! { "$match": query },
            doc! { "$project": { "policycount": size(field) } },
        ];
        let counts = self
            .aggregate(pipeline, CRUD_TIMEOUT, |d| {
                bson::from_document::<Count>(d).map(|row| row.policycount)
            })
            .await?;
        if counts.is_empty() && !name.is_empty() {
            return Err(missing("service", name));
        }
        Ok(counts.into_iter().sum())
    }

    async fn update_array(&self, name: &str, field: &str, value: Document) -> Result<bool> {
        let collection = self.services();
        let query = doc! { "_id": name };
        let pipeline = vec![doc! { "$set": { field: value } }];
        let result = run(CRUD_TIMEOUT, async move {
            collection.update_one(query, pipeline).await
        })
        .await?;
        if result.matched_count == 0 {
            return Err(missing("service", name));
        }
        Ok(result.modified_count != 0)
    }

    async fn append(&self, name: &str, field: &str, item: Document) -> Result<()> {
        // Atomic append also works on legacy documents with an explicit null array.
        let value = doc! { "$concatArrays": [
            { "$ifNull": [format!("${field}"), []] }, { "$literal": [item] }
        ] };
        self.update_array(name, field, value).await.map(|_| ())
    }

    async fn remove(&self, name: &str, field: &str, kind: &str, id: Option<&str>) -> Result<()> {
        let path = format!("${field}");
        // Preserve missing and null fields so modified_count reports whether an
        // element was actually removed, even on pre-migration documents.
        let filtered = match id {
            Some(id) => doc! { "$filter": { "input": &path, "as": "p",
                "cond": { "$ne": ["$$p._id", { "$literal": id }] }
            } },
            None => doc! { "$literal": [] },
        };
        let value = doc! { "$cond": [{ "$isArray": &path }, filtered, &path] };
        let changed = self.update_array(name, field, value).await?;
        if let Some(id) = id {
            if !changed {
                return Err(missing(kind, id));
            }
        }
        Ok(())
    }
}

fn by_id(id: &str) -> Document {
    doc! { "$eq": ["$$p._id", { "$literal": id }] }
}

#[async_trait]
impl PolicyManager for MongoStore {
    async fn create_policy(&self, name: &str, policy: &Policy) -> Result<Policy> {
        let id = Suid::new().to_string();
        self.append(name, POLICIES, encode_policy(policy, &id))
            .await?;
        Ok(Policy {
            id,
            ..policy.clone()
        })
    }

    async fn delete_policy(&self, name: &str, id: &str) -> Result<()> {
        self.remove(name, POLICIES, "policy", Some(id)).await
    }

    async fn delete_policies(&self, name: &str) -> Result<()> {
        self.remove(name, POLICIES, "policy", None).await
    }

    async fn get_policy(&self, name: &str, id: &str) -> Result<Policy> {
        self.filtered(name, POLICIES, by_id(id), CRUD_TIMEOUT)
            .await?
            .policies
            .into_iter()
            .next()
            .ok_or_else(|| missing("policy", id))
    }

    async fn list_all_policies(&self, name: &str, filter: &str) -> Result<Vec<Policy>> {
        Ok(self
            .filtered(name, POLICIES, name_filter(filter, "$$p.name"), LIST_LIMIT)
            .await?
            .policies)
    }

    async fn get_policy_count(&self, name: &str) -> Result<i64> {
        self.policy_count(name, POLICIES).await
    }
}

#[async_trait]
impl RolePolicyManager for MongoStore {
    async fn create_role_policy(&self, name: &str, policy: &RolePolicy) -> Result<RolePolicy> {
        let id = Suid::new().to_string();
        self.append(name, ROLE_POLICIES, encode_role_policy(policy, &id))
            .await?;
        Ok(RolePolicy {
            id,
            ..policy.clone()
        })
    }

    async fn delete_role_policy(&self, name: &str, id: &str) -> Result<()> {
        self.remove(name, ROLE_POLICIES, "rolepolicy", Some(id))
            .await
    }

    async fn delete_role_policies(&self, name: &str) -> Result<()> {
        self.remove(name, ROLE_POLICIES, "rolepolicy", None).await
    }

    async fn get_role_policy(&self, name: &str, id: &str) -> Result<RolePolicy> {
        self.filtered(name, ROLE_POLICIES, by_id(id), CRUD_TIMEOUT)
            .await?
            .role_policies
            .into_iter()
            .next()
            .ok_or_else(|| missing("rolepolicy", id))
    }

    async fn list_all_role_policies(&self, name: &str, filter: &str) -> Result<Vec<RolePolicy>> {
        Ok(self
            .filtered(
                name,
                ROLE_POLICIES,
                name_filter(filter, "$$p.name"),
                LIST_LIMIT,
            )
            .await?
            .role_policies)
    }

    async fn get_role_policy_count(&self, name: &str) -> Result<i64> {
        self.policy_count(name, ROLE_POLICIES).await
    }
}
