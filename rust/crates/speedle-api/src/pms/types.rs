// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! PMS domain types and store change events mirroring `api/pms/types.go`.

use std::collections::BTreeMap;

use futures::channel::mpsc;
use futures::stream::BoxStream;
use serde::{Deserialize, Deserializer, Serialize};

pub const GRANT: &str = "grant";
pub const DENY: &str = "deny";

pub const TYPE_K8S_CLUSTER: &str = "k8s-cluster";
pub const TYPE_APPLICATION: &str = "application";

pub const GLOBAL_SERVICE: &str = "global";

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Permission {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub resource: String,
    #[serde(
        rename = "resourceExpression",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub resource_expression: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Function {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub description: String,
    #[serde(
        rename = "funcURL",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub func_url: String,
    #[serde(
        rename = "localFuncURL",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub local_func_url: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub ca: String,
    #[serde(
        rename = "resultCachable",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_false"
    )]
    pub result_cachable: bool,
    #[serde(
        rename = "resultTTL",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub result_ttl: i64,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub params: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub result: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub effect: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub permissions: Vec<Permission>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub principals: Vec<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub condition: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RolePolicy {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub effect: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub roles: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub principals: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub resources: Vec<String>,
    #[serde(
        rename = "resourceExpressions",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub resource_expressions: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub condition: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Service {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub service_type: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub policies: Vec<Policy>,
    #[serde(
        rename = "rolePolicies",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub role_policies: Vec<RolePolicy>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyStore {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub functions: Vec<Function>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub services: Vec<Service>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyAndRolePolicyCount {
    #[serde(
        rename = "policycount",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub policy_count: i64,
    #[serde(
        rename = "rolePolicycount",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_i64"
    )]
    pub role_policy_count: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum EventType {
    #[default]
    Invalid = 0,
    ServiceDelete = 1,
    ServiceAdd = 2,
    PolicyDelete = 3,
    PolicyAdd = 4,
    RolePolicyDelete = 5,
    RolePolicyAdd = 6,
    FunctionDelete = 7,
    FunctionAdd = 8,
    SyncReload = 9,
    FullReload = 10,
    /// Suspends authorization until a complete reload succeeds.
    StoreUnavailable = 11,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreUpdateData<T> {
    pub service_name: String,
    pub data: T,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncReloadData {
    pub services: Vec<String>,
    pub policies: BTreeMap<i64, String>,
    pub role_policies: BTreeMap<i64, String>,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StoreEventContent {
    #[default]
    None,
    Service(Box<Service>),
    ServiceNames(Vec<String>),
    Policies(Vec<StoreUpdateData<Policy>>),
    RolePolicies(Vec<StoreUpdateData<RolePolicy>>),
    Function(Box<Function>),
    FunctionNames(Vec<String>),
    SyncReload(SyncReloadData),
    FullReload(Option<Box<PolicyStore>>),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoreChangeEvent {
    pub event_type: EventType,
    pub id: i64,
    pub content: StoreEventContent,
}

impl StoreChangeEvent {
    pub fn new(event_type: EventType, id: i64, content: StoreEventContent) -> Self {
        Self {
            event_type,
            id,
            content,
        }
    }

    pub fn full_reload(id: i64, snapshot: Option<PolicyStore>) -> Self {
        Self {
            event_type: EventType::FullReload,
            id,
            content: StoreEventContent::FullReload(snapshot.map(Box::new)),
        }
    }

    pub fn store_unavailable() -> Self {
        Self {
            event_type: EventType::StoreUnavailable,
            id: 0,
            content: StoreEventContent::None,
        }
    }
}

/// Async stream of [`StoreChangeEvent`] notifications from a backing store.
pub type StorageChangeChannel = BoxStream<'static, StoreChangeEvent>;
pub type StorageChangeSender = mpsc::Sender<StoreChangeEvent>;
pub type StorageChangeReceiver = mpsc::Receiver<StoreChangeEvent>;

/// Creates a bounded [`StorageChangeSender`] and [`StorageChangeChannel`] pair.
pub fn storage_change_channel(buffer: usize) -> (StorageChangeSender, StorageChangeChannel) {
    let (tx, rx) = mpsc::channel(buffer);
    (tx, Box::pin(rx))
}
