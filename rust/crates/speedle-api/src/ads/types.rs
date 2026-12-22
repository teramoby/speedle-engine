// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Authorization Decision Service (ADS) types mirroring `api/ads/types.go`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::ads::reason::Reason;
use crate::pms::Permission;

pub const EVALUATION_TAKE_EFFECT: &str = "takeEffect";
pub const EVALUATION_CONDITION_FAILED: &str = "conditionFailed";
pub const EVALUATION_IGNORED: &str = "ignored";

pub const BUILTIN_ROLE_ANONYMOUS: &str = "anonymous_role";
pub const BUILTIN_ROLE_AUTHENTICATED: &str = "authenticated_role";
pub const BUILTIN_ROLE_EVERYONE: &str = "everyone_role";

pub const BUILTIN_ATTR_REQUEST_USER: &str = "request_user";
pub const BUILTIN_ATTR_REQUEST_GROUPS: &str = "request_groups";
pub const BUILTIN_ATTR_REQUEST_RESOURCE: &str = "request_resource";
pub const BUILTIN_ATTR_REQUEST_ACTION: &str = "request_action";
pub const BUILTIN_ATTR_REQUEST_ENTITY: &str = "request_entity";

pub const BUILTIN_ATTR_REQUEST_TIME: &str = "request_time";
pub const BUILTIN_ATTR_REQUEST_YEAR: &str = "request_year";
pub const BUILTIN_ATTR_REQUEST_MONTH: &str = "request_month";
pub const BUILTIN_ATTR_REQUEST_DAY: &str = "request_day";
pub const BUILTIN_ATTR_REQUEST_HOUR: &str = "request_hour";
pub const BUILTIN_ATTR_REQUEST_WEEKDAY: &str = "request_weekday";

pub const PRINCIPAL_TYPE_USER: &str = "user";
pub const PRINCIPAL_TYPE_GROUP: &str = "group";
pub const PRINCIPAL_TYPE_ROLE: &str = "role";
pub const PRINCIPAL_TYPE_ENTITY: &str = "entity";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum EvaluationStatus {
    #[default]
    #[serde(rename = "")]
    Unset,
    #[serde(rename = "takeEffect")]
    TakeEffect,
    #[serde(rename = "conditionFailed")]
    ConditionFailed,
    #[serde(rename = "ignored")]
    Ignored,
}

impl EvaluationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "",
            Self::TakeEffect => EVALUATION_TAKE_EFFECT,
            Self::ConditionFailed => EVALUATION_CONDITION_FAILED,
            Self::Ignored => EVALUATION_IGNORED,
        }
    }

    pub const fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }
}

impl fmt::Display for EvaluationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EvaluationStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "" => Ok(Self::Unset),
            EVALUATION_TAKE_EFFECT => Ok(Self::TakeEffect),
            EVALUATION_CONDITION_FAILED => Ok(Self::ConditionFailed),
            EVALUATION_IGNORED => Ok(Self::Ignored),
            other => Err(format!("unknown EvaluationStatus {other:?}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Principal {
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub principal_type: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub idd: String,
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{\"type\": \"{}\", \"name\": \"{}\", \"idd\":\"{}\"}}",
            self.principal_type, self.name, self.idd
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Subject {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub principals: Vec<Principal>,
    #[serde(
        rename = "tokenType",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub token_type: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub token: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_false"
    )]
    pub asserted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RequestContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(
        rename = "serviceName",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub service_name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub resource: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub action: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub attributes: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EvaluatedCondition {
    #[serde(
        rename = "conditionExpression",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub condition_expression: String,
    #[serde(
        rename = "evaluationResult",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub evaluation_result: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EvaluatedPolicy {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "EvaluationStatus::is_unset"
    )]
    pub status: EvaluationStatus,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<EvaluatedCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EvaluatedRolePolicy {
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "EvaluationStatus::is_unset"
    )]
    pub status: EvaluationStatus,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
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
    /// Preserves the singular `"resourceExpression"` JSON tag from `api/ads/types.go`.
    #[serde(
        rename = "resourceExpression",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub resource_expressions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<EvaluatedCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EvaluationResult {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub allowed: bool,
    #[serde(default)]
    pub reason: Reason,
    #[serde(
        rename = "requestContext",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub request_ctx: Option<RequestContext>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub attributes: BTreeMap<String, Value>,
    #[serde(
        rename = "grantedRoles",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub granted_roles: Vec<String>,
    #[serde(
        rename = "rolePolicies",
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub role_policies: Vec<EvaluatedRolePolicy>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub policies: Vec<EvaluatedPolicy>,
}
