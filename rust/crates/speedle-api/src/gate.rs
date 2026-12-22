// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Transport-free request routing gate and metadata filtering mirroring `pkg/svcs/gate/`.

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

use crate::ads::{PolicyEvaluator, Reason as EvalReason, RequestContext};
use crate::pms::Permission;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    IsAllowed,
    AllGrantedRoles,
    AllGrantedPermissions,
    Diagnose,
    Discover,
}

impl Operation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IsAllowed => "IsAllowed",
            Self::AllGrantedRoles => "GetAllGrantedRoles",
            Self::AllGrantedPermissions => "GetAllGrantedPermissions",
            Self::Diagnose => "Diagnose",
            Self::Discover => "Discover",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RouteKind {
    /// Continue with the local evaluator.
    #[default]
    Local,
    /// Ask `Gate::forward`; never fall back to local on failure.
    Fallback,
    /// Fail closed without producing an authorization decision.
    Unavailable,
    /// Any unknown route kind (treated as unavailable).
    Other(i32),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Route {
    pub kind: RouteKind,
    pub reason: String,
}

/// Transport-independent result of a forwarded authorization check.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    pub allowed: bool,
    pub reason: EvalReason,
    pub error_message: String,
    pub roles: Vec<String>,
    pub permissions: Vec<Permission>,
    pub metadata: BTreeMap<String, Vec<String>>,
}

/// Public, non-sensitive reason code for an unavailable gate route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnavailableError {
    pub reason: String,
}

impl UnavailableError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl fmt::Display for UnavailableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl Error for UnavailableError {}

/// Extracts the public reason from `err`, searching the `source()` chain for [`UnavailableError`].
/// Defaults to `"fallback_unavailable"`.
pub fn reason(err: &(dyn Error + 'static)) -> String {
    let mut current: Option<&(dyn Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(unavailable) = e.downcast_ref::<UnavailableError>() {
            if !unavailable.reason.is_empty() {
                return unavailable.reason.clone();
            }
        }
        current = e.source();
    }
    "fallback_unavailable".to_string()
}

/// Audit event containing no subject, token, credential, or request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub operation: Operation,
    pub service_name: String,
    pub route: RouteKind,
    pub reason: String,
    pub allowed: bool,
}

#[async_trait]
pub trait Auditor: Send + Sync {
    async fn audit(&self, event: Event);
}

#[async_trait]
pub trait Gate: Send + Sync {
    fn route(&self, service_name: &str) -> Route;

    async fn forward(
        &self,
        op: Operation,
        request: &RequestContext,
    ) -> std::result::Result<Option<Response>, Box<dyn Error + Send + Sync>>;

    fn as_auditor(&self) -> Option<&dyn Auditor> {
        None
    }
}

pub trait GateProvider: Send + Sync {
    fn request_gate(&self) -> Option<Arc<dyn Gate>>;
}

/// Discovers an evaluator's gate, then its backing distribution store's gate.
pub fn of(evaluator: &dyn PolicyEvaluator) -> Option<Arc<dyn Gate>> {
    if let Some(provider) = evaluator.as_gate_provider() {
        return provider.request_gate();
    }
    evaluator.distribution_store_gate()
}

/// Shares routing, fail-closed error mapping, and audit semantics across REST and gRPC.
/// Returns `(response, handled, error)`. When `handled` is `false`, the caller must
/// evaluate locally.
pub async fn dispatch(
    gate: Option<&dyn Gate>,
    op: Operation,
    request: &RequestContext,
) -> (Option<Response>, bool, Option<UnavailableError>) {
    let Some(gate) = gate else {
        return (None, false, None);
    };
    let route = gate.route(&request.service_name);
    if route.kind == RouteKind::Local {
        return (None, false, None);
    }

    let (response, err): (Option<Response>, Option<UnavailableError>) =
        if route.kind != RouteKind::Fallback {
            (None, Some(UnavailableError::new(route.reason)))
        } else if !matches!(
            op,
            Operation::IsAllowed | Operation::AllGrantedRoles | Operation::AllGrantedPermissions
        ) {
            (
                None,
                Some(UnavailableError::new("fallback_unavailable")),
            )
        } else {
            match gate.forward(op, request).await {
                Err(forward_err) => (
                    None,
                    Some(UnavailableError::new(reason(forward_err.as_ref()))),
                ),
                Ok(None) => (
                    None,
                    Some(UnavailableError::new("fallback_unavailable")),
                ),
                Ok(Some(mut resp)) => {
                    if !resp.error_message.is_empty() {
                        resp.allowed = false;
                        resp.reason = EvalReason::ErrorInEvaluation;
                    }
                    (Some(resp), None)
                }
            }
        };

    if let Some(auditor) = gate.as_auditor() {
        let mut event = Event {
            operation: op,
            service_name: request.service_name.clone(),
            route: route.kind,
            reason: String::new(),
            allowed: false,
        };
        if let Some(ref e) = err {
            event.reason = reason(e);
        }
        if let Some(ref resp) = response {
            event.allowed = resp.allowed;
            if !resp.error_message.is_empty() {
                event.reason = "evaluation_error".to_string();
            }
        }
        auditor.audit(event).await;
    }

    (response, true, err)
}

const BLOCKED_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "content-length",
    "content-type",
    "content-encoding",
    "content-range",
    "content-md5",
    "digest",
    "content-digest",
    "repr-digest",
    "etag",
    "last-modified",
    "accept-ranges",
    "content-disposition",
    "content-location",
    "content-language",
    "cache-control",
    "retry-after",
    "x-speedle-decision-source",
    "speedle-principals",
    "www-authenticate",
    "date",
    "server",
];

/// Returns an independent, lower-cased copy of response metadata suitable for both
/// REST headers and gRPC header metadata, excluding hop-by-hop, framing, cookies,
/// service-owned headers, and invalid gRPC keys/values.
pub fn filter_metadata(
    values: Option<&BTreeMap<String, Vec<String>>>,
) -> Option<BTreeMap<String, Vec<String>>> {
    let values = values?;
    let mut blocked: HashSet<String> = BLOCKED_HEADERS.iter().map(|s| (*s).to_string()).collect();

    for (key, entries) in values {
        if key.eq_ignore_ascii_case("connection") {
            for entry in entries {
                for name in entry.split(',') {
                    blocked.insert(name.trim().to_ascii_lowercase());
                }
            }
        }
    }

    let mut result: Option<BTreeMap<String, Vec<String>>> = None;
    for (key, entries) in values {
        let lower = key.to_ascii_lowercase();
        if blocked.contains(&lower)
            || lower.starts_with("grpc-")
            || lower.ends_with("-bin")
            || !valid_metadata_key(&lower)
        {
            continue;
        }
        for value in entries {
            if !valid_metadata_value(value) {
                continue;
            }
            result
                .get_or_insert_with(BTreeMap::new)
                .entry(lower.clone())
                .or_default()
                .push(value.clone());
        }
    }
    result
}

fn valid_metadata_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.'))
}

fn valid_metadata_value(value: &str) -> bool {
    value.bytes().all(|b| (b' '..=b'~').contains(&b))
}
