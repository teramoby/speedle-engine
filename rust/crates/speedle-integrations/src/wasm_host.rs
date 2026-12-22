//! Per-evaluation host callbacks with no global registration or HTTP fallback.
//! This is the Rust side of the WASM host contract. The integrations crate
//! itself also links native transports. A browser binding can use the same
//! trait with the WASM build of speedle-eval.
//!
//! Supply function declarations separately because SPDL only declares policies.
//! The evaluator validates argument and return types, handles caching, and
//! propagates callback failures, including failures inside deny conditions.

use serde_json::Value;
use speedle_api::{
    ads::{Diagnose, EvaluationResult, RequestContext},
    ext::CustomerFunctionRequest,
    pms::{Function, PolicyStore, Service},
    ErrorCode, Result, SpeedleError,
};
use speedle_eval::{new_from_policy_store_with_options, EvaluatorOptions, ExpressionCache};
use std::{collections::HashSet, sync::Arc};

/// The callback receives the function descriptor and a request whose params
/// are always a list. Return the unwrapped JSON value or a Speedle error.
#[derive(Clone)]
pub struct HostFunctionCaller(Arc<dyn speedle_eval::HostFunctionCaller>);

impl HostFunctionCaller {
    pub fn new(
        callback: impl Fn(&Function, &CustomerFunctionRequest) -> Result<Value> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(callback))
    }
}

impl speedle_eval::HostFunctionCaller for HostFunctionCaller {
    fn call(&self, function: &Function, request: &CustomerFunctionRequest) -> Result<Value> {
        self.0.call(function, request)
    }
}

fn invalid(message: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::InvalidRequest, message)
}

fn parse_document(text: &str, service_name: &str) -> Result<PolicyStore> {
    let mut lines = text
        .lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim()))
        .filter(|(_, s)| !s.is_empty() && !s.starts_with('#') && !s.starts_with("//"))
        .peekable();
    if lines
        .clone()
        .filter(|(_, line)| !line.starts_with('['))
        .take(501)
        .count()
        > 500
    {
        return Err(invalid("expected at most 500 SPDL statements"));
    }
    if lines.peek().is_some_and(|(_, s)| s.starts_with('[')) {
        return speedle_pdl::parse_spdl_str(text, "host.spdl");
    }
    let mut service = Service {
        name: service_name.to_owned(),
        ..Default::default()
    };
    for (number, line) in lines {
        let id = format!("line-{number}");
        let name = format!("Line {number}");
        if let Ok(mut role) = speedle_pdl::parse_role_policy(line) {
            role.id = id;
            role.name = name;
            service.role_policies.push(role);
        } else {
            let mut policy = speedle_pdl::parse_policy(line)
                .map_err(|err| invalid(format!("line {number}: {err}")))?;
            policy.id = id;
            policy.name = name;
            service.policies.push(policy);
        }
    }
    Ok(PolicyStore {
        services: vec![service],
        ..Default::default()
    })
}

fn check_limits(store: &PolicyStore) -> Result<()> {
    if store
        .services
        .iter()
        .all(|s| s.policies.is_empty() && s.role_policies.is_empty())
    {
        return Err(invalid("expected at least one SPDL statement"));
    }
    let cache = ExpressionCache::default();
    for s in &store.services {
        let mut conditions = s
            .policies
            .iter()
            .map(|p| &p.condition)
            .chain(s.role_policies.iter().map(|p| &p.condition));
        if conditions.any(|expr| expr.len() > 4096) {
            return Err(invalid("condition exceeds 4096 bytes"));
        }
        let patterns = s
            .policies
            .iter()
            .flat_map(|p| &p.permissions)
            .map(|p| &p.resource_expression)
            .chain(s.role_policies.iter().flat_map(|p| &p.resource_expressions));
        for pattern in patterns.filter(|s| !s.is_empty()) {
            if pattern.len() > 1024 {
                return Err(invalid("resource expression exceeds 1024 bytes"));
            }
            cache
                .match_string(pattern, "")
                .map_err(|e| invalid(e.to_string()))?;
        }
    }
    Ok(())
}

/// Evaluate one complete SPDL store or a playground list of mixed policy
/// and role statements. Bare statements use the request service (default
/// `playground`) and line-based IDs. The returned diagnostic includes the
/// decision, reason, evaluated policies, roles and effective attributes.
/// Unlike a browser JSON wrapper, this API takes already typed values.
pub async fn eval_spdl_with_host(
    spdl: &str,
    request: &RequestContext,
    functions: Vec<Function>,
    host: impl speedle_eval::HostFunctionCaller + 'static,
) -> Result<EvaluationResult> {
    if spdl.len() > 256 * 1024 {
        return Err(invalid("SPDL exceeds 256 KiB"));
    }
    if request.resource.trim().is_empty() || request.action.trim().is_empty() {
        return Err(invalid("resource and action are required"));
    }
    if let Some(subject) = &request.subject {
        if subject.asserted || !subject.token_type.is_empty() || !subject.token.is_empty() {
            return Err(invalid("host evaluation does not support token assertion"));
        }
        if subject.principals.len() > 200
            || subject.principals.iter().any(|p| {
                p.name.is_empty()
                    || !matches!(p.principal_type.as_str(), "user" | "group" | "entity")
            })
        {
            return Err(invalid(
                "expected at most 200 named user, group or entity principals",
            ));
        }
    }
    for (key, value) in &request.attributes {
        if key.starts_with("request_")
            || key.len() > 255
            || !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !key.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
        {
            return Err(invalid(format!("invalid or reserved attribute {key:?}")));
        }
        // Reject nested or null data before cloning caller-provided JSON.
        let valid = match value {
            Value::Array(items) => match items.first() {
                None => true,
                Some(Value::String(_)) => items.iter().all(Value::is_string),
                Some(Value::Bool(_)) => items.iter().all(Value::is_boolean),
                Some(Value::Number(_)) => items.iter().all(Value::is_number),
                _ => false,
            },
            _ => value.is_string() || value.is_boolean() || value.is_number(),
        };
        if !valid {
            return Err(invalid(format!(
                "expected a scalar or homogeneous list for {key:?}"
            )));
        }
    }
    let mut names = HashSet::new();
    for f in &functions {
        if f.name.trim().is_empty() || !names.insert(&f.name) {
            return Err(invalid("expected unique, non-empty function names"));
        }
        f.validate_type_declarations()?;
    }
    let mut ctx = request.clone();
    if ctx.service_name.is_empty() {
        ctx.service_name = "playground".into();
    }
    let mut store = parse_document(spdl, &ctx.service_name)?;
    check_limits(&store)?;
    store.functions = functions;
    let options = EvaluatorOptions::default().with_host_function_caller(Arc::new(host));
    let eval = new_from_policy_store_with_options(store, options)?;
    let mut result = eval.diagnose(&ctx).await?;
    result.granted_roles.sort();
    Ok(result)
}
