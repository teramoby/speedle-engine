use crate::json;
use serde_json::Value;
use speedle_api::{
    pms::{self, PolicyStore},
    ErrorCode, SpeedleError,
};
use speedle_condexpr::condition;
use std::io::Read;

/// A Go-compatible diagnostic. Locations, when available, are one-based
/// byte coordinates in the original file. Semantic JSON errors identify
/// the service and policy in the message instead.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Diagnostic {
    pub message: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

impl Diagnostic {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            line: None,
            column: None,
        }
    }
}

impl From<Diagnostic> for SpeedleError {
    fn from(error: Diagnostic) -> Self {
        // pkg/pdl uses plain errors, for which pkg/errors.Code returns UnknownError.
        Self::new(ErrorCode::UnknownError, error.message)
    }
}

/// Return the one-based line and byte column, clamping offsets past EOF.
pub fn line_and_column(data: &[u8], offset: usize) -> (usize, usize) {
    let before = &data[..offset.min(data.len())];
    let line = 1 + before.iter().filter(|&&b| b == b'\n').count();
    let col = before.len() + 1
        - before
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
    (line, col)
}

/// Check exactly one JSON store. A read or decoding error returns no store.
/// Semantic errors are collected in store order. Null service and policy
/// entries retain their indices as default values in the Rust store.
pub fn check_json(mut reader: impl Read, name: &str) -> (Option<PolicyStore>, Vec<Diagnostic>) {
    let mut data = Vec::new();
    if let Err(err) = reader.read_to_end(&mut data) {
        return (None, vec![Diagnostic::new(format!("{name}: {err}"))]);
    }
    let mut value = match json::decode(&data) {
        Ok(v) => v,
        Err((offset, reason)) => {
            let (line, column) = line_and_column(&data, offset);
            return (
                None,
                vec![Diagnostic {
                    message: format!("{name}:{line}:{column}: {reason}"),
                    line: Some(line),
                    column: Some(column),
                }],
            );
        }
    };
    let mut errors = Vec::new();
    for (i, service) in entries(&mut value, "services").iter_mut().enumerate() {
        if service.is_null() {
            errors.push(Diagnostic::new(format!("{name}: service {}: null", i + 1)));
            *service = Value::Object(Default::default());
            continue;
        }
        let label = describe("service", service, i);
        let location = format!("{name}: {label}");
        if service["name"].as_str().unwrap_or_default().is_empty() {
            errors.push(Diagnostic::new(format!("{location}: no name")));
        }
        for (key, kind, required) in [
            ("policies", "policy", "permissions"),
            ("rolePolicies", "role policy", "roles"),
        ] {
            for (j, policy) in entries(service, key).iter_mut().enumerate() {
                let label = describe(kind, policy, j);
                let mut report = |problem: &str| {
                    errors.push(Diagnostic::new(format!("{location} {label}: {problem}")))
                };
                if policy.is_null() {
                    report("null");
                    *policy = Value::Object(Default::default());
                    continue;
                }
                let effect = policy["effect"].as_str().unwrap_or_default();
                if !matches!(effect, pms::GRANT | pms::DENY) {
                    report(&format!(
                        "effect {} is neither \"grant\" nor \"deny\"",
                        json::quoted(effect)
                    ));
                }
                if !policy[required]
                    .as_array()
                    .is_some_and(|items| !items.is_empty())
                {
                    report(&format!("no {required}"));
                }
                if let Err(err) = condition::check(policy["condition"].as_str().unwrap_or_default())
                {
                    report(&err.to_string());
                }
            }
        }
    }
    match serde_json::from_value(value) {
        Ok(store) => (Some(store), errors),
        Err(err) => (None, vec![Diagnostic::new(format!("{name}: {err}"))]),
    }
}

/// String counterpart of [`check_json`].
pub fn check_json_str(text: &str, name: &str) -> (Option<PolicyStore>, Vec<Diagnostic>) {
    check_json(text.as_bytes(), name)
}

fn entries<'a>(object: &'a mut Value, key: &str) -> &'a mut [Value] {
    object
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .map(Vec::as_mut_slice)
        .unwrap_or_default()
}

fn describe(kind: &str, object: &Value, index: usize) -> String {
    match object["name"].as_str() {
        Some(name) if !name.is_empty() => format!("{kind} {}", json::quoted(name)),
        _ => format!("{kind} {}", index + 1),
    }
}
