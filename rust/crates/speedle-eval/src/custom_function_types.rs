use crate::custom_function_error::failure;
use serde_json::Value;
use speedle_api::{pms::Function, Result};

fn scalar(kind: &str, v: &Value) -> bool {
    match kind {
        "string" => v.is_string(),
        "numeric" => v.is_number(),
        "bool" => v.is_boolean(),
        "datetime" => {
            v.is_number()
                || v.as_str()
                    .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())
        }
        _ => false,
    }
}

pub fn custom_function_value_matches(kind: &str, v: &Value) -> bool {
    match kind.strip_suffix("[]") {
        Some(base) => v
            .as_array()
            .is_some_and(|items| items.iter().all(|x| scalar(base, x))),
        None => scalar(kind, v),
    }
}

/// The expression evaluator can flatten list operands. Track all reachable
/// argument boundaries, including empty lists and adjacent same-type lists.
pub fn match_declared_arguments(params: &[String], args: &[Value]) -> bool {
    if !params.iter().any(|p| p.ends_with("[]")) {
        return params.len() == args.len() && params.iter().zip(args).all(|(p, v)| scalar(p, v));
    }
    let mut reachable = vec![false; args.len() + 1];
    reachable[0] = true;
    let mut next = reachable.clone();
    for p in params {
        next.fill(false);
        if let Some(base) = p.strip_suffix("[]") {
            let mut run = false;
            for (i, arg) in args.iter().enumerate() {
                run |= reachable[i];
                next[i] |= run;
                run &= scalar(base, arg);
                next[i + 1] = run || (reachable[i] && custom_function_value_matches(p, arg));
            }
            next[args.len()] |= reachable[args.len()];
        } else {
            for (i, arg) in args.iter().enumerate() {
                next[i + 1] = reachable[i] && scalar(p, arg);
            }
        }
        std::mem::swap(&mut reachable, &mut next);
    }
    reachable[args.len()]
}
pub fn check_custom_function_arguments(f: &Function, args: &[Value]) -> Result<()> {
    if f.params.is_empty() || match_declared_arguments(&f.params, args) {
        return Ok(());
    }
    if f.params.len() != args.len() && !f.params.iter().any(|p| p.ends_with("[]")) {
        return Err(failure(format!(
            "expects {} parameters, got {}",
            f.params.len(),
            args.len()
        )));
    }
    for (i, (p, v)) in f.params.iter().zip(args).enumerate() {
        if !custom_function_value_matches(p, v) {
            return Err(failure(format!(
                "parameter {} has wrong type, want {p}",
                i + 1
            )));
        }
    }
    Err(failure(format!(
        "arguments ({}) do not match the declared parameter types [{}]",
        args.len(),
        f.params.join(", ")
    )))
}
pub fn check_custom_function_result(f: &Function, result: &Value) -> Result<()> {
    if f.result.is_empty() || custom_function_value_matches(&f.result, result) {
        return Ok(());
    }
    Err(failure(format!("result has wrong type, want {}", f.result)))
}
