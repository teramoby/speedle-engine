//! Rust counterpart of `testdata/goref`: identical inputs, identical output
//! shapes, so differential tests can compare JSON values directly.

use crate::exec::block_on;
use crate::stats::{run_par, Stats};
use crate::workload::{ParseIn, Workload};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use speedle_api::ads::{PolicyEvaluator, RequestContext};
use speedle_api::pms::{PolicyManager, PolicyStore};
use speedle_eval::PolicyEvalImpl;
use speedle_store_file::FileStore;
use std::path::Path;

/// Same shape as Go's `parseOut`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParseOut {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub value: Value,
}

/// Same shape as Go's `evalOut`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalOut {
    pub allowed: bool,
    pub reason: i32,
    pub err: bool,
    pub roles: Value,
    pub perms: Value,
}

/// Parse one statement; errors carry Go's parser text (`SpeedleError::message`).
pub fn parse_one(input: &ParseIn) -> ParseOut {
    let value = if input.kind == "rolepolicy" {
        speedle_pdl::parse_role_policy(&input.text).map(|p| serde_json::to_value(p).unwrap())
    } else {
        speedle_pdl::parse_policy(&input.text).map(|p| serde_json::to_value(p).unwrap())
    };
    match value {
        Ok(value) => ParseOut { ok: true, err: String::new(), value },
        Err(e) => ParseOut { ok: false, err: e.message().to_owned(), value: Value::Null },
    }
}

/// Load an evaluator from a JSON or `.spdl` file, without watching.
pub fn load_evaluator(path: &Path) -> Result<PolicyEvalImpl> {
    block_on(speedle_eval::new_from_file(path, false))
        .map_err(|e| anyhow::anyhow!("load {}: {e}", path.display()))
}

/// Evaluate one request the way Go's `evalOne` does: decision, sorted granted
/// roles and granted permissions.
pub fn eval_one(ev: &PolicyEvalImpl, ctx: &RequestContext) -> EvalOut {
    let d = block_on(ev.is_allowed(ctx));
    let mut roles = block_on(ev.get_all_granted_roles(ctx)).unwrap_or_default();
    roles.sort();
    let perms = block_on(ev.get_all_granted_permissions(ctx)).unwrap_or_default();
    EvalOut {
        allowed: d.allowed,
        reason: d.reason.code(),
        err: d.error.is_some(),
        roles: serde_json::to_value(roles).unwrap(),
        perms: serde_json::to_value(perms).unwrap(),
    }
}

/// Run one benchmark kind in-process. Mirrors `goref bench`.
pub fn bench(kind: &str, w: &Workload, iters: usize, threads: usize, dir: &Path) -> Result<Stats> {
    match kind {
        "parse" => {
            if w.parse.is_empty() {
                bail!("workload has no parse inputs");
            }
            for i in 0..iters / 10 + 1 {
                std::hint::black_box(parse_one(&w.parse[i % w.parse.len()]));
            }
            Ok(run_par(iters, threads, |i| {
                std::hint::black_box(parse_one(&w.parse[i % w.parse.len()]));
            }))
        }
        "eval" => {
            if w.cases.is_empty() {
                bail!("workload has no cases");
            }
            let path = dir.join("rust-eval-store.json");
            write_store(&path, &w.store)?;
            let ev = load_evaluator(&path)?;
            for i in 0..iters / 10 + 1 {
                std::hint::black_box(block_on(ev.is_allowed(&w.cases[i % w.cases.len()])));
            }
            Ok(run_par(iters, threads, |i| {
                std::hint::black_box(block_on(ev.is_allowed(&w.cases[i % w.cases.len()])));
            }))
        }
        // Rust-only diagnostic: same as `eval`, but the evaluator's clock is a
        // constant, isolating the per-request `chrono::Local::now()` cost.
        "eval-fixed-clock" => {
            let options = speedle_eval::EvaluatorOptions::default();
            let fixed = (options.clock)();
            let options = options.with_clock(std::sync::Arc::new(move || fixed));
            let ev = speedle_eval::new_from_policy_store_with_options(w.store.clone(), options)
                .map_err(|e| anyhow::anyhow!("build evaluator: {e}"))?;
            for i in 0..iters / 10 + 1 {
                std::hint::black_box(block_on(ev.is_allowed(&w.cases[i % w.cases.len()])));
            }
            Ok(run_par(iters, threads, |i| {
                std::hint::black_box(block_on(ev.is_allowed(&w.cases[i % w.cases.len()])));
            }))
        }
        _ => bench_store(kind, w, iters, dir),
    }
}

/// Write a policy store as JSON (the same bytes are given to Go).
pub fn write_store(path: &Path, store: &PolicyStore) -> Result<()> {
    std::fs::write(path, serde_json::to_vec(store)?).with_context(|| format!("write {}", path.display()))
}

fn bench_store(kind: &str, w: &Workload, iters: usize, dir: &Path) -> Result<Stats> {
    let path = dir.join(format!("rust-store-{kind}.json"));
    write_store(&path, &w.store)?;
    // FileStore offloads file I/O to `spawn_blocking`, so it needs a runtime.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let store = rt.block_on(async { FileStore::open(path.clone()) })?;
    let svc = w.service.as_str();
    let must = |r: speedle_api::Result<()>| r.unwrap_or_else(|e| panic!("{kind}: {e}"));
    let stats = match kind {
        "store-create" => run_par(iters, 1, |i| {
            let p = &w.new_policies[i % w.new_policies.len()];
            must(rt.block_on(store.create_policy(svc, p)).map(drop));
        }),
        "store-get" => run_par(iters, 1, |i| {
            let id = &w.policy_ids[i % w.policy_ids.len()];
            must(rt.block_on(store.get_policy(svc, id)).map(drop));
        }),
        "store-list" => run_par(iters, 1, |_| {
            must(rt.block_on(store.list_all_policies(svc, "")).map(drop));
        }),
        "store-delete" => run_par(iters.min(w.policy_ids.len()), 1, |i| {
            must(rt.block_on(store.delete_policy(svc, &w.policy_ids[i])));
        }),
        other => bail!("unknown bench kind {other}"),
    };
    Ok(stats)
}
