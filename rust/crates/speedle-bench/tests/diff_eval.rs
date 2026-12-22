//! Differential test: ADS authorization evaluation. Go `eval.NewFromFile` vs
//! Rust `speedle_eval::new_from_file`, comparing `IsAllowed` (allowed, reason,
//! error), `GetAllGrantedRoles` and `GetAllGrantedPermissions`.

mod common;

use serde_json::{json, Value};
use speedle_api::ads::{Principal, RequestContext};
use speedle_bench::diff::{null_as_empty, sorted, Tally};
use speedle_bench::harness::{run_json, GO_REF};
use speedle_bench::rustref::{eval_one, load_evaluator, write_store, EvalOut};
use speedle_bench::workload::{generate, request, Spec};
use std::path::Path;

fn p(kind: &str, name: &str) -> Principal {
    Principal { principal_type: kind.into(), name: name.into(), idd: String::new() }
}

fn user(name: &str) -> Vec<Principal> {
    vec![p("user", name)]
}

/// Requests against `tests/fixtures/eval_store.spdl`, each labelled.
fn fixture_cases() -> Vec<(&'static str, RequestContext)> {
    let lib = "library";
    let r = |svc: &str, who: Vec<Principal>, act: &str, res: &str, attrs: Value| request(svc, who, act, res, attrs);
    vec![
        ("rbac reader allowed", r(lib, user("lee"), "read", "/books/1", json!({}))),
        ("rbac reader no write", r(lib, user("lee"), "write", "/books/1", json!({}))),
        ("rbac literal resource", r(lib, user("lee"), "read", "/books/.*", json!({}))),
        ("role chain librarian->reader", r(lib, user("mona"), "read", "/books/9", json!({}))),
        ("librarian delete", r(lib, user("mona"), "delete", "/books/9", json!({}))),
        ("role scoped to resource", r(lib, user("nick"), "write", "/books/nick", json!({}))),
        ("role scoped expr resource", r(lib, user("nick"), "write", "/books/nick/ch1", json!({}))),
        ("role scope excludes other", r(lib, user("nick"), "write", "/books/other", json!({}))),
        ("deny user policy beats grant", r(lib, user("mallory"), "read", "/books/1", json!({}))),
        ("deny role policy beats grant", r(lib, user("pat"), "write", "/books/1", json!({}))),
        ("suspended can still read", r(lib, user("pat"), "read", "/books/1", json!({}))),
        ("deny role-policy beats grant", r(lib, user("quinn"), "read", "/books/1", json!({}))),
        ("conditional role true", r(lib, user("olga"), "read", "/books/1", json!({"shift": "day"}))),
        ("conditional role false", r(lib, user("olga"), "read", "/books/1", json!({"shift": "night"}))),
        ("conditional role missing attr", r(lib, user("olga"), "read", "/books/1", json!({}))),
        ("global role policy", r(lib, user("root"), "admin", "/anything", json!({}))),
        ("global group role", r(lib, vec![p("user", "sam"), p("group", "staff")], "read", "/handbook", json!({}))),
        ("global conditional role", r(lib, user("contractor"), "read", "/handbook", json!({"badge": "valid"}))),
        ("global conditional role off", r(lib, user("contractor"), "read", "/handbook", json!({"badge": "x"}))),
        ("group policy", r(lib, vec![p("user", "x"), p("group", "editors")], "write", "/drafts", json!({}))),
        ("group role policy", r(lib, vec![p("group", "readers")], "read", "/books/2", json!({}))),
        ("entity principal", r(lib, vec![p("entity", "/svc/indexer")], "read", "/catalog", json!({}))),
        (
            "idd principal match",
            r(lib, vec![Principal { principal_type: "user".into(), name: "dave".into(), idd: "corp".into() }], "read", "/internal", json!({})),
        ),
        ("idd principal mismatch", r(lib, user("dave"), "read", "/internal", json!({}))),
        ("AND principals both", r(lib, vec![p("user", "erin"), p("group", "auditors")], "read", "/ledger", json!({}))),
        ("AND principals one", r(lib, user("erin"), "read", "/ledger", json!({}))),
        ("everyone_role anonymous", request(lib, vec![], "read", "/public", json!({}))),
        ("everyone_role user", r(lib, user("anyone"), "read", "/public", json!({}))),
        ("authenticated_role user", r(lib, user("anyone"), "read", "/members", json!({}))),
        ("authenticated_role anonymous", request(lib, vec![], "read", "/members", json!({}))),
        ("anonymous_role anonymous", request(lib, vec![], "read", "/anon", json!({}))),
        ("anonymous_role user", r(lib, user("anyone"), "read", "/anon", json!({}))),
        ("abac numeric true", r(lib, user("bob"), "approve", "/orders", json!({"amount": 999}))),
        ("abac numeric false", r(lib, user("bob"), "approve", "/orders", json!({"amount": 1000}))),
        ("abac float", r(lib, user("bob"), "approve", "/orders", json!({"amount": 999.5}))),
        ("abac and bool true", r(lib, user("bob"), "approve", "/orders/big", json!({"amount": 5000, "manager": true}))),
        ("abac and bool false", r(lib, user("bob"), "approve", "/orders/big", json!({"amount": 5000, "manager": false}))),
        ("abac missing attribute", r(lib, user("bob"), "approve", "/orders", json!({}))),
        ("abac in list true", r(lib, user("carol"), "read", "/reports", json!({"dept": "ops", "level": 3}))),
        ("abac in list false", r(lib, user("carol"), "read", "/reports", json!({"dept": "hr", "level": 5}))),
        ("abac regex true", r(lib, user("carol"), "read", "/regex", json!({"email": "c@example.com"}))),
        ("abac regex false", r(lib, user("carol"), "read", "/regex", json!({"email": "c@example.org"}))),
        ("IsSubSet true", r(lib, user("frank"), "read", "/sets", json!({"tags": ["a", "c"]}))),
        ("IsSubSet false", r(lib, user("frank"), "read", "/sets", json!({"tags": ["a", "z"]}))),
        ("Sqrt/Max true", r(lib, user("frank"), "read", "/math", json!({"x": 16}))),
        ("Sqrt/Max false", r(lib, user("frank"), "read", "/math", json!({"x": 4}))),
        ("coalesce fallback", r(lib, user("frank"), "read", "/coalesce", json!({"fallback": 2}))),
        ("coalesce present", r(lib, user("frank"), "read", "/coalesce", json!({"missing": 3, "fallback": 2}))),
        ("bitwise", r(lib, user("frank"), "read", "/bits", json!({"flags": 6}))),
        ("negated regex", r(lib, user("frank"), "read", "/not", json!({"action_name": "list"}))),
        ("builtin request_year", r(lib, user("gina"), "read", "/year", json!({}))),
        ("builtin request_user/groups", r(lib, vec![p("user", "gina"), p("group", "qa")], "read", "/who", json!({}))),
        ("type mismatch attribute", r(lib, user("hank"), "read", "/typed", json!({"amount": "lots"}))),
        ("no applicable policy", r(lib, user("nobody"), "read", "/books/1", json!({}))),
        ("service without match", r("empty", user("lee"), "read", "/books/1", json!({}))),
        ("unknown service", r("nope", user("lee"), "read", "/books/1", json!({}))),
        ("empty action", r(lib, user("lee"), "", "/books/1", json!({}))),
    ]
}

/// Evaluate `cases` against `store` with Go and Rust and tally the results.
fn compare(area: &str, store: &Path, cases: &[(String, RequestContext)]) -> Tally {
    let go = common::GoBins::build(&[GO_REF]);
    let ctxs: Vec<&RequestContext> = cases.iter().map(|(_, c)| c).collect();
    let store_arg = store.to_str().unwrap();
    let go_out: Vec<EvalOut> = run_json(&go.bin("goref"), &["eval", "--store", store_arg], &ctxs).expect("goref eval");
    assert_eq!(go_out.len(), cases.len());
    let ev = load_evaluator(store).expect("rust evaluator");
    let mut tally = Tally::new(area);
    let (mut allowed, mut denied, mut errored) = (0, 0, 0);
    let mut reasons = std::collections::BTreeMap::<String, usize>::new();
    for ((label, ctx), go) in cases.iter().zip(go_out) {
        let rust = eval_one(&ev, ctx);
        let reason = speedle_api::ads::Reason::try_from(go.reason).map_or(go.reason.to_string(), |r| r.to_string());
        *reasons.entry(reason).or_default() += 1;
        match (go.allowed, go.err) {
            (_, true) => errored += 1,
            (true, _) => allowed += 1,
            _ => denied += 1,
        }
        // Go encodes nil slices as null; permission order follows Go map
        // iteration, so permissions are compared as a set.
        let norm = |o: &EvalOut| (o.allowed, o.reason, o.err, null_as_empty(&o.roles), sorted(&null_as_empty(&o.perms)));
        tally.check(label, &norm(&go), &norm(&rust));
    }
    println!("{area}: {} cases (Go: {allowed} allowed, {denied} denied, {errored} errors; reasons {reasons:?})", cases.len());
    tally
}

#[test]
fn fixture_store_evaluation_matches_go() {
    let store = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/eval_store.spdl");
    let cases: Vec<(String, RequestContext)> =
        fixture_cases().into_iter().map(|(l, c)| (l.to_owned(), c)).collect();
    compare("ads-eval-fixture", &store, &cases).finish();
}

#[test]
fn generated_workload_evaluation_matches_go() {
    let w = generate(&Spec { policies: 200, users_per_role: 5, cases: 600, new_policies: 0, seed: 42 });
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store.json");
    write_store(&store, &w.store).unwrap();
    let cases: Vec<(String, RequestContext)> = w
        .cases
        .into_iter()
        .enumerate()
        .map(|(i, c)| (format!("case#{i} {} {} {}", c.subject.as_ref().map_or(String::new(), |s| format!("{:?}", s.principals)), c.action, c.resource), c))
        .collect();
    compare("ads-eval-generated", &store, &cases).finish();
}
