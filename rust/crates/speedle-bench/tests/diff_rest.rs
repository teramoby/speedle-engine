//! Differential test: REST responses of the Go and Rust servers.
//!
//! * PMS: one CRUD script (services, policies, role policies, functions,
//!   counts, filters, errors) runs against Go `speedle-pms` and Rust
//!   `speedle-pms`, each on its own empty file store. Status code, content
//!   type and JSON body must match after replacing generated IDs.
//! * ADS: the evaluation fixture cases are POSTed to Go and Rust
//!   `speedle-ads` (`is-allowed`, `all-granted-roles`,
//!   `all-granted-permissions`).
//!
//! `metadata.createtime` timestamps are normalized. Mismatches matching a
//! rule in [`known_divergence`] are reported as known divergences (and listed
//! in `docs/migration/BENCHMARK_REPORT.md`); any other mismatch fails.

mod common;

use serde_json::{json, Value};
use speedle_bench::diff::{finish_all, json_or_text, scrub, sorted, IdMap, Tally};
use speedle_bench::harness::{cargo_build_bins, Http, Server, GO_ADS, GO_PMS};
use std::path::Path;

const PMS: &str = "/policy-mgmt/v1";

/// `(label, method, path, body)`. `{idN}` in a path is the N-th ID that side's
/// server generated.
fn pms_script() -> Vec<(&'static str, &'static str, String, Option<Value>)> {
    let policy = json!({
        "name": "p1", "effect": "grant",
        "permissions": [{"resource": "/books", "actions": ["read", "write"]}],
        "principals": [["user:alice"]]
    });
    let policy2 = json!({
        "name": "reports", "effect": "deny",
        "permissions": [{"resourceExpression": "/reports/.*", "actions": ["delete"]}],
        "principals": [["group:interns"], ["user:bob", "group:temps"]],
        "condition": "hour > 18"
    });
    let role_policy = json!({
        "name": "rp1", "effect": "grant", "roles": ["reader"],
        "principals": ["user:alice"], "resources": ["/books"]
    });
    let function = json!({"name": "isWorkday", "funcURL": "http://127.0.0.1:1/f", "resultCachable": true, "resultTTL": 60});
    let s = |p: &str| format!("{PMS}{p}");
    vec![
        ("list services (empty)", "GET", s("/service"), None),
        ("create service", "POST", s("/service"), Some(json!({"name": "svc1", "type": "application"}))),
        ("create duplicate service", "POST", s("/service"), Some(json!({"name": "svc1", "type": "application"}))),
        ("create service no name", "POST", s("/service"), Some(json!({"type": "application"}))),
        ("create service bad type", "POST", s("/service"), Some(json!({"name": "svc9", "type": "nonsense"}))),
        (
            "create service with policies",
            "POST",
            s("/service"),
            Some(json!({"name": "svc2", "type": "k8s-cluster", "policies": [policy.clone()], "rolePolicies": [role_policy.clone()]})),
        ),
        ("get service", "GET", s("/service/svc1"), None),
        ("get missing service", "GET", s("/service/missing"), None),
        ("list services", "GET", s("/service"), None),
        ("create policy", "POST", s("/service/svc1/policy"), Some(policy.clone())),
        ("create condition policy", "POST", s("/service/svc1/policy"), Some(policy2)),
        ("create policy bad effect", "POST", s("/service/svc1/policy"), Some(json!({"name": "bad", "effect": "maybe"}))),
        ("create policy bad condition", "POST", s("/service/svc1/policy"), Some(json!({"name": "bad", "effect": "grant", "condition": "a >"}))),
        ("create policy missing service", "POST", s("/service/missing/policy"), Some(policy.clone())),
        ("create policy in global", "POST", s("/service/global/policy"), Some(policy.clone())),
        ("create role policy", "POST", s("/service/svc1/role-policy"), Some(role_policy.clone())),
        ("create role policy bad effect", "POST", s("/service/svc1/role-policy"), Some(json!({"name": "x", "effect": "nope", "roles": ["r"]}))),
        ("list policies", "GET", s("/service/svc1/policy"), None),
        ("get policy", "GET", s("/service/svc1/policy/{id3}"), None),
        ("get missing policy", "GET", s("/service/svc1/policy/nope"), None),
        ("filter policies eq", "GET", s("/service/svc1/policy?filter=name%20eq%20p1"), None),
        ("filter policies sw", "GET", s("/service/svc1/policy?filter=name%20sw%20rep"), None),
        ("filter policies bad", "GET", s("/service/svc1/policy?filter=bogus"), None),
        ("list role policies", "GET", s("/service/svc1/role-policy"), None),
        ("get role policy", "GET", s("/service/svc1/role-policy/{id5}"), None),
        ("policy counts", "GET", s("/policy-counts"), None),
        ("create function", "POST", s("/function"), Some(function.clone())),
        ("create duplicate function", "POST", s("/function"), Some(function)),
        ("create function no url", "POST", s("/function"), Some(json!({"name": "nourl"}))),
        ("list functions", "GET", s("/function"), None),
        ("get function", "GET", s("/function/isWorkday"), None),
        ("get missing function", "GET", s("/function/nope"), None),
        ("delete policy", "DELETE", s("/service/svc1/policy/{id3}"), None),
        ("delete deleted policy", "DELETE", s("/service/svc1/policy/{id3}"), None),
        ("delete role policy", "DELETE", s("/service/svc1/role-policy/{id5}"), None),
        ("delete all policies", "DELETE", s("/service/svc1/policy"), None),
        ("list policies after delete", "GET", s("/service/svc1/policy"), None),
        ("delete function", "DELETE", s("/function/isWorkday"), None),
        ("delete all functions", "DELETE", s("/function"), None),
        ("delete service", "DELETE", s("/service/svc1"), None),
        ("delete missing service", "DELETE", s("/service/svc1"), None),
        ("malformed json", "POST", s("/service"), Some(Value::String("{not json".into()))),
        ("unknown route", "GET", s("/nope"), None),
        ("delete all services", "DELETE", s("/service"), None),
        ("list services (final)", "GET", s("/service"), None),
    ]
}

/// One normalized observation: (status, content type, body JSON).
type Obs = (u16, String, Value);

/// Documented Go/Rust differences that are not wire-contract breaks.
fn known_divergence(label: &str, go: &Obs, rust: &Obs) -> Option<String> {
    let err = |o: &Obs| o.2.get("error").and_then(Value::as_str).map(str::to_owned);
    // KD-1: JSON decoder wording (Go encoding/json vs serde_json). Same
    // status, content type, SPDL-0004 code and message prefix.
    if let (Some(g), Some(r)) = (err(go), err(rust)) {
        let prefix = |s: &str| s.split(": ").next().unwrap_or("").to_owned();
        if go.0 == rust.0 && go.1 == rust.1 && g.starts_with("SPDL-0004") && prefix(&g) == prefix(&r) {
            return Some("KD-1 JSON decode error detail text differs (status, code and prefix match)".into());
        }
    }
    // KD-2: unmatched route. Both 404; Go's mux writes a text/plain body.
    if label.starts_with("unknown route") && go.0 == 404 && rust.0 == 404 {
        return Some("KD-2 unknown-route 404 body: Go `404 page not found` text/plain, Rust empty".into());
    }
    // KD-3: policy-counts entry for a service named "" (both servers accept
    // creating one). Go's file store treats "" as "all services" and sums.
    if label.starts_with("policy counts") {
        let strip = |o: &Obs| {
            let mut v = o.clone();
            if let Some(m) = v.2.as_object_mut() {
                m.remove("");
            }
            v
        };
        if strip(go) == strip(rust) {
            return Some("KD-3 policy-counts for the empty-named service: Go sums all services, Rust reports 0".into());
        }
    }
    None
}

fn run_pms_script(http: &Http, server: &Server) -> Vec<Obs> {
    let mut ids = IdMap::default();
    let mut out = Vec::new();
    for (_, method, path, body) in pms_script() {
        let mut path = path;
        for n in 1..=9 {
            let key = format!("{{id{n}}}");
            if path.contains(&key) {
                path = path.replace(&key, ids.nth(n).unwrap_or("unknown-id"));
            }
        }
        let body = body.map(|b| match b {
            Value::String(raw) => raw,
            other => other.to_string(),
        });
        let r = http.request(method, &server.url(&path), body.as_deref()).expect("request");
        if let Ok(v) = serde_json::from_str::<Value>(&r.body) {
            ids.learn(&v);
        }
        out.push((r.status, r.content_type, scrub(&json_or_text(&ids.apply(&r.body)))));
    }
    out
}

fn start(name: &str, bin: &Path, store: &Path, dir: &Path) -> Server {
    let args = ["--insecure=true", "--store-type", "file", "--filestore-loc", store.to_str().unwrap()];
    Server::start(name, bin, &args, &dir.join(format!("{name}.log"))).expect("start server")
}

#[test]
fn pms_rest_crud_matches_go() {
    let go = common::GoBins::build(&[GO_PMS]);
    let rust_bins = cargo_build_bins().expect("build rust bins");
    let dir = tempfile::tempdir().unwrap();
    let (go_store, rust_store) = (dir.path().join("go.json"), dir.path().join("rust.json"));
    std::fs::write(&go_store, "{}").unwrap();
    std::fs::write(&rust_store, "{}").unwrap();
    let go_srv = start("go-pms", &go.bin("speedle-pms"), &go_store, dir.path());
    let rust_srv = start("rust-pms", &rust_bins.join("speedle-pms"), &rust_store, dir.path());
    let http = Http::new();
    let go_obs = run_pms_script(&http, &go_srv);
    let rust_obs = run_pms_script(&http, &rust_srv);
    let mut tally = Tally::new("pms-rest-crud");
    for (((label, method, path, _), g), r) in pms_script().into_iter().zip(&go_obs).zip(&rust_obs) {
        tally.check_or_known(&format!("{label}: {method} {path}"), g, r, || known_divergence(label, g, r));
    }
    // The resulting store files must also be equivalent.
    let read = |p: &Path| scrub(&json_or_text(&std::fs::read_to_string(p).unwrap()));
    tally.check("final store file", &read(&go_store), &read(&rust_store));
    finish_all(vec![tally]);
}

#[test]
fn ads_rest_matches_go() {
    let go = common::GoBins::build(&[GO_ADS]);
    let rust_bins = cargo_build_bins().expect("build rust bins");
    let dir = tempfile::tempdir().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/eval_store.spdl");
    let store = dir.path().join("store.spdl");
    std::fs::copy(&fixture, &store).unwrap();
    let go_srv = start("go-ads", &go.bin("speedle-ads"), &store, dir.path());
    let rust_srv = start("rust-ads", &rust_bins.join("speedle-ads"), &store, dir.path());
    let http = Http::new();
    let cases = [
        json!({"subject": {"principals": [{"type": "user", "name": "lee"}]}, "serviceName": "library", "resource": "/books/1", "action": "read"}),
        json!({"subject": {"principals": [{"type": "user", "name": "mallory"}]}, "serviceName": "library", "resource": "/books/1", "action": "read"}),
        json!({"subject": {"principals": [{"type": "user", "name": "mona"}]}, "serviceName": "library", "resource": "/books/1", "action": "delete"}),
        json!({"subject": {"principals": [{"type": "user", "name": "olga"}]}, "serviceName": "library", "resource": "/books/1", "action": "read",
               "attributes": [{"name": "shift", "type": "string", "value": "day"}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "bob"}]}, "serviceName": "library", "resource": "/orders", "action": "approve",
               "attributes": [{"name": "amount", "type": "numeric", "value": 10}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "bob"}]}, "serviceName": "library", "resource": "/orders", "action": "approve",
               "attributes": [{"name": "amount", "type": "numeric", "value": 5000}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "bob"}]}, "serviceName": "library", "resource": "/orders", "action": "approve",
               "attributes": [{"name": "amount", "type": "numeric", "value": "x"}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "carol"}]}, "serviceName": "library", "resource": "/reports", "action": "read",
               "attributes": [{"name": "dept", "type": "string", "value": "eng"}, {"name": "level", "type": "numeric", "value": 4}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "frank"}]}, "serviceName": "library", "resource": "/sets", "action": "read",
               "attributes": [{"name": "tags", "type": "string", "value": ["a", "b"]}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "gina"}]}, "serviceName": "library", "resource": "/year", "action": "read",
               "attributes": [{"name": "when", "type": "datetime", "value": "2024-01-02T03:04:05Z"}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "bob"}]}, "serviceName": "library", "resource": "/orders", "action": "approve",
               "attributes": [{"name": "amount", "type": "weird", "value": 1}]}),
        json!({"subject": {"principals": [{"type": "user", "name": "bob"}]}, "serviceName": "library", "resource": "/orders", "action": "approve",
               "attributes": {"amount": 10}}),
        json!({"subject": {"principals": [{"type": "user", "name": "root"}]}, "serviceName": "library", "resource": "/x", "action": "admin"}),
        json!({"serviceName": "library", "resource": "/public", "action": "read"}),
        json!({"subject": {"principals": [{"type": "user", "name": "lee"}]}, "serviceName": "nope", "resource": "/books/1", "action": "read"}),
        json!({"subject": {"principals": [{"type": "user", "name": "lee"}]}, "resource": "/books/1", "action": "read"}),
        Value::String("{not json".into()),
    ];
    let mut tally = Tally::new("ads-rest");
    for endpoint in ["is-allowed", "all-granted-roles", "all-granted-permissions"] {
        for (i, case) in cases.iter().enumerate() {
            let body = match case {
                Value::String(raw) => raw.clone(),
                other => other.to_string(),
            };
            let url = format!("/authz-check/v1/{endpoint}");
            let obs = |srv: &Server| -> Obs {
                let r = http.request("POST", &srv.url(&url), Some(&body)).expect("request");
                // Role and permission order is unspecified (Go map iteration).
                (r.status, r.content_type, sorted(&json_or_text(&r.body)))
            };
            let (g, r) = (obs(&go_srv), obs(&rust_srv));
            let label = format!("{endpoint} case#{i} {body}");
            tally.check_or_known(&label, &g, &r, || known_divergence(&label, &g, &r));
        }
    }
    for probe in ["/healthz", "/readyz"] {
        let obs = |srv: &Server| -> (u16,) { (http.request("GET", &srv.url(probe), None).expect("probe").status,) };
        tally.check(probe, &obs(&go_srv), &obs(&rust_srv));
    }
    finish_all(vec![tally]);
}
