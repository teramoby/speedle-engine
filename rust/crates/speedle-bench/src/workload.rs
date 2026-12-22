//! Deterministic workloads shared by the Go reference (`goref`) and Rust.
//!
//! A [`Workload`] is serialized to JSON once and both implementations read the
//! same file, so they evaluate byte-identical policies and requests. The JSON
//! field names match the `workload` struct in `testdata/goref/main.go`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use speedle_api::ads::{Principal, RequestContext, Subject};
use speedle_api::pms::{Policy, PolicyStore, RolePolicy, Service};
use std::collections::BTreeMap;

/// Service name used by generated workloads.
pub const BENCH_SERVICE: &str = "bench";

/// One SPDL statement to parse. `kind` is `policy` or `rolepolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseIn {
    pub kind: String,
    pub text: String,
}

impl ParseIn {
    pub fn policy(text: impl Into<String>) -> Self {
        Self { kind: "policy".into(), text: text.into() }
    }
    pub fn role_policy(text: impl Into<String>) -> Self {
        Self { kind: "rolepolicy".into(), text: text.into() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Workload {
    pub store: PolicyStore,
    #[serde(default)]
    pub cases: Vec<RequestContext>,
    #[serde(default)]
    pub parse: Vec<ParseIn>,
    #[serde(rename = "newPolicies", default)]
    pub new_policies: Vec<Policy>,
    #[serde(default)]
    pub service: String,
    #[serde(rename = "policyIds", default)]
    pub policy_ids: Vec<String>,
}

/// Size knobs for [`generate`].
#[derive(Debug, Clone, Copy)]
pub struct Spec {
    /// Number of policy "slots"; each slot yields 1-2 policies and 1-2 role policies.
    pub policies: usize,
    /// Users granted each `role{i}`.
    pub users_per_role: usize,
    /// Number of request contexts.
    pub cases: usize,
    /// Extra policies (without IDs) for create benchmarks.
    pub new_policies: usize,
    pub seed: u64,
}

impl Default for Spec {
    fn default() -> Self {
        Self { policies: 1000, users_per_role: 10, cases: 1000, new_policies: 100, seed: 0x005e_ed1e }
    }
}

/// SplitMix64: tiny, dependency-free and identical on every platform.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in `0..n` (n > 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Policy statements for slot `i` (1-based). Covers RBAC grants, resource
/// expressions, ABAC conditions, group principals, deny, role chains and
/// entity principals.
pub fn policy_statements(i: usize) -> Vec<String> {
    let mut out = vec![format!("grant role role{i} read,write /books/book{i}")];
    match i % 10 {
        1 => out.push(format!("grant role role{i} read expr:/docs/{i}/.*")),
        2 => out.push(format!("grant role role{i} approve /orders/{i} if amount < {}", i * 10)),
        3 => out.push(format!(
            "grant group group{i} read /reports/{i} if dept == 'eng{}' && level >= 3",
            i % 5
        )),
        4 => out.push(format!("deny user user{i}-1 write /books/book{i}")),
        5 => out.push(format!("grant role super{} list /catalog/{}", i % 7, i % 7)),
        8 => out.push(format!("grant entity /svc/bot{i} read /books/book{i}")),
        _ => {}
    }
    out
}

/// Role-policy statements for slot `i` (1-based).
pub fn role_policy_statements(i: usize, users_per_role: usize) -> Vec<String> {
    let users: Vec<String> = (1..=users_per_role).map(|u| format!("user user{i}-{u}")).collect();
    let mut out = vec![format!("grant {} role{i}", users.join(", "))];
    match i % 10 {
        3 => out.push(format!("grant group group{i} role{i}")),
        5 => out.push(format!("grant role role{i} super{}", i % 7)),
        6 => out.push(format!("deny user user{i}-2 role{i}")),
        7 => out.push(format!("grant user auditor{i} role{i} on /books/book{i}")),
        9 => out.push(format!("grant user temp{i} role{i} if shift == 'day'")),
        _ => {}
    }
    out
}

fn parse_policy(text: &str) -> Policy {
    speedle_pdl::parse_policy(text).unwrap_or_else(|e| panic!("workload policy {text:?}: {e}"))
}

fn parse_role_policy(text: &str) -> RolePolicy {
    speedle_pdl::parse_role_policy(text)
        .unwrap_or_else(|e| panic!("workload role policy {text:?}: {e}"))
}

fn principal(kind: &str, name: impl Into<String>) -> Principal {
    Principal { principal_type: kind.into(), name: name.into(), idd: String::new() }
}

/// Build a request context.
pub fn request(
    service: &str,
    principals: Vec<Principal>,
    action: &str,
    resource: impl Into<String>,
    attributes: Value,
) -> RequestContext {
    let attributes: BTreeMap<String, Value> = match attributes {
        Value::Object(m) => m.into_iter().collect(),
        _ => BTreeMap::new(),
    };
    RequestContext {
        subject: Some(Subject { principals, ..Default::default() }),
        service_name: service.into(),
        resource: resource.into(),
        action: action.into(),
        attributes,
    }
}

fn gen_case(rng: &mut Rng, spec: &Spec) -> RequestContext {
    let p = spec.policies;
    let i = rng.below(p) + 1;
    let u = rng.below(spec.users_per_role) + 1;
    let r = rng.below(1000);
    let user = |n: String| vec![principal("user", n)];
    let s = BENCH_SERVICE;
    match rng.below(12) {
        0 => request(s, user(format!("user{i}-{u}")), "read", format!("/books/book{i}"), json!({})),
        1 => request(s, user(format!("user{i}-1")), "write", format!("/books/book{i}"), json!({})),
        2 => request(s, user(format!("user{i}-1")), "read", format!("/docs/{i}/x{r}"), json!({})),
        3 => request(
            s,
            user(format!("user{i}-1")),
            "approve",
            format!("/orders/{i}"),
            json!({ "amount": rng.below(i * 20 + 1) }),
        ),
        4 => request(
            s,
            vec![principal("user", "carol"), principal("group", format!("group{i}"))],
            "read",
            format!("/reports/{i}"),
            json!({ "dept": format!("eng{}", r % 5), "level": r % 6 }),
        ),
        5 => request(s, user(format!("user{i}-1")), "list", format!("/catalog/{}", i % 7), json!({})),
        6 => request(s, user(format!("user{i}-2")), "read", format!("/books/book{i}"), json!({})),
        7 => request(
            s,
            user(format!("auditor{i}")),
            "read",
            format!("/books/book{}", i + r % 2),
            json!({}),
        ),
        8 => request(
            s,
            user(format!("temp{i}")),
            "read",
            format!("/books/book{i}"),
            json!({ "shift": (["day", "night"][r % 2]) }),
        ),
        9 => request(
            s,
            vec![principal("entity", format!("/svc/bot{i}"))],
            "read",
            format!("/books/book{i}"),
            json!({}),
        ),
        10 => request(s, user(format!("nobody{r}")), "read", format!("/books/book{i}"), json!({})),
        _ => request("missing", user(format!("user{i}-1")), "read", format!("/books/book{i}"), json!({})),
    }
}

/// Generate a deterministic workload. Policies get stable IDs `pol-N` and
/// role policies `rp-N` so store benchmarks can address them.
pub fn generate(spec: &Spec) -> Workload {
    let mut policies = Vec::new();
    let mut role_policies = Vec::new();
    let mut parse = Vec::new();
    for i in 1..=spec.policies {
        for text in policy_statements(i) {
            let mut pol = parse_policy(&text);
            pol.id = format!("pol-{}", policies.len() + 1);
            pol.name = format!("policy-{}", policies.len() + 1);
            policies.push(pol);
            parse.push(ParseIn::policy(text));
        }
        for text in role_policy_statements(i, spec.users_per_role) {
            let mut rp = parse_role_policy(&text);
            rp.id = format!("rp-{}", role_policies.len() + 1);
            rp.name = format!("rolepolicy-{}", role_policies.len() + 1);
            role_policies.push(rp);
            parse.push(ParseIn::role_policy(text));
        }
    }
    let new_policies = (1..=spec.new_policies)
        .map(|k| {
            let i = spec.policies + k;
            let mut pol = parse_policy(&policy_statements(i)[0]);
            pol.name = format!("new-{k}");
            pol
        })
        .collect();
    let mut rng = Rng::new(spec.seed);
    let cases = (0..spec.cases).map(|_| gen_case(&mut rng, spec)).collect();
    let policy_ids = policies.iter().map(|p| p.id.clone()).collect();
    Workload {
        store: PolicyStore {
            services: vec![Service {
                name: BENCH_SERVICE.into(),
                service_type: "application".into(),
                policies,
                role_policies,
                ..Default::default()
            }],
            ..Default::default()
        },
        cases,
        parse,
        new_policies,
        service: BENCH_SERVICE.into(),
        policy_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_is_deterministic() {
        let spec = Spec { policies: 30, cases: 50, ..Default::default() };
        let a = serde_json::to_string(&generate(&spec)).unwrap();
        let b = serde_json::to_string(&generate(&spec)).unwrap();
        assert_eq!(a, b);
        let w = generate(&spec);
        assert_eq!(w.cases.len(), 50);
        assert_eq!(w.store.services[0].policies.len(), w.policy_ids.len());
        assert_eq!(w.new_policies.len(), 100);
        assert!(w.parse.len() > 60);
    }

    #[test]
    fn round_trips_through_json() {
        let w = generate(&Spec { policies: 10, cases: 10, new_policies: 2, ..Default::default() });
        let back: Workload = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
        assert_eq!(back.cases, w.cases);
        assert_eq!(back.store, w.store);
    }
}
