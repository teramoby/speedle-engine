//! Shared fixtures for the speedle-svcs integration tests.
#![allow(dead_code)]

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    Router,
};
use http::{HeaderMap, Request, StatusCode};
use serde_json::{json, Value};
use speedle_api::{
    ads::{
        self, Decision, Diagnose, Discover, EvaluationResult, PolicyEvaluator, Reason,
        RequestContext,
    },
    discover::{DiscoverPolicyGenerator, DiscoverRequestManager},
    gate::{self, Gate, Operation, Route, RouteKind},
    pms::{
        FunctionManager, Permission, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, PolicyStoreWatcher, RolePolicy, RolePolicyManager, Service,
        ServiceManager, StorageChangeChannel, StoreManager,
    },
    ErrorCode, Result, SpeedleError,
};
use speedle_runtime::{
    cfg::LogConfig,
    flags::{parse_flags_with_env, Parameters},
    logging::Logger,
};
use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;

/// Send one request through a router without a socket.
pub async fn call(
    router: &Router,
    method: &str,
    path: &str,
    body: impl Into<Body>,
) -> (StatusCode, HeaderMap, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("Content-Type", "application/json")
        .header("Speedle-Principals", "creator")
        .body(body.into())
        .unwrap();
    send(router, request).await
}

pub async fn send(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let (parts, body) = router.clone().oneshot(request).await.unwrap().into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (parts.status, parts.headers, value)
}

pub fn json_body(value: Value) -> String {
    value.to_string()
}

/// Every built-in store flag, resolved without consulting the process environment.
pub fn params(args: &[&str]) -> Parameters {
    let mut argv = vec!["test"];
    argv.extend_from_slice(args);
    let registry = speedle_svcs::store_registry().unwrap();
    parse_flags_with_env(
        argv,
        speedle_runtime::flags::DEFAULT_PMS_ENDPOINT,
        &registry.params(),
        |_| None,
    )
    .unwrap()
}

/// An in-memory log sink shared between the logger and the test.
#[derive(Clone, Default)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Capture {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
    pub fn records(&self) -> Vec<Value> {
        self.text()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}
pub fn logger(formatter: &str) -> (Logger, Capture) {
    let capture = Capture::default();
    let config = LogConfig {
        level: "info".into(),
        formatter: formatter.into(),
        ..Default::default()
    };
    (
        Logger::with_writer(&config, capture.clone()).unwrap(),
        capture,
    )
}
/// A writer whose every write fails.
pub struct Broken;
impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("disk full"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Store double: fails every call with `fail`, panics when asked, and
/// optionally exposes an empty discover manager.
#[derive(Clone, Default)]
pub struct MockStore {
    pub fail: Option<ErrorCode>,
    pub panic: bool,
    pub discover: bool,
}
impl MockStore {
    pub fn failing(code: ErrorCode) -> Self {
        Self {
            fail: Some(code),
            discover: true,
            ..Default::default()
        }
    }
    fn check(&self) -> Result<()> {
        if self.panic {
            panic!("mock store panic");
        }
        match self.fail {
            Some(code) => Err(SpeedleError::new(code, "mock failure")),
            None => Ok(()),
        }
    }
}
#[async_trait]
impl StoreManager for MockStore {
    async fn read_policy_store(&self) -> Result<PolicyStore> {
        self.check()?;
        Ok(PolicyStore::default())
    }
    async fn write_policy_store(&self, _: &PolicyStore) -> Result<()> {
        self.check()
    }
    fn store_type(&self) -> &str {
        "mock"
    }
}
#[async_trait]
impl FunctionManager for MockStore {
    async fn create_function(
        &self,
        f: &speedle_api::pms::Function,
    ) -> Result<speedle_api::pms::Function> {
        self.check()?;
        Ok(f.clone())
    }
    async fn delete_function(&self, _: &str) -> Result<()> {
        self.check()
    }
    async fn delete_functions(&self) -> Result<()> {
        self.check()
    }
    async fn get_function(&self, _: &str) -> Result<speedle_api::pms::Function> {
        self.check()?;
        Ok(Default::default())
    }
    async fn list_all_functions(&self, _: &str) -> Result<Vec<speedle_api::pms::Function>> {
        self.check()?;
        Ok(vec![])
    }
    async fn get_function_count(&self) -> Result<i64> {
        self.check()?;
        Ok(0)
    }
}
#[async_trait]
impl ServiceManager for MockStore {
    async fn create_service(&self, _: &Service) -> Result<()> {
        self.check()
    }
    async fn delete_service(&self, _: &str) -> Result<()> {
        self.check()
    }
    async fn delete_services(&self) -> Result<()> {
        self.check()
    }
    async fn get_service(&self, _: &str) -> Result<Service> {
        self.check()?;
        Err(SpeedleError::new(ErrorCode::EntityNotFound, "no service"))
    }
    async fn list_all_services(&self) -> Result<Vec<Service>> {
        self.check()?;
        Ok(vec![])
    }
    async fn get_service_count(&self) -> Result<i64> {
        self.check()?;
        Ok(0)
    }
    async fn get_service_names(&self) -> Result<Vec<String>> {
        self.check()?;
        Ok(vec![])
    }
    async fn get_policy_and_role_policy_counts(
        &self,
    ) -> Result<BTreeMap<String, PolicyAndRolePolicyCount>> {
        self.check()?;
        Ok(BTreeMap::new())
    }
}
#[async_trait]
impl PolicyManager for MockStore {
    async fn create_policy(&self, _: &str, p: &Policy) -> Result<Policy> {
        self.check()?;
        Ok(p.clone())
    }
    async fn delete_policy(&self, _: &str, _: &str) -> Result<()> {
        self.check()
    }
    async fn delete_policies(&self, _: &str) -> Result<()> {
        self.check()
    }
    async fn get_policy(&self, _: &str, _: &str) -> Result<Policy> {
        self.check()?;
        Ok(Policy::default())
    }
    async fn list_all_policies(&self, _: &str, _: &str) -> Result<Vec<Policy>> {
        self.check()?;
        Ok(vec![])
    }
    async fn get_policy_count(&self, _: &str) -> Result<i64> {
        self.check()?;
        Ok(0)
    }
}
#[async_trait]
impl RolePolicyManager for MockStore {
    async fn create_role_policy(&self, _: &str, p: &RolePolicy) -> Result<RolePolicy> {
        self.check()?;
        Ok(p.clone())
    }
    async fn delete_role_policy(&self, _: &str, _: &str) -> Result<()> {
        self.check()
    }
    async fn delete_role_policies(&self, _: &str) -> Result<()> {
        self.check()
    }
    async fn get_role_policy(&self, _: &str, _: &str) -> Result<RolePolicy> {
        self.check()?;
        Ok(RolePolicy::default())
    }
    async fn list_all_role_policies(&self, _: &str, _: &str) -> Result<Vec<RolePolicy>> {
        self.check()?;
        Ok(vec![])
    }
    async fn get_role_policy_count(&self, _: &str) -> Result<i64> {
        self.check()?;
        Ok(0)
    }
}
#[async_trait]
impl PolicyStoreWatcher for MockStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        self.check()?;
        Ok(Box::pin(futures::stream::empty()))
    }
    async fn stop_watch(&self) {}
}
#[async_trait]
impl PolicyStoreManager for MockStore {
    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        self.discover.then_some(self as &dyn DiscoverRequestManager)
    }
}
/// A request whose attributes exercise every JSON value kind.
pub fn recorded_request() -> RequestContext {
    let mut ctx = RequestContext {
        service_name: "svc".into(),
        resource: "res".into(),
        action: "get".into(),
        subject: Some(ads::Subject {
            principals: vec![ads::Principal {
                principal_type: "user".into(),
                name: "alice".into(),
                idd: "idd".into(),
            }],
            token_type: "tt".into(),
            token: "tok".into(),
            asserted: false,
        }),
        ..Default::default()
    };
    for (k, v) in [
        ("s", json!("text")),
        ("n", Value::Null),
        ("f", json!(1.5)),
        ("i", json!(7)),
        ("b", json!(true)),
        ("a", json!(["x", 2.5, null])),
        ("m", json!({"k": "v", "z": [1]})),
    ] {
        ctx.attributes.insert(k.into(), v);
    }
    ctx
}
#[async_trait]
impl DiscoverRequestManager for MockStore {
    async fn save_discover_request(&self, _: &RequestContext) -> Result<()> {
        self.check()
    }
    async fn get_last_discover_request(&self, _: &str) -> Result<(Option<RequestContext>, i64)> {
        self.check()?;
        Ok((None, 3))
    }
    async fn get_discover_requests_since_revision(
        &self,
        _: &str,
        revision: i64,
    ) -> Result<(Vec<RequestContext>, i64)> {
        self.check()?;
        Ok((vec![recorded_request()], revision + 1))
    }
    async fn get_discover_requests(&self, _: &str) -> Result<(Vec<RequestContext>, i64)> {
        self.check()?;
        Ok((vec![recorded_request()], 1))
    }
    async fn reset_discover_requests(&self, _: &str) -> Result<()> {
        self.check()
    }
}
#[async_trait]
impl DiscoverPolicyGenerator for MockStore {
    async fn generate_policies(
        &self,
        name: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<(BTreeMap<String, Service>, i64)> {
        self.check()?;
        let svc = Service {
            name: name.into(),
            ..Default::default()
        };
        Ok(([(name.to_string(), svc)].into(), 9))
    }
}

/// Evaluator double returning scripted decisions.
#[derive(Default)]
pub struct MockEvaluator {
    pub error: Option<ErrorCode>,
    pub allowed: bool,
}
impl MockEvaluator {
    fn result<T>(&self, value: T) -> Result<T> {
        match self.error {
            Some(code) => Err(SpeedleError::new(code, "mock evaluation failure")),
            None => Ok(value),
        }
    }
    fn decision(&self, reason: Reason) -> Decision {
        match self.error {
            Some(code) => Decision::with_error(
                false,
                Reason::ErrorInEvaluation,
                SpeedleError::new(code, "mock evaluation failure"),
            ),
            None => Decision {
                allowed: self.allowed,
                reason,
                error: None,
            },
        }
    }
}
#[async_trait]
impl Discover for MockEvaluator {
    async fn discover(&self, _: &RequestContext) -> Decision {
        self.decision(Reason::DiscoverMode)
    }
}
#[async_trait]
impl Diagnose for MockEvaluator {
    async fn diagnose(&self, _: &RequestContext) -> Result<EvaluationResult> {
        self.result(EvaluationResult {
            allowed: self.allowed,
            ..Default::default()
        })
    }
}
#[async_trait]
impl PolicyEvaluator for MockEvaluator {
    async fn is_allowed(&self, ctx: &RequestContext) -> Decision {
        // Echo whether the subject was asserted by a hook.
        let mut d = self.decision(Reason::GrantPolicyFound);
        if ctx
            .subject
            .as_ref()
            .is_some_and(|s| !s.principals.is_empty())
            && d.error.is_none()
        {
            d.allowed = true;
        }
        d
    }
    async fn get_all_granted_roles(&self, _: &RequestContext) -> Result<Vec<String>> {
        self.result(vec!["mock-role".into()])
    }
    async fn get_all_granted_permissions(&self, _: &RequestContext) -> Result<Vec<Permission>> {
        self.result(vec![Permission {
            resource: "mock-res".into(),
            actions: vec!["read".into()],
            ..Default::default()
        }])
    }
    async fn refresh(&self) -> Result<()> {
        Ok(())
    }
}

/// Gate double keyed by service name:
/// - "local" stays local,
/// - "down" is unavailable,
/// - "forward" forwards a successful upstream answer,
/// - "error" forwards an upstream evaluation error,
/// - "none" forwards nothing,
/// - "fail" forwards a transport error,
/// - "other" uses an unknown route kind.
pub struct TestGate;
#[async_trait]
impl Gate for TestGate {
    fn route(&self, name: &str) -> Route {
        let kind = match name {
            "local" | "" => RouteKind::Local,
            "forward" | "error" | "none" | "fail" => RouteKind::Fallback,
            "other" => RouteKind::Other(7),
            _ => RouteKind::Unavailable,
        };
        Route {
            kind,
            reason: "offline".into(),
        }
    }
    async fn forward(
        &self,
        _: Operation,
        ctx: &RequestContext,
    ) -> std::result::Result<Option<gate::Response>, Box<dyn std::error::Error + Send + Sync>> {
        match ctx.service_name.as_str() {
            "none" => return Ok(None),
            "fail" => return Err(Box::new(gate::UnavailableError::new("upstream_down"))),
            _ => {}
        }
        Ok(Some(gate::Response {
            allowed: true,
            reason: Reason::GrantPolicyFound,
            error_message: if ctx.service_name == "error" {
                "upstream failed".into()
            } else {
                String::new()
            },
            roles: vec!["up-role".into()],
            permissions: vec![Permission {
                resource: "up-res".into(),
                actions: vec!["write".into()],
                ..Default::default()
            }],
            metadata: [
                ("X-Test".into(), vec!["ok".into(), "again".into()]),
                ("Bad Header".into(), vec!["x".into()]),
                ("X-Bad-Value".into(), vec!["line\nbreak".into()]),
            ]
            .into(),
        }))
    }
}

/// A grant policy plus role policy fixture used by evaluator tests.
pub fn policy_store() -> PolicyStore {
    serde_json::from_value(json!({"services":[{
        "name":"demo",
        "policies":[
            {"id":"p1","name":"read-doc","effect":"grant","principals":[["user:alice"]],
             "permissions":[{"resource":"doc","actions":["read"]}],
             "condition":"level > 1"},
            {"id":"p2","name":"deny-secret","effect":"deny","principals":[["user:alice"]],
             "permissions":[{"resourceExpression":"^secret.*","actions":["read"]}]}
        ],
        "rolePolicies":[
            {"id":"r1","name":"reader","effect":"grant","roles":["reader"],"principals":["user:alice"],
             "resources":["doc"],"condition":"level > 0"}
        ]
    }]}))
    .unwrap()
}

/// Self-signed CA and leaf certificates written to a temporary directory.
pub struct Pki {
    pub dir: tempfile::TempDir,
    pub ca: String,
    pub server_cert: String,
    pub server_key: String,
    pub client_cert: String,
    pub client_key: String,
}
pub fn pki() -> Pki {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let write = |name: &str, pem: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, pem).unwrap();
        path.to_string_lossy().into_owned()
    };
    let ca_path = write("ca.pem", ca.pem());
    let issue = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        (
            write(&format!("{name}.pem"), cert.pem()),
            write(&format!("{name}.key"), key.serialize_pem()),
        )
    };
    let (server_cert, server_key) = issue("localhost");
    let (client_cert, client_key) = issue("client");
    Pki {
        dir,
        ca: ca_path,
        server_cert,
        server_key,
        client_cert,
        client_key,
    }
}
