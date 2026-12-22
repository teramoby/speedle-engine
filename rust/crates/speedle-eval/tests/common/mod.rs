#![allow(dead_code)]

use async_trait::async_trait;
use chrono::{DateTime, FixedOffset};
use parking_lot::Mutex;
use serde_json::Value;
use speedle_api::{
    ads::{PolicyEvaluator, Principal, RequestContext, Subject, PRINCIPAL_TYPE_GROUP, PRINCIPAL_TYPE_USER},
    discover::{DiscoverPolicyGenerator, DiscoverRequestManager},
    error::{ErrorCode, Result, SpeedleError},
    gate::{Gate, GateProvider, Operation, Route, RouteKind},
    pms::{
        Function, Policy, PolicyStore, PolicyStoreManagerADS, PolicyStoreWatcher, ReloadAck,
        RolePolicy, Service, StorageChangeChannel, StoreHealthChecker, GRANT,
    },
};
use speedle_eval::{new_from_policy_store, EvaluatorOptions, PolicyEvalImpl};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

pub fn make_subject(principals: &[(&str, &str, &str)]) -> Subject {
    Subject {
        principals: principals
            .iter()
            .map(|(ty, name, idd)| Principal {
                principal_type: (*ty).to_string(),
                name: (*name).to_string(),
                idd: (*idd).to_string(),
            })
            .collect(),
        ..Subject::default()
    }
}

pub fn alice_subject() -> Subject {
    make_subject(&[(PRINCIPAL_TYPE_USER, "alice", "")])
}

pub fn bill_subject() -> Subject {
    make_subject(&[(PRINCIPAL_TYPE_USER, "bill", "")])
}

pub fn user_group_subject(user: &str, group: &str) -> Subject {
    make_subject(&[
        (PRINCIPAL_TYPE_USER, user, ""),
        (PRINCIPAL_TYPE_GROUP, group, ""),
    ])
}

pub fn req_ctx(service: &str, subject: Option<Subject>, resource: &str, action: &str) -> RequestContext {
    RequestContext {
        subject,
        service_name: service.to_string(),
        resource: resource.to_string(),
        action: action.to_string(),
        attributes: BTreeMap::new(),
    }
}

pub fn alice_ctx(service: &str, resource: &str, action: &str) -> RequestContext {
    req_ctx(service, Some(alice_subject()), resource, action)
}

pub fn eval_from_json(json: &str) -> PolicyEvalImpl {
    let ps: PolicyStore = serde_json::from_str(json).expect("valid policy store JSON");
    new_from_policy_store(ps).expect("build evaluator")
}

pub fn eval_from_json_with_options(json: &str, opts: EvaluatorOptions) -> PolicyEvalImpl {
    let ps: PolicyStore = serde_json::from_str(json).expect("valid policy store JSON");
    speedle_eval::new_from_policy_store_with_options(ps, opts).expect("build evaluator")
}

pub fn fixed_clock(rfc3339: &str) -> speedle_eval::Clock {
    let dt: DateTime<FixedOffset> = DateTime::parse_from_rfc3339(rfc3339).expect("valid rfc3339");
    Arc::new(move || dt)
}

pub fn make_grant_policy(id: &str, user: &str, resource: &str, actions: &[&str]) -> Policy {
    Policy {
        id: id.to_string(),
        name: id.to_string(),
        effect: GRANT.to_string(),
        principals: vec![vec![format!("user:{user}")]],
        permissions: vec![speedle_api::pms::Permission {
            resource: resource.to_string(),
            resource_expression: String::new(),
            actions: actions.iter().map(|s| (*s).to_string()).collect(),
        }],
        condition: String::new(),
        metadata: BTreeMap::new(),
    }
}

pub fn make_role_policy(
    id: &str,
    effect: &str,
    roles: &[&str],
    principals: &[&str],
) -> RolePolicy {
    RolePolicy {
        id: id.to_string(),
        name: id.to_string(),
        effect: effect.to_string(),
        roles: roles.iter().map(|s| (*s).to_string()).collect(),
        principals: principals.iter().map(|s| (*s).to_string()).collect(),
        resources: Vec::new(),
        resource_expressions: Vec::new(),
        condition: String::new(),
        metadata: BTreeMap::new(),
    }
}

pub struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
pub struct MockStoreState {
    pub snapshot: PolicyStore,
    pub read_err: Option<String>,
    pub health_err: Option<String>,
    pub watch_err: Option<String>,
    pub next_watch: Option<StorageChangeChannel>,
    pub require_watch: bool,
    pub read_calls: usize,
    pub watch_calls: usize,
    pub stop_calls: usize,
    pub ack_calls: usize,
    pub discover_requests: Vec<RequestContext>,
    pub discover_err: Option<String>,
    pub gate: Option<Arc<dyn Gate>>,
    pub expose_health: bool,
    pub expose_discover: bool,
    pub get_service_err: Option<String>,
    pub get_policy_err_ids: Vec<String>,
    pub get_role_policy_err_ids: Vec<String>,
    pub get_function_err_names: Vec<String>,
    pub panic_on_read: bool,
    pub panic_on_stop: bool,
    pub panic_on_health: bool,
}

pub struct MockStore {
    pub state: Mutex<MockStoreState>,
}

impl MockStore {
    pub fn new(snapshot: PolicyStore) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(MockStoreState {
                snapshot,
                expose_health: true,
                ..MockStoreState::default()
            }),
        })
    }

    pub fn with_state(init: impl FnOnce(&mut MockStoreState)) -> Arc<Self> {
        let mut s = MockStoreState {
            expose_health: true,
            ..MockStoreState::default()
        };
        init(&mut s);
        Arc::new(Self {
            state: Mutex::new(s),
        })
    }
}

#[async_trait]
impl PolicyStoreWatcher for MockStore {
    async fn watch(&self) -> Result<StorageChangeChannel> {
        let mut s = self.state.lock();
        s.watch_calls += 1;
        if let Some(ref msg) = s.watch_err {
            return Err(SpeedleError::new(ErrorCode::StoreError, msg.clone()));
        }
        if let Some(ch) = s.next_watch.take() {
            return Ok(ch);
        }
        let (_tx, rx) = speedle_api::pms::storage_change_channel(16);
        Ok(rx)
    }

    async fn stop_watch(&self) {
        let panic_stop = {
            let mut s = self.state.lock();
            s.stop_calls += 1;
            s.panic_on_stop
        };
        if panic_stop {
            panic!("mock stop_watch panic");
        }
    }
}

#[async_trait]
impl StoreHealthChecker for MockStore {
    async fn check_health(&self) -> Result<()> {
        let (panic_health, err) = {
            let s = self.state.lock();
            (s.panic_on_health, s.health_err.clone())
        };
        if panic_health {
            panic!("mock check_health panic");
        }
        if let Some(msg) = err {
            return Err(SpeedleError::new(ErrorCode::StoreError, msg));
        }
        Ok(())
    }
}

#[async_trait]
impl DiscoverPolicyGenerator for MockStore {
    async fn generate_policies(
        &self,
        _service_name: &str,
        _principal_type: &str,
        _principal_name: &str,
        _principal_idd: &str,
    ) -> Result<(BTreeMap<String, Service>, i64)> {
        Ok((BTreeMap::new(), 0))
    }
}

#[async_trait]
impl DiscoverRequestManager for MockStore {
    async fn save_discover_request(&self, request: &RequestContext) -> Result<()> {
        let mut s = self.state.lock();
        if let Some(ref msg) = s.discover_err {
            return Err(SpeedleError::new(ErrorCode::DiscoverError, msg.clone()));
        }
        s.discover_requests.push(request.clone());
        Ok(())
    }

    async fn get_last_discover_request(
        &self,
        service_name: &str,
    ) -> Result<(Option<RequestContext>, i64)> {
        let s = self.state.lock();
        Ok((
            s.discover_requests
                .iter()
                .rfind(|r| r.service_name == service_name)
                .cloned(),
            0,
        ))
    }

    async fn get_discover_requests_since_revision(
        &self,
        service_name: &str,
        _revision: i64,
    ) -> Result<(Vec<RequestContext>, i64)> {
        self.get_discover_requests(service_name).await
    }

    async fn get_discover_requests(
        &self,
        service_name: &str,
    ) -> Result<(Vec<RequestContext>, i64)> {
        let s = self.state.lock();
        Ok((
            s.discover_requests
                .iter()
                .filter(|r| r.service_name == service_name)
                .cloned()
                .collect(),
            0,
        ))
    }

    async fn reset_discover_requests(&self, service_name: &str) -> Result<()> {
        let mut s = self.state.lock();
        s.discover_requests
            .retain(|r| r.service_name != service_name);
        Ok(())
    }
}

impl GateProvider for MockStore {
    fn request_gate(&self) -> Option<Arc<dyn Gate>> {
        self.state.lock().gate.clone()
    }
}

#[async_trait]
impl PolicyStoreManagerADS for MockStore {
    fn store_type(&self) -> &str {
        "mock"
    }

    async fn read_policy_store(&self) -> Result<PolicyStore> {
        let (panic_read, err, snap) = {
            let mut s = self.state.lock();
            s.read_calls += 1;
            (s.panic_on_read, s.read_err.clone(), s.snapshot.clone())
        };
        if panic_read {
            panic!("mock read_policy_store panic");
        }
        if let Some(msg) = err {
            return Err(SpeedleError::new(ErrorCode::StoreError, msg));
        }
        Ok(snap)
    }

    async fn read_policy_store_for_reload(&self) -> Result<(PolicyStore, Option<ReloadAck>)> {
        let ps = self.read_policy_store().await?;
        let ptr = self as *const Self as usize;
        // Safety: MockStore outlives ack or tests hold Arc<MockStore>. Better: don't use raw pointer,
        // just use a flag via Arc or keep read_policy_store_for_reload simple.
        let _ = ptr;
        Ok((ps, Some(Box::new(|| {}))))
    }

    async fn get_service(&self, service_name: &str) -> Result<Service> {
        let s = self.state.lock();
        if let Some(ref msg) = s.get_service_err {
            return Err(SpeedleError::new(ErrorCode::StoreError, msg.clone()));
        }
        s.snapshot
            .services
            .iter()
            .find(|svc| svc.name == service_name)
            .cloned()
            .ok_or_else(|| SpeedleError::new(ErrorCode::EntityNotFound, "service not found"))
    }

    async fn get_policy(&self, service_name: &str, id: &str) -> Result<Policy> {
        let s = self.state.lock();
        if s.get_policy_err_ids.iter().any(|x| x == id) {
            return Err(SpeedleError::new(ErrorCode::StoreError, "injected policy error"));
        }
        let svc = s
            .snapshot
            .services
            .iter()
            .find(|svc| svc.name == service_name)
            .ok_or_else(|| SpeedleError::new(ErrorCode::EntityNotFound, "service not found"))?;
        svc.policies
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| SpeedleError::new(ErrorCode::EntityNotFound, "policy not found"))
    }

    async fn get_role_policy(&self, service_name: &str, id: &str) -> Result<RolePolicy> {
        let s = self.state.lock();
        if s.get_role_policy_err_ids.iter().any(|x| x == id) {
            return Err(SpeedleError::new(
                ErrorCode::StoreError,
                "injected role policy error",
            ));
        }
        let svc = s
            .snapshot
            .services
            .iter()
            .find(|svc| svc.name == service_name)
            .ok_or_else(|| SpeedleError::new(ErrorCode::EntityNotFound, "service not found"))?;
        svc.role_policies
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| SpeedleError::new(ErrorCode::EntityNotFound, "role policy not found"))
    }

    async fn get_function(&self, func_name: &str) -> Result<Function> {
        let s = self.state.lock();
        if s.get_function_err_names.iter().any(|x| x == func_name) {
            return Err(SpeedleError::new(
                ErrorCode::StoreError,
                "injected function error",
            ));
        }
        s.snapshot
            .functions
            .iter()
            .find(|f| f.name == func_name)
            .cloned()
            .ok_or_else(|| SpeedleError::new(ErrorCode::EntityNotFound, "function not found"))
    }

    fn as_health_checker(&self) -> Option<&dyn StoreHealthChecker> {
        if self.state.lock().expose_health {
            Some(self)
        } else {
            None
        }
    }

    fn as_discover_manager(&self) -> Option<&dyn DiscoverRequestManager> {
        if self.state.lock().expose_discover {
            Some(self)
        } else {
            None
        }
    }

    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        if self.state.lock().gate.is_some() {
            Some(self)
        } else {
            None
        }
    }

    fn require_watch(&self) -> bool {
        self.state.lock().require_watch
    }
}

pub struct DummyGate;

#[async_trait]
impl Gate for DummyGate {
    fn route(&self, _service_name: &str) -> Route {
        Route {
            kind: RouteKind::Local,
            reason: String::new(),
        }
    }

    async fn forward(
        &self,
        _op: Operation,
        _request: &RequestContext,
    ) -> std::result::Result<
        Option<speedle_api::gate::Response>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(None)
    }
}

pub async fn assert_decision(
    eval: &PolicyEvalImpl,
    ctx: &RequestContext,
    want_allowed: bool,
    want_reason: speedle_api::ads::Reason,
) {
    let d = eval.is_allowed(ctx).await;
    assert_eq!(d.allowed, want_allowed, "ctx={ctx:?}, decision={d:?}");
    assert_eq!(d.reason, want_reason, "ctx={ctx:?}, decision={d:?}");
    assert!(d.error.is_none(), "unexpected error: {:?}", d.error);
}

pub fn json_attr(v: impl Into<Value>) -> Value {
    v.into()
}
