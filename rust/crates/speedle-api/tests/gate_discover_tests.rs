use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use speedle_api::ads::{
    Decision, Diagnose, Discover, EvaluationResult, PolicyEvaluator, Principal, Reason,
    RequestContext, Subject, BUILTIN_ROLE_ANONYMOUS, PRINCIPAL_TYPE_GROUP, PRINCIPAL_TYPE_USER,
};
use speedle_api::discover::{
    generate_policies_from_discover_requests, DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST,
    DEFAULT_MAX_DISCOVER_REQUEST_NUM,
};
use speedle_api::error::Result as SpdlResult;
use speedle_api::gate::{
    dispatch, filter_metadata, of, reason, Auditor, Event, Gate, GateProvider, Operation,
    Response, Route, RouteKind, UnavailableError,
};
use speedle_api::pms::Permission;

#[derive(Debug)]
struct PlainError(&'static str);

impl fmt::Display for PlainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for PlainError {}

#[derive(Debug)]
struct WrappedUnavailable {
    inner: UnavailableError,
}

impl fmt::Display for WrappedUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wrapped: {}", self.inner)
    }
}

impl Error for WrappedUnavailable {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner)
    }
}

#[derive(Default)]
struct ExampleGate {
    route: Route,
    response: Option<Response>,
    err_kind: Option<MockErrKind>,
    forwarded: Mutex<bool>,
    events: Mutex<Vec<Event>>,
}

#[derive(Clone, Copy)]
enum MockErrKind {
    Generic,
    WrappedUnavailable,
}

#[async_trait]
impl Auditor for ExampleGate {
    async fn audit(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

#[async_trait]
impl Gate for ExampleGate {
    fn route(&self, _service_name: &str) -> Route {
        self.route.clone()
    }

    async fn forward(
        &self,
        _op: Operation,
        _request: &RequestContext,
    ) -> Result<Option<Response>, Box<dyn Error + Send + Sync>> {
        *self.forwarded.lock().unwrap() = true;
        if let Some(kind) = self.err_kind {
            return match kind {
                MockErrKind::Generic => Err(Box::new(PlainError("private data"))),
                MockErrKind::WrappedUnavailable => Err(Box::new(WrappedUnavailable {
                    inner: UnavailableError::new("revoked"),
                })),
            };
        }
        Ok(self.response.clone())
    }

    fn as_auditor(&self) -> Option<&dyn Auditor> {
        Some(self)
    }
}

struct DirectEvaluator {
    gate: Option<Arc<dyn Gate>>,
}

impl GateProvider for DirectEvaluator {
    fn request_gate(&self) -> Option<Arc<dyn Gate>> {
        self.gate.clone()
    }
}

#[async_trait]
impl Discover for DirectEvaluator {
    async fn discover(&self, _ctx: &RequestContext) -> Decision {
        Decision::discover(None)
    }
}

#[async_trait]
impl Diagnose for DirectEvaluator {
    async fn diagnose(&self, _ctx: &RequestContext) -> SpdlResult<EvaluationResult> {
        Ok(EvaluationResult::default())
    }
}

#[async_trait]
impl PolicyEvaluator for DirectEvaluator {
    async fn is_allowed(&self, _ctx: &RequestContext) -> Decision {
        Decision::allow(Reason::GrantPolicyFound)
    }
    async fn get_all_granted_roles(&self, _ctx: &RequestContext) -> SpdlResult<Vec<String>> {
        Ok(vec![])
    }
    async fn get_all_granted_permissions(
        &self,
        _ctx: &RequestContext,
    ) -> SpdlResult<Vec<Permission>> {
        Ok(vec![])
    }
    async fn refresh(&self) -> SpdlResult<()> {
        Ok(())
    }
    fn as_gate_provider(&self) -> Option<&dyn GateProvider> {
        Some(self)
    }
}

struct StoreBackedEvaluator {
    store_gate: Option<Arc<dyn Gate>>,
}

#[async_trait]
impl Discover for StoreBackedEvaluator {
    async fn discover(&self, _ctx: &RequestContext) -> Decision {
        Decision::discover(None)
    }
}

#[async_trait]
impl Diagnose for StoreBackedEvaluator {
    async fn diagnose(&self, _ctx: &RequestContext) -> SpdlResult<EvaluationResult> {
        Ok(EvaluationResult::default())
    }
}

#[async_trait]
impl PolicyEvaluator for StoreBackedEvaluator {
    async fn is_allowed(&self, _ctx: &RequestContext) -> Decision {
        Decision::allow(Reason::GrantPolicyFound)
    }
    async fn get_all_granted_roles(&self, _ctx: &RequestContext) -> SpdlResult<Vec<String>> {
        Ok(vec![])
    }
    async fn get_all_granted_permissions(
        &self,
        _ctx: &RequestContext,
    ) -> SpdlResult<Vec<Permission>> {
        Ok(vec![])
    }
    async fn refresh(&self) -> SpdlResult<()> {
        Ok(())
    }
    fn distribution_store_gate(&self) -> Option<Arc<dyn Gate>> {
        self.store_gate.clone()
    }
}

#[test]
fn test_gate_discovery() {
    let g: Arc<dyn Gate> = Arc::new(ExampleGate::default());
    let direct = DirectEvaluator {
        gate: Some(g.clone()),
    };
    let backed = StoreBackedEvaluator {
        store_gate: Some(g.clone()),
    };
    assert!(of(&direct).is_some());
    assert!(of(&backed).is_some());

    let no_direct = DirectEvaluator { gate: None };
    let no_backed = StoreBackedEvaluator { store_gate: None };
    assert!(of(&no_direct).is_none());
    assert!(of(&no_backed).is_none());
}

#[test]
fn test_routing_and_failure_policy() {
    let request = RequestContext {
        service_name: "app".into(),
        ..Default::default()
    };

    struct Case {
        name: &'static str,
        route: Route,
        response: Option<Response>,
        err_kind: Option<MockErrKind>,
        op: Operation,
        handled: bool,
        forwarded: bool,
        reason: &'static str,
    }

    let cases = [
        Case {
            name: "local",
            route: Route::default(),
            response: None,
            err_kind: None,
            op: Operation::IsAllowed,
            handled: false,
            forwarded: false,
            reason: "",
        },
        Case {
            name: "deny route",
            route: Route {
                kind: RouteKind::Unavailable,
                reason: "revoked".into(),
            },
            response: None,
            err_kind: None,
            op: Operation::IsAllowed,
            handled: true,
            forwarded: false,
            reason: "revoked",
        },
        Case {
            name: "unknown route",
            route: Route {
                kind: RouteKind::Other(99),
                reason: String::new(),
            },
            response: None,
            err_kind: None,
            op: Operation::IsAllowed,
            handled: true,
            forwarded: false,
            reason: "fallback_unavailable",
        },
        Case {
            name: "allow",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: Some(Response {
                allowed: true,
                ..Default::default()
            }),
            err_kind: None,
            op: Operation::IsAllowed,
            handled: true,
            forwarded: true,
            reason: "",
        },
        Case {
            name: "nil response",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: None,
            err_kind: None,
            op: Operation::IsAllowed,
            handled: true,
            forwarded: true,
            reason: "fallback_unavailable",
        },
        Case {
            name: "generic error",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: None,
            err_kind: Some(MockErrKind::Generic),
            op: Operation::IsAllowed,
            handled: true,
            forwarded: true,
            reason: "fallback_unavailable",
        },
        Case {
            name: "wrapped reason",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: None,
            err_kind: Some(MockErrKind::WrappedUnavailable),
            op: Operation::IsAllowed,
            handled: true,
            forwarded: true,
            reason: "revoked",
        },
        Case {
            name: "diagnose",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: None,
            err_kind: None,
            op: Operation::Diagnose,
            handled: true,
            forwarded: false,
            reason: "fallback_unavailable",
        },
        Case {
            name: "discover",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: None,
            err_kind: None,
            op: Operation::Discover,
            handled: true,
            forwarded: false,
            reason: "fallback_unavailable",
        },
        Case {
            name: "all granted roles",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: Some(Response {
                roles: vec!["admin".into()],
                ..Default::default()
            }),
            err_kind: None,
            op: Operation::AllGrantedRoles,
            handled: true,
            forwarded: true,
            reason: "",
        },
        Case {
            name: "all granted permissions",
            route: Route {
                kind: RouteKind::Fallback,
                reason: String::new(),
            },
            response: Some(Response {
                permissions: vec![Permission {
                    resource: "r".into(),
                    actions: vec!["get".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            err_kind: None,
            op: Operation::AllGrantedPermissions,
            handled: true,
            forwarded: true,
            reason: "",
        },
    ];

    futures::executor::block_on(async {
        for tc in cases {
            let g = ExampleGate {
                route: tc.route,
                response: tc.response.clone(),
                err_kind: tc.err_kind,
                ..Default::default()
            };
            let (resp, handled, err) = dispatch(Some(&g), tc.op, &request).await;
            assert_eq!(handled, tc.handled, "case {}", tc.name);
            assert_eq!(
                *g.forwarded.lock().unwrap(),
                tc.forwarded,
                "case {}",
                tc.name
            );
            if !tc.reason.is_empty() {
                let err = err.expect("expected error");
                assert_eq!(reason(&err), tc.reason, "case {}", tc.name);
            } else {
                assert!(err.is_none(), "case {}", tc.name);
            }
            if handled {
                let events = g.events.lock().unwrap();
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].operation, tc.op);
                assert_eq!(events[0].service_name, "app");
                assert_eq!(events[0].reason, tc.reason);
            }
            if let Some(resp) = resp {
                assert_eq!(Some(resp), tc.response);
            }
        }

        let (_, handled, err) = dispatch(None, Operation::IsAllowed, &request).await;
        assert!(!handled && err.is_none());
        assert_eq!(UnavailableError::new("revoked").to_string(), "revoked");

        struct NoAuditGate;
        #[async_trait]
        impl Gate for NoAuditGate {
            fn route(&self, _service_name: &str) -> Route {
                Route {
                    kind: RouteKind::Fallback,
                    reason: String::new(),
                }
            }
            async fn forward(
                &self,
                _op: Operation,
                _request: &RequestContext,
            ) -> Result<Option<Response>, Box<dyn Error + Send + Sync>> {
                Ok(Some(Response {
                    allowed: true,
                    ..Default::default()
                }))
            }
        }
        let no_audit = NoAuditGate;
        assert!(no_audit.as_auditor().is_none());
        let (resp, handled, err) = dispatch(Some(&no_audit), Operation::IsAllowed, &request).await;
        assert!(handled && err.is_none() && resp.unwrap().allowed);
    });

    assert_eq!(Operation::IsAllowed.to_string(), "IsAllowed");
    assert_eq!(Operation::AllGrantedRoles.to_string(), "GetAllGrantedRoles");
    assert_eq!(
        Operation::AllGrantedPermissions.to_string(),
        "GetAllGrantedPermissions"
    );
    assert_eq!(Operation::Diagnose.to_string(), "Diagnose");
    assert_eq!(Operation::Discover.to_string(), "Discover");
}

#[test]
fn test_evaluation_failure_cannot_grant_or_mutate_shared_response() {
    let original = Response {
        allowed: true,
        reason: Reason::GrantPolicyFound,
        error_message: "evaluation failed".into(),
        ..Default::default()
    };
    let g = ExampleGate {
        route: Route {
            kind: RouteKind::Fallback,
            reason: String::new(),
        },
        response: Some(original.clone()),
        ..Default::default()
    };
    let req = RequestContext {
        service_name: "app".into(),
        ..Default::default()
    };
    futures::executor::block_on(async {
        let (result, handled, err) = dispatch(Some(&g), Operation::IsAllowed, &req).await;
        assert!(handled && err.is_none());
        let result = result.unwrap();
        assert!(!result.allowed);
        assert_eq!(result.reason, Reason::ErrorInEvaluation);
        assert_eq!(result.error_message, "evaluation failed");

        assert!(original.allowed);
        assert_eq!(original.reason, Reason::GrantPolicyFound);

        let events = g.events.lock().unwrap();
        assert!(!events[0].allowed);
        assert_eq!(events[0].reason, "evaluation_error");
    });
}

#[test]
fn test_filter_metadata() {
    let mut input: BTreeMap<String, Vec<String>> = BTreeMap::from([
        ("X-Policy-Revision".into(), vec!["42".into(), "43".into()]),
        ("X-Quota".into(), vec!["".into(), "7".into()]),
        ("Connection".into(), vec![" X-Hop, x-other ".into(), "X-Last".into()]),
        ("x-hop".into(), vec!["secret".into()]),
        ("X-Other".into(), vec!["secret".into()]),
        ("X-Last".into(), vec!["secret".into()]),
        ("".into(), vec!["empty key".into()]),
        ("bad key".into(), vec!["invalid".into()]),
        (":status".into(), vec!["200".into()]),
        (
            "X-Invalid".into(),
            vec![
                "bad\r\nInjected: true".into(),
                "bad\tvalue".into(),
                "非ASCII".into(),
                "safe".into(),
            ],
        ),
        ("X-Empty".into(), vec![]),
        ("grpc-status".into(), vec!["0".into()]),
        ("example-bin".into(), vec!["binary".into()]),
    ]);
    for key in [
        "Proxy-Connection",
        "Keep-Alive",
        "Proxy-Authenticate",
        "Proxy-Authorization",
        "TE",
        "Trailer",
        "Transfer-Encoding",
        "Upgrade",
        "Set-Cookie",
        "Content-Length",
        "Content-Type",
        "Content-Encoding",
        "Content-Range",
        "Content-MD5",
        "Digest",
        "Content-Digest",
        "Repr-Digest",
        "ETag",
        "Last-Modified",
        "Accept-Ranges",
        "Content-Disposition",
        "Content-Location",
        "Content-Language",
        "Cache-Control",
        "Retry-After",
        "X-Speedle-Decision-Source",
        "Speedle-Principals",
        "WWW-Authenticate",
        "Date",
        "Server",
    ] {
        input.insert(key.into(), vec!["secret".into()]);
    }

    let want = BTreeMap::from([
        ("x-invalid".into(), vec!["safe".into()]),
        ("x-policy-revision".into(), vec!["42".into(), "43".into()]),
        ("x-quota".into(), vec!["".into(), "7".into()]),
    ]);
    let mut got = filter_metadata(Some(&input)).unwrap();
    assert_eq!(got, want);
    got.get_mut("x-policy-revision").unwrap()[0] = "changed".into();
    assert_eq!(input["X-Policy-Revision"][0], "42");
    assert_eq!(input["Connection"].len(), 2);

    assert!(filter_metadata(None).is_none());
}

#[test]
fn test_generate_policies_for_anonymous_request() {
    assert_eq!(DEFAULT_MAX_DISCOVER_REQUEST_NUM, 50_000);
    assert_eq!(DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST, 100);

    let requests = vec![RequestContext {
        service_name: "svc".into(),
        resource: "/r".into(),
        action: "get".into(),
        ..Default::default()
    }];
    let services = generate_policies_from_discover_requests(&requests, "", "", "").unwrap();
    let svc = services.get("svc").expect("svc should exist");
    assert_eq!(svc.policies.len(), 1);
    assert_eq!(
        svc.policies[0].principals,
        vec![vec![format!("role:{BUILTIN_ROLE_ANONYMOUS}")]]
    );
}

#[test]
fn test_generate_policies_filters_principals() {
    let alice = Principal {
        principal_type: PRINCIPAL_TYPE_USER.into(),
        name: "alice".into(),
        idd: "corp".into(),
    };
    let devs = Principal {
        principal_type: PRINCIPAL_TYPE_GROUP.into(),
        name: "devs".into(),
        idd: String::new(),
    };
    let requests = vec![
        RequestContext {
            service_name: "svc".into(),
            resource: "/a".into(),
            action: "get".into(),
            subject: Some(Subject {
                principals: vec![devs, alice.clone()],
                ..Default::default()
            }),
            ..Default::default()
        },
        RequestContext {
            service_name: "svc".into(),
            resource: "/a".into(),
            action: "put".into(),
            subject: Some(Subject {
                principals: vec![alice.clone()],
                ..Default::default()
            }),
            ..Default::default()
        },
        RequestContext {
            service_name: "svc".into(),
            resource: "/a".into(),
            action: "put".into(),
            subject: Some(Subject {
                principals: vec![alice],
                ..Default::default()
            }),
            ..Default::default()
        },
        RequestContext {
            service_name: "svc".into(),
            resource: "/b".into(),
            action: "get".into(),
            ..Default::default()
        },
        RequestContext {
            service_name: "svc".into(),
            resource: "/b".into(),
            action: "put".into(),
            subject: Some(Subject::default()),
            ..Default::default()
        },
        RequestContext {
            service_name: "svc".into(),
            resource: "/b".into(),
            action: "put".into(),
            ..Default::default()
        },
    ];

    let services =
        generate_policies_from_discover_requests(&requests, PRINCIPAL_TYPE_USER, "alice", "corp")
            .unwrap();
    let svc = services.get("svc").unwrap();
    assert_eq!(svc.role_policies.len(), 1);
    assert_eq!(svc.role_policies[0].principals[0], "idd=corp:user:alice");

    let mut alice_actions = Vec::new();
    let mut anon_actions = Vec::new();
    for policy in &svc.policies {
        match policy.principals[0][0].as_str() {
            "role:role_idd=corp:user:alice" => {
                alice_actions = policy.permissions[0].actions.clone();
            }
            p if p == format!("role:{BUILTIN_ROLE_ANONYMOUS}") => {
                anon_actions = policy.permissions[0].actions.clone();
            }
            _ => {}
        }
    }
    assert_eq!(alice_actions, vec!["get", "put"]);
    assert_eq!(anon_actions, vec!["get", "put"]);

    let all = generate_policies_from_discover_requests(&requests, "", "", "").unwrap();
    assert_eq!(all["svc"].role_policies.len(), 2);
}
