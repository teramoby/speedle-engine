//! AdsGrpcClient against a real Speedle ADS (plaintext and mutual TLS) and
//! against a scripted tonic Evaluator for protocol, status and timeout failures.

mod common;

use common::{closed_port, library, origin, AdsServer, Pki};
use serde_json::json;
use speedle_api::ads::{EvaluationStatus, Reason, RequestContext};
use speedle_integrations::{
    adsclient::{AdsClientConfig, AdsClientError, AdsGrpcClient},
    Authorizer,
};
use speedle_svcs::ads_pb::{
    self as pb,
    evaluator_server::{Evaluator, EvaluatorServer},
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tonic::{Request, Response, Status};

#[tokio::test]
async fn real_server_decisions() {
    let server = AdsServer::start(None).await;
    let client = AdsGrpcClient::connect(server.grpc_url()).await.unwrap();

    let granted = client
        .is_allowed_decision(&library("alice", "get", "/books"))
        .await
        .unwrap();
    assert!(granted.allowed);
    assert_eq!(granted.reason, Reason::GrantPolicyFound);
    assert!(client
        .is_allowed(&library("alice", "get", "/books"))
        .await
        .unwrap());
    let denied = client
        .is_allowed_decision(&library("mallory", "get", "/books"))
        .await
        .unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.reason, Reason::DenyPolicyFound);

    let mut tagged = library("alice", "read", "/tagged");
    tagged.attributes.insert("tag".into(), "blue".into());
    assert!(client.is_allowed(&tagged).await.unwrap());
    tagged.attributes.insert("tag".into(), "red".into());
    assert!(!client.is_allowed(&tagged).await.unwrap());

    let discovered = client
        .discover(&library("carol", "get", "/x"))
        .await
        .unwrap();
    assert!(discovered.allowed);
    assert_eq!(discovered.reason, Reason::DiscoverMode);

    let authorizer: Arc<dyn Authorizer> = Arc::new(client.clone());
    assert!(authorizer
        .authorize(&library("alice", "get", "/books"))
        .await
        .unwrap());
    assert!(!authorizer
        .authorize(&library("carol", "get", "/books"))
        .await
        .unwrap());

    // The protobuf attribute map carries strings only.
    for value in [json!(1), json!(true), json!(["a"]), json!(null)] {
        let mut ctx = library("alice", "get", "/books");
        ctx.attributes.insert("bad".into(), value.clone());
        match client.is_allowed(&ctx).await {
            Err(AdsClientError::Request(msg)) => {
                assert!(msg.contains("\"bad\" must be a string"), "{msg}")
            }
            other => panic!("{value}: expected a request error, got {other:?}"),
        }
        assert!(matches!(
            client.discover(&ctx).await,
            Err(AdsClientError::Request(_))
        ));
        assert!(matches!(
            client.get_all_granted_roles(&ctx).await,
            Err(AdsClientError::Request(_))
        ));
        assert!(matches!(
            client.get_all_granted_permissions(&ctx).await,
            Err(AdsClientError::Request(_))
        ));
        assert!(matches!(
            client.diagnose(&ctx).await,
            Err(AdsClientError::Request(_))
        ));
    }
    server.shutdown().await;
}

#[tokio::test]
async fn real_server_roles_permissions_and_diagnose() {
    let server = AdsServer::start(None).await;
    let client = AdsClientConfig::new(server.grpc_url())
        .connect_grpc()
        .await
        .unwrap();
    assert_eq!(
        client
            .get_all_granted_roles(&library("alice", "read", "/docs/a"))
            .await
            .unwrap(),
        vec!["reader".to_owned()]
    );
    assert!(client
        .get_all_granted_roles(&library("carol", "read", "/docs/a"))
        .await
        .unwrap()
        .is_empty());
    let permissions = client
        .get_all_granted_permissions(&library("alice", "get", "/books"))
        .await
        .unwrap();
    assert!(permissions
        .iter()
        .any(|p| p.resource == "/books" && p.actions == ["get"]));

    let mut ctx = library("bob", "read", "/docs/report");
    ctx.attributes.insert("tag".into(), "green".into());
    let result = client.diagnose(&ctx).await.unwrap();
    assert!(result.allowed);
    assert_eq!(result.reason, Reason::GrantPolicyFound);
    assert_eq!(result.granted_roles, vec!["reader".to_owned()]);
    let echoed = result.request_ctx.expect("echoed request");
    assert_eq!(echoed.resource, "/docs/report");
    assert_eq!(echoed.attributes.get("tag"), Some(&json!("green")));
    assert!(result.attributes.is_empty());
    let role = result
        .role_policies
        .iter()
        .find(|r| r.principals.iter().any(|p| p.contains("bob")))
        .expect("bob's role policy");
    assert_eq!(role.resource_expressions, vec!["^/docs/.*$".to_owned()]);
    assert_eq!(role.status, EvaluationStatus::TakeEffect);
    assert!(!result.policies.is_empty());

    // The gRPC server reports unknown services as an RPC status.
    match client
        .is_allowed(&common::ctx("nope", "alice", "get", "/books"))
        .await
    {
        Err(AdsClientError::Grpc(status)) => {
            assert!(status.message().contains("nope"), "{status}")
        }
        other => panic!("expected a gRPC status, got {other:?}"),
    }
    server.shutdown().await;
}

#[tokio::test]
async fn real_server_mutual_tls() {
    let pki = Pki::generate();
    let server = AdsServer::start(Some(&pki)).await;
    let ctx = library("alice", "get", "/books");

    let client = AdsClientConfig::new(server.grpc_url())
        .ca_pem(&pki.ca_pem)
        .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        .connect_grpc()
        .await
        .unwrap();
    assert!(client.is_allowed(&ctx).await.unwrap());
    // A second TLS client reuses the already installed crypto provider.
    let again = AdsClientConfig::new(server.grpc_url())
        .ca_pem(&pki.ca_pem)
        .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        .connect_grpc()
        .await
        .unwrap();
    assert!(again.is_allowed(&ctx).await.unwrap());

    // Without a client certificate the server ends the handshake. Depending
    // on timing this shows up when connecting or on the first call.
    let anonymous = AdsClientConfig::new(server.grpc_url())
        .ca_pem(&pki.ca_pem)
        .timeout(Duration::from_secs(2))
        .connect_grpc()
        .await;
    match anonymous {
        Err(AdsClientError::Transport(_)) => {}
        Ok(client) => assert!(matches!(
            client.is_allowed(&ctx).await,
            Err(AdsClientError::Grpc(_))
        )),
        Err(other) => panic!("expected a TLS failure, got {other}"),
    }

    // An unrelated CA cannot verify the server certificate.
    let untrusted = AdsClientConfig::new(server.grpc_url())
        .ca_pem(&pki.other_ca_pem)
        .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        .timeout(Duration::from_secs(2))
        .connect_grpc()
        .await;
    assert!(matches!(untrusted, Err(AdsClientError::Transport(_))));
    server.shutdown().await;
}

#[tokio::test]
async fn connection_refused() {
    let result = AdsClientConfig::new(origin(closed_port().await, false))
        .timeout(Duration::from_secs(2))
        .connect_grpc()
        .await;
    assert!(matches!(result, Err(AdsClientError::Transport(_))));
}

/// Scripted Evaluator. Each RPC answers from the fields below and records
/// the last request so the client's wire mapping can be inspected.
#[derive(Clone, Default)]
struct Mock {
    decision: pb::IsAllowedResponse,
    debug: pb::EvaluationDebugResponse,
    failure: Option<(tonic::Code, &'static str)>,
    delay: Option<Duration>,
    seen: Arc<Mutex<Option<pb::ContextRequest>>>,
}

impl Mock {
    // Keep tonic's unary signature, as speedle-svcs does.
    #[allow(clippy::result_large_err)]
    async fn answer<T>(
        &self,
        request: Request<pb::ContextRequest>,
        body: T,
    ) -> Result<Response<T>, Status> {
        *self.seen.lock().unwrap() = Some(request.into_inner());
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        match self.failure {
            Some((code, message)) => Err(Status::new(code, message)),
            None => Ok(Response::new(body)),
        }
    }
    fn last(&self) -> pb::ContextRequest {
        self.seen
            .lock()
            .unwrap()
            .clone()
            .expect("a captured request")
    }
}

#[tonic::async_trait]
impl Evaluator for Mock {
    async fn is_allowed(
        &self,
        request: Request<pb::ContextRequest>,
    ) -> Result<Response<pb::IsAllowedResponse>, Status> {
        self.answer(request, self.decision.clone()).await
    }
    async fn get_all_granted_roles(
        &self,
        request: Request<pb::ContextRequest>,
    ) -> Result<Response<pb::AllRoleResponse>, Status> {
        let roles = vec!["b".into(), "a".into()];
        self.answer(request, pb::AllRoleResponse { roles }).await
    }
    async fn get_all_permissions(
        &self,
        request: Request<pb::ContextRequest>,
    ) -> Result<Response<pb::AllPermissionResponse>, Status> {
        let permissions = vec![pb::all_permission_response::Permission {
            resource: "/r".into(),
            actions: vec!["get".into(), "put".into()],
        }];
        self.answer(request, pb::AllPermissionResponse { permissions })
            .await
    }
    async fn discover(
        &self,
        request: Request<pb::ContextRequest>,
    ) -> Result<Response<pb::IsAllowedResponse>, Status> {
        self.answer(request, self.decision.clone()).await
    }
    async fn diagnose(
        &self,
        request: Request<pb::ContextRequest>,
    ) -> Result<Response<pb::EvaluationDebugResponse>, Status> {
        self.answer(request, self.debug.clone()).await
    }
}

async fn serve(mock: Mock) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming =
        tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(EvaluatorServer::new(mock))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    addr
}

async fn client_for(mock: &Mock) -> AdsGrpcClient {
    AdsGrpcClient::connect(origin(serve(mock.clone()).await, false))
        .await
        .unwrap()
}

#[tokio::test]
async fn maps_the_request_onto_protobuf() {
    let mock = Mock {
        decision: pb::IsAllowedResponse {
            allowed: true,
            reason: Reason::GrantPolicyFound as i32,
            err_msg: String::new(),
        },
        ..Default::default()
    };
    let client = client_for(&mock).await;
    let mut ctx = library("alice", "get", "/books");
    if let Some(subject) = ctx.subject.as_mut() {
        subject.token = "tok".into();
        subject.token_type = "jwt".into();
        subject.principals[0].idd = "idp".into();
        subject.principals.push(speedle_api::ads::Principal {
            principal_type: "group".into(),
            name: "staff".into(),
            ..Default::default()
        });
    }
    ctx.attributes.insert("tag".into(), "blue".into());
    assert!(client.is_allowed(&ctx).await.unwrap());
    let sent = mock.last();
    assert_eq!(sent.service_name, "library");
    assert_eq!(sent.resource, "/books");
    assert_eq!(sent.action, "get");
    assert_eq!(sent.attributes["tag"], "blue");
    let subject = sent.subject.unwrap();
    assert_eq!(subject.token, "tok");
    assert_eq!(subject.token_type, "jwt");
    assert_eq!(subject.principals.len(), 2);
    assert_eq!(subject.principals[0].r#type, "user");
    assert_eq!(subject.principals[0].idd, "idp");
    assert_eq!(subject.principals[1].name, "staff");

    let anonymous = RequestContext {
        service_name: "library".into(),
        resource: "/r".into(),
        action: "get".into(),
        ..Default::default()
    };
    assert_eq!(
        client.discover(&anonymous).await.unwrap().reason,
        Reason::GrantPolicyFound
    );
    assert!(mock.last().subject.is_none());

    assert_eq!(
        client.get_all_granted_roles(&anonymous).await.unwrap(),
        ["b", "a"]
    );
    let permissions = client
        .get_all_granted_permissions(&anonymous)
        .await
        .unwrap();
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0].resource, "/r");
    assert_eq!(permissions[0].actions, ["get", "put"]);
    assert!(permissions[0].resource_expression.is_empty());
}

#[tokio::test]
async fn decision_errors() {
    let failing = Mock {
        decision: pb::IsAllowedResponse {
            allowed: true,
            reason: Reason::GrantPolicyFound as i32,
            err_msg: "function failed".into(),
        },
        ..Default::default()
    };
    let client = client_for(&failing).await;
    let ctx = library("alice", "get", "/books");
    match client.is_allowed(&ctx).await {
        Err(AdsClientError::Evaluation { reason, message }) => {
            assert_eq!(reason, Reason::GrantPolicyFound);
            assert_eq!(message, "function failed");
        }
        other => panic!("expected an evaluation error, got {other:?}"),
    }
    assert!(client.authorize(&ctx).await.is_err());

    let error_reason = Mock {
        decision: pb::IsAllowedResponse {
            allowed: false,
            reason: Reason::ErrorInEvaluation as i32,
            err_msg: String::new(),
        },
        ..Default::default()
    };
    assert!(matches!(
        client_for(&error_reason).await.discover(&ctx).await,
        Err(AdsClientError::Evaluation {
            reason: Reason::ErrorInEvaluation,
            ..
        })
    ));

    let unknown_reason = Mock {
        decision: pb::IsAllowedResponse {
            allowed: true,
            reason: 99,
            err_msg: String::new(),
        },
        ..Default::default()
    };
    let client = client_for(&unknown_reason).await;
    assert!(matches!(
        client.is_allowed_decision(&ctx).await,
        Err(AdsClientError::Protocol(_))
    ));
    assert!(matches!(
        client.discover(&ctx).await,
        Err(AdsClientError::Protocol(_))
    ));
}

#[tokio::test]
async fn status_errors_and_timeouts() {
    let denied = Mock {
        failure: Some((tonic::Code::Unavailable, "store down")),
        ..Default::default()
    };
    let client = client_for(&denied).await;
    let ctx = library("alice", "get", "/books");
    let code = |r: Result<(), AdsClientError>| match r {
        Err(AdsClientError::Grpc(status)) => (status.code(), status.message().to_owned()),
        other => panic!("expected a gRPC status, got {other:?}"),
    };
    let expected = (tonic::Code::Unavailable, "store down".to_owned());
    assert_eq!(code(client.is_allowed(&ctx).await.map(|_| ())), expected);
    assert_eq!(code(client.discover(&ctx).await.map(|_| ())), expected);
    assert_eq!(
        code(client.get_all_granted_roles(&ctx).await.map(|_| ())),
        expected
    );
    assert_eq!(
        code(client.get_all_granted_permissions(&ctx).await.map(|_| ())),
        expected
    );
    assert_eq!(code(client.diagnose(&ctx).await.map(|_| ())), expected);

    let slow = Mock {
        delay: Some(Duration::from_secs(5)),
        ..Default::default()
    };
    let addr = serve(slow).await;
    let client = AdsClientConfig::new(origin(addr, false))
        .timeout(Duration::from_millis(200))
        .connect_grpc()
        .await
        .unwrap();
    let started = std::time::Instant::now();
    match client.is_allowed(&ctx).await {
        Err(AdsClientError::Grpc(status)) => assert!(
            matches!(
                status.code(),
                tonic::Code::Cancelled | tonic::Code::DeadlineExceeded
            ),
            "{status}"
        ),
        other => panic!("expected a deadline error, got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(4));
}

fn evaluated_policy(status: &str) -> pb::EvaluatedPolicy {
    pb::EvaluatedPolicy {
        status: status.into(),
        id: "p1".into(),
        name: "policy".into(),
        effect: "grant".into(),
        permissions: vec![pb::evaluated_policy::Permission {
            resource: "/r".into(),
            resource_expression: "^/r.*$".into(),
            actions: vec!["get".into()],
        }],
        principals: vec!["user:alice".into(), "group:staff".into()],
        condition: Some(pb::EvaluatedCondition {
            condition_expression: "a == 'b'".into(),
            evaluation_result: "true".into(),
        }),
    }
}

fn evaluated_role(status: &str) -> pb::EvaluatedRolePolicy {
    pb::EvaluatedRolePolicy {
        status: status.into(),
        id: "r1".into(),
        name: "role".into(),
        effect: "grant".into(),
        roles: vec!["reader".into()],
        principals: vec!["user:alice".into()],
        resources: vec!["/r".into()],
        resource_expressions: vec!["^/r.*$".into()],
        condition: None,
    }
}

#[tokio::test]
async fn diagnose_conversion() {
    let mock = Mock {
        debug: pb::EvaluationDebugResponse {
            allowed: true,
            reason: "GRANT_POLICY_FOUND".into(),
            request_context: Some(pb::ContextRequest {
                service_name: "library".into(),
                resource: "/r".into(),
                action: "get".into(),
                attributes: [("k".to_owned(), "v".to_owned())].into(),
                subject: None,
            }),
            granted_roles: vec!["reader".into()],
            role_policies: vec![evaluated_role("takeEffect"), evaluated_role("")],
            policies: vec![
                evaluated_policy("takeEffect"),
                pb::EvaluatedPolicy {
                    principals: vec![],
                    condition: None,
                    ..evaluated_policy("conditionFailed")
                },
            ],
        },
        ..Default::default()
    };
    let result = client_for(&mock)
        .await
        .diagnose(&library("alice", "get", "/r"))
        .await
        .unwrap();
    assert!(result.allowed);
    assert_eq!(result.reason, Reason::GrantPolicyFound);
    assert_eq!(result.granted_roles, ["reader"]);
    let input = result.request_ctx.unwrap();
    assert_eq!(input.service_name, "library");
    assert_eq!(input.attributes["k"], json!("v"));

    let full = &result.policies[0];
    assert_eq!(full.status, EvaluationStatus::TakeEffect);
    assert_eq!((full.id.as_str(), full.name.as_str()), ("p1", "policy"));
    assert_eq!(full.effect, "grant");
    assert_eq!(full.permissions[0].resource_expression, "^/r.*$");
    assert_eq!(full.permissions[0].actions, ["get"]);
    assert_eq!(full.principals, vec![vec!["user:alice", "group:staff"]]);
    assert_eq!(
        full.condition.as_ref().unwrap().condition_expression,
        "a == 'b'"
    );
    let bare = &result.policies[1];
    assert_eq!(bare.status, EvaluationStatus::ConditionFailed);
    assert!(bare.principals.is_empty());
    assert!(bare.condition.is_none());

    let role = &result.role_policies[0];
    assert_eq!(role.status, EvaluationStatus::TakeEffect);
    assert_eq!(role.roles, ["reader"]);
    assert_eq!(role.resources, ["/r"]);
    assert_eq!(role.resource_expressions, ["^/r.*$"]);
    assert_eq!(result.role_policies[1].status, EvaluationStatus::Unset);
}

#[tokio::test]
async fn diagnose_rejects_unknown_enums() {
    let ctx = library("alice", "get", "/r");
    let base = pb::EvaluationDebugResponse {
        allowed: false,
        reason: "NO_APPLICABLE_POLICIES".into(),
        ..Default::default()
    };
    let cases = [
        pb::EvaluationDebugResponse {
            reason: "MAYBE".into(),
            ..base.clone()
        },
        pb::EvaluationDebugResponse {
            policies: vec![evaluated_policy("bogus")],
            ..base.clone()
        },
        pb::EvaluationDebugResponse {
            role_policies: vec![evaluated_role("bogus")],
            ..base.clone()
        },
    ];
    for debug in cases {
        let mock = Mock {
            debug,
            ..Default::default()
        };
        assert!(matches!(
            client_for(&mock).await.diagnose(&ctx).await,
            Err(AdsClientError::Protocol(_))
        ));
    }
    let ok = Mock {
        debug: base,
        ..Default::default()
    };
    let result = client_for(&ok).await.diagnose(&ctx).await.unwrap();
    assert_eq!(result.reason, Reason::NoApplicablePolicies);
    assert!(result.request_ctx.is_none());
}
