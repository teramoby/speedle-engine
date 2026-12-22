//! AdsRestClient against a real Speedle ADS (plaintext and mutual TLS) and
//! against scripted Axum servers for protocol, status and timeout failures.

mod common;

use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
use common::{closed_port, library, origin, serve_axum, AdsServer, Pki};
use serde_json::{json, Value};
use speedle_api::ads::{EvaluationStatus, Reason, RequestContext};
use speedle_integrations::{
    adsclient::{AdsClientConfig, AdsClientError, AdsRestClient},
    Authorizer,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

const ATZ: &str = "/authz-check/v1";

#[tokio::test]
async fn real_server_decisions() {
    let server = AdsServer::start(None).await;
    let client = AdsRestClient::new(server.rest_url()).unwrap();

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

    let none = client
        .is_allowed_decision(&library("carol", "get", "/books"))
        .await
        .unwrap();
    assert!(!none.allowed);
    assert_eq!(none.reason, Reason::NoApplicablePolicies);

    // ADS reports an unknown service with an error message, which the
    // client surfaces as an evaluation error rather than a plain denial.
    match client
        .is_allowed_decision(&common::ctx("nope", "alice", "get", "/books"))
        .await
    {
        Err(AdsClientError::Evaluation { reason, message }) => {
            assert_eq!(reason, Reason::ServiceNotFound);
            assert!(message.contains("nope"), "{message}");
        }
        other => panic!("expected an evaluation error, got {other:?}"),
    }

    let discovered = client
        .discover(&library("carol", "get", "/anything"))
        .await
        .unwrap();
    assert!(discovered.allowed);
    assert_eq!(discovered.reason, Reason::DiscoverMode);

    // The Authorizer impl forwards to is_allowed.
    let authorizer: Arc<dyn Authorizer> = Arc::new(client.clone());
    assert!(authorizer
        .authorize(&library("alice", "get", "/books"))
        .await
        .unwrap());
    assert!(!authorizer
        .authorize(&library("mallory", "get", "/books"))
        .await
        .unwrap());

    server.shutdown().await;
}

#[tokio::test]
async fn real_server_typed_attributes() {
    let server = AdsServer::start(None).await;
    let client = AdsRestClient::new(server.rest_url()).unwrap();
    let mut ctx = library("alice", "read", "/tagged");
    ctx.attributes.insert("tag".into(), "blue".into());
    // Additional attribute kinds exercise each REST type tag.
    ctx.attributes.insert("level".into(), json!(3));
    ctx.attributes.insert("active".into(), json!(true));
    ctx.attributes.insert("labels".into(), json!(["a", "b"]));
    ctx.attributes.insert("scores".into(), json!([1.5, 2]));
    ctx.attributes.insert("empty".into(), json!([]));
    assert!(client.is_allowed(&ctx).await.unwrap());

    ctx.attributes.insert("tag".into(), "red".into());
    let decision = client.is_allowed_decision(&ctx).await.unwrap();
    assert!(!decision.allowed);

    // Untyped values are sent without a type and ADS rejects null.
    ctx.attributes.insert("broken".into(), Value::Null);
    match client.is_allowed(&ctx).await {
        Err(AdsClientError::Status { status, message }) => {
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(message.contains("null"), "{message}");
        }
        other => panic!("expected an HTTP status error, got {other:?}"),
    }
    server.shutdown().await;
}

#[tokio::test]
async fn real_server_roles_permissions_and_diagnose() {
    let server = AdsServer::start(None).await;
    let client = AdsRestClient::new(server.rest_url()).unwrap();

    let roles = client
        .get_all_granted_roles(&library("alice", "read", "/docs/a"))
        .await
        .unwrap();
    assert_eq!(roles, vec!["reader".to_owned()]);
    let none = client
        .get_all_granted_roles(&library("carol", "read", "/docs/a"))
        .await
        .unwrap();
    assert!(none.is_empty());

    let permissions = client
        .get_all_granted_permissions(&library("alice", "get", "/books"))
        .await
        .unwrap();
    assert!(permissions
        .iter()
        .any(|p| p.resource == "/books" && p.actions == ["get"]));
    assert!(client
        .get_all_granted_permissions(&library("carol", "get", "/books"))
        .await
        .unwrap()
        .is_empty());

    let mut ctx = library("bob", "read", "/docs/report");
    ctx.attributes.insert("tag".into(), "green".into());
    let result = client.diagnose(&ctx).await.unwrap();
    assert!(result.allowed);
    assert_eq!(result.reason, Reason::GrantPolicyFound);
    assert_eq!(result.granted_roles, vec!["reader".to_owned()]);
    let echoed = result.request_ctx.expect("echoed request");
    assert_eq!(echoed.resource, "/docs/report");
    assert_eq!(echoed.attributes.get("tag"), Some(&json!("green")));
    let role = result
        .role_policies
        .iter()
        .find(|r| r.principals.iter().any(|p| p.contains("bob")))
        .expect("bob's role policy");
    assert_eq!(role.resource_expressions, vec!["^/docs/.*$".to_owned()]);
    assert_eq!(role.status, EvaluationStatus::TakeEffect);
    assert!(result
        .policies
        .iter()
        .any(|p| p.status == EvaluationStatus::TakeEffect));
    server.shutdown().await;
}

#[tokio::test]
async fn real_server_mutual_tls() {
    let pki = Pki::generate();
    let server = AdsServer::start(Some(&pki)).await;
    let ctx = library("alice", "get", "/books");

    let client = AdsClientConfig::new(server.rest_url())
        .ca_pem(&pki.ca_pem)
        .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        .build_rest()
        .unwrap();
    assert!(client.is_allowed(&ctx).await.unwrap());

    // The listener demands a client certificate.
    let anonymous = AdsClientConfig::new(server.rest_url())
        .ca_pem(&pki.ca_pem)
        .build_rest()
        .unwrap();
    assert!(matches!(
        anonymous.is_allowed(&ctx).await,
        Err(AdsClientError::Http(_))
    ));

    // A different trust anchor cannot verify the server.
    let untrusted = AdsClientConfig::new(server.rest_url())
        .ca_pem(&pki.other_ca_pem)
        .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        .build_rest()
        .unwrap();
    assert!(matches!(
        untrusted.is_allowed(&ctx).await,
        Err(AdsClientError::Http(_))
    ));

    // Public roots do not include the test CA either.
    let public = AdsRestClient::new(server.rest_url()).unwrap();
    assert!(matches!(
        public.is_allowed(&ctx).await,
        Err(AdsClientError::Http(_))
    ));
    server.shutdown().await;
}

/// A scripted ADS: each operation answers with a fixed status and raw body,
/// and the most recent request payload is captured for inspection.
#[derive(Clone, Default)]
struct Mock {
    seen: Arc<Mutex<Option<Value>>>,
}

impl Mock {
    async fn serve(&self, routes: Vec<(&'static str, StatusCode, String)>) -> String {
        let mut router = Router::new();
        for (path, status, body) in routes {
            let seen = self.seen.clone();
            router = router.route(
                &format!("{ATZ}/{path}"),
                post(move |Json(payload): Json<Value>| async move {
                    *seen.lock().unwrap() = Some(payload);
                    (
                        status,
                        [(http::header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                        .into_response()
                }),
            );
        }
        origin(serve_axum(router).await, false)
    }
    fn payload(&self) -> Value {
        self.seen
            .lock()
            .unwrap()
            .clone()
            .expect("a captured request")
    }
}

#[tokio::test]
async fn sends_the_public_rest_payload() {
    let mock = Mock::default();
    let url = mock
        .serve(vec![(
            "is-allowed",
            StatusCode::OK,
            r#"{"allowed":true,"reason":0}"#.into(),
        )])
        .await;
    let client = AdsRestClient::new(url).unwrap();
    let mut ctx = library("alice", "get", "/books");
    if let Some(subject) = ctx.subject.as_mut() {
        subject.token = "tok".into();
        subject.token_type = "jwt".into();
    }
    ctx.attributes.insert("s".into(), json!("x"));
    ctx.attributes.insert("n".into(), json!(1));
    ctx.attributes.insert("b".into(), json!(false));
    ctx.attributes.insert("list".into(), json!([true]));
    ctx.attributes.insert("obj".into(), json!({"k": 1}));
    assert!(client.is_allowed(&ctx).await.unwrap());

    let payload = mock.payload();
    assert_eq!(payload["serviceName"], "library");
    assert_eq!(payload["action"], "get");
    assert_eq!(payload["resource"], "/books");
    assert_eq!(payload["subject"]["token"], "tok");
    assert_eq!(payload["subject"]["tokenType"], "jwt");
    assert_eq!(payload["subject"]["principals"][0]["name"], "alice");
    let kinds: Vec<(String, String)> = payload["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["name"].as_str().unwrap().to_owned(),
                a["type"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    for (name, kind) in [
        ("s", "string"),
        ("n", "numeric"),
        ("b", "bool"),
        ("list", "bool"),
        ("obj", ""),
    ] {
        assert!(
            kinds.contains(&(name.to_owned(), kind.to_owned())),
            "{name} as {kind:?} in {kinds:?}"
        );
    }

    // Without a subject the payload carries a JSON null.
    let anonymous = RequestContext {
        service_name: "library".into(),
        resource: "/books".into(),
        action: "get".into(),
        ..Default::default()
    };
    client.is_allowed(&anonymous).await.unwrap();
    assert!(mock.payload()["subject"].is_null());
}

#[tokio::test]
async fn decision_bodies_are_checked() {
    let mock = Mock::default();
    let url = mock
        .serve(vec![
            (
                "is-allowed",
                StatusCode::OK,
                r#"{"allowed":true,"reason":0,"errorMessage":"function failed"}"#.into(),
            ),
            (
                "discover",
                StatusCode::OK,
                r#"{"allowed":false,"reason":4}"#.into(),
            ),
        ])
        .await;
    let client = AdsRestClient::new(url).unwrap();
    let ctx = library("alice", "get", "/books");
    match client.is_allowed(&ctx).await {
        Err(AdsClientError::Evaluation { reason, message }) => {
            assert_eq!(reason, Reason::GrantPolicyFound);
            assert_eq!(message, "function failed");
        }
        other => panic!("expected an evaluation error, got {other:?}"),
    }
    match client.discover(&ctx).await {
        Err(AdsClientError::Evaluation { reason, message }) => {
            assert_eq!(reason, Reason::ErrorInEvaluation);
            assert!(message.is_empty());
        }
        other => panic!("expected an evaluation error, got {other:?}"),
    }
    // An Authorizer turns an evaluation error into an Err, never an allow.
    assert!(client.authorize(&ctx).await.is_err());
}

#[tokio::test]
async fn missing_reason_and_null_collections_default() {
    let mock = Mock::default();
    let url = mock
        .serve(vec![
            ("is-allowed", StatusCode::OK, r#"{"allowed":true}"#.into()),
            (
                "discover",
                StatusCode::OK,
                r#"{"allowed":true,"reason":null}"#.into(),
            ),
            ("all-granted-roles", StatusCode::OK, "null".into()),
            ("all-granted-permissions", StatusCode::OK, "null".into()),
        ])
        .await;
    let client = AdsRestClient::new(url).unwrap();
    let ctx = library("alice", "get", "/books");
    let decision = client.is_allowed_decision(&ctx).await.unwrap();
    assert!(decision.allowed);
    assert_eq!(decision.reason, Reason::ReasonNotAvailable);
    assert_eq!(
        client.discover(&ctx).await.unwrap().reason,
        Reason::ReasonNotAvailable
    );
    assert!(client.get_all_granted_roles(&ctx).await.unwrap().is_empty());
    assert!(client
        .get_all_granted_permissions(&ctx)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn http_status_errors() {
    let mock = Mock::default();
    let url = mock
        .serve(vec![
            (
                "is-allowed",
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"store unavailable"}"#.into(),
            ),
            ("discover", StatusCode::BAD_GATEWAY, "<html>".into()),
            (
                "all-granted-roles",
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":7}"#.into(),
            ),
            // Redirects are never followed.
            ("all-granted-permissions", StatusCode::FOUND, String::new()),
        ])
        .await;
    let client = AdsRestClient::new(url).unwrap();
    let ctx = library("alice", "get", "/books");
    let status = |r: Result<_, AdsClientError>| match r {
        Err(AdsClientError::Status { status, message }) => (status, message),
        Err(other) => panic!("expected an HTTP status error, got {other}"),
        Ok(_) => panic!("expected an HTTP status error"),
    };
    assert_eq!(
        status(client.is_allowed(&ctx).await.map(|_| ())),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "store unavailable".into()
        )
    );
    assert_eq!(
        status(client.discover(&ctx).await.map(|_| ())),
        (StatusCode::BAD_GATEWAY, "unexpected HTTP status".into())
    );
    assert_eq!(
        status(client.get_all_granted_roles(&ctx).await.map(|_| ())),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "unexpected HTTP status".into()
        )
    );
    assert_eq!(
        status(client.get_all_granted_permissions(&ctx).await.map(|_| ())),
        (StatusCode::FOUND, "unexpected HTTP status".into())
    );
    // Unrouted operations surface the server's 404 as well.
    assert_eq!(
        status(client.diagnose(&ctx).await.map(|_| ())).0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn malformed_and_oversized_bodies() {
    let mock = Mock::default();
    let huge = format!("[\"{}\"]", "x".repeat(5 * 1024 * 1024));
    let url = mock
        .serve(vec![
            ("is-allowed", StatusCode::OK, "{not json".into()),
            ("discover", StatusCode::OK, r#"{"reason":0}"#.into()),
            ("all-granted-roles", StatusCode::OK, huge),
            (
                "all-granted-permissions",
                StatusCode::OK,
                r#"[{"resource":1}]"#.into(),
            ),
        ])
        .await;
    let client = AdsRestClient::new(url).unwrap();
    let ctx = library("alice", "get", "/books");
    assert!(matches!(
        client.is_allowed(&ctx).await,
        Err(AdsClientError::Json(_))
    ));
    assert!(matches!(
        client.discover(&ctx).await,
        Err(AdsClientError::Json(_))
    ));
    match client.get_all_granted_roles(&ctx).await {
        Err(AdsClientError::Protocol(msg)) => assert_eq!(msg, "response exceeds 4 MiB"),
        other => panic!("expected a size error, got {other:?}"),
    }
    assert!(matches!(
        client.get_all_granted_permissions(&ctx).await,
        Err(AdsClientError::Json(_))
    ));
}

async fn diagnose_with(body: Value) -> Result<speedle_api::ads::EvaluationResult, AdsClientError> {
    let mock = Mock::default();
    let url = mock
        .serve(vec![("diagnose", StatusCode::OK, body.to_string())])
        .await;
    AdsRestClient::new(url)
        .unwrap()
        .diagnose(&library("alice", "get", "/books"))
        .await
}

#[tokio::test]
async fn diagnose_normalizes_the_rest_shape() {
    let result = diagnose_with(json!({
        "allowed": false,
        "reason": "DENY_POLICY_FOUND",
        "requestContext": {
            "serviceName": "library",
            "resource": "/books",
            "action": "get",
            "attributes": [
                {"name": "tag", "type": "string", "value": "blue"},
                {"name": "n", "type": "numeric", "value": 2}
            ]
        },
        "grantedRoles": ["reader"],
        "rolePolicies": [
            {"status": "ignored", "id": "r1", "resourceExpressions": ["^/a$"]},
            "not an object"
        ],
        "policies": [
            {"status": "conditionFailed", "id": "p1", "effect": "deny",
             "condition": {"conditionExpression": "x", "evaluationResult": "false"}}
        ]
    }))
    .await;
    // The second role entry is not an object, so it is left untouched and
    // the strongly typed decode rejects it.
    assert!(matches!(result, Err(AdsClientError::Json(_))));

    let result = diagnose_with(json!({
        "allowed": false,
        "reason": "DENY_POLICY_FOUND",
        "requestContext": {
            "serviceName": "library",
            "attributes": [
                {"name": "tag", "type": "string", "value": "blue"},
                {"name": "n", "type": "numeric", "value": 2}
            ]
        },
        "rolePolicies": [
            {"status": "ignored", "id": "r1", "resourceExpressions": ["^/a$"]},
            {"status": "takeEffect", "id": "r2"}
        ],
        "policies": [
            {"status": "conditionFailed", "id": "p1", "effect": "deny",
             "condition": {"conditionExpression": "x", "evaluationResult": "false"}}
        ]
    }))
    .await
    .unwrap();
    assert!(!result.allowed);
    assert_eq!(result.reason, Reason::DenyPolicyFound);
    let input = result.request_ctx.unwrap();
    assert_eq!(input.attributes["tag"], json!("blue"));
    assert_eq!(input.attributes["n"], json!(2));
    assert_eq!(result.role_policies[0].resource_expressions, ["^/a$"]);
    assert_eq!(result.role_policies[0].status, EvaluationStatus::Ignored);
    assert!(result.role_policies[1].resource_expressions.is_empty());
    assert_eq!(
        result.policies[0]
            .condition
            .as_ref()
            .unwrap()
            .evaluation_result,
        "false"
    );

    // Only the REST attribute array is normalized. Any other attributes
    // value is removed from the echoed input (current client behavior).
    let result = diagnose_with(json!({
        "allowed": true,
        "reason": "GRANT_POLICY_FOUND",
        "requestContext": {"serviceName": "library", "attributes": {"k": "v"}}
    }))
    .await
    .unwrap();
    let input = result.request_ctx.unwrap();
    assert_eq!(input.service_name, "library");
    assert!(input.attributes.is_empty());
    let result = diagnose_with(json!({
        "allowed": true, "reason": "GRANT_POLICY_FOUND", "requestContext": null
    }))
    .await
    .unwrap();
    assert!(result.request_ctx.is_none());
}

#[tokio::test]
async fn diagnose_rejects_incomplete_bodies() {
    for body in [
        json!({}),
        json!({"allowed": true}),
        json!({"reason": "GRANT_POLICY_FOUND"}),
        json!({"allowed": "yes", "reason": "GRANT_POLICY_FOUND"}),
        json!({"allowed": true, "reason": 0}),
    ] {
        match diagnose_with(body.clone()).await {
            Err(AdsClientError::Protocol(msg)) => assert_eq!(msg, "missing diagnostic decision"),
            other => panic!("{body}: expected a protocol error, got {other:?}"),
        }
    }
    match diagnose_with(json!({
        "allowed": true, "reason": "GRANT_POLICY_FOUND",
        "requestContext": {"attributes": [{"value": 1}]}
    }))
    .await
    {
        Err(AdsClientError::Protocol(msg)) => assert_eq!(msg, "missing diagnostic attribute name"),
        other => panic!("expected a protocol error, got {other:?}"),
    }
    assert!(matches!(
        diagnose_with(json!({"allowed": true, "reason": "SOMETHING_ELSE"})).await,
        Err(AdsClientError::Json(_))
    ));
}

#[tokio::test]
async fn request_timeout() {
    let router = Router::new().route(
        &format!("{ATZ}/is-allowed"),
        post(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Json(json!({"allowed": true, "reason": 0})).into_response()
        }),
    );
    let url = origin(serve_axum(router).await, false);
    let client = AdsClientConfig::new(url)
        .timeout(Duration::from_millis(100))
        .build_rest()
        .unwrap();
    let started = std::time::Instant::now();
    match client.is_allowed(&library("alice", "get", "/books")).await {
        Err(AdsClientError::Http(e)) => assert!(e.is_timeout(), "{e}"),
        other => panic!("expected a timeout, got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn slow_body_stream_times_out() {
    // Headers and a partial body arrive at once; the rest stalls past the timeout.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 64\r\n\r\n[\"reader\"")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let client = AdsClientConfig::new(origin(addr, false))
        .timeout(Duration::from_millis(300))
        .build_rest()
        .unwrap();
    match client
        .get_all_granted_roles(&library("alice", "get", "/books"))
        .await
    {
        Err(AdsClientError::Http(e)) => assert!(e.is_timeout() || e.is_body(), "{e}"),
        other => panic!("expected a body timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn connection_refused() {
    let client = AdsRestClient::new(origin(closed_port().await, false)).unwrap();
    match client.is_allowed(&library("alice", "get", "/books")).await {
        Err(AdsClientError::Http(e)) => assert!(e.is_connect() || e.is_request(), "{e}"),
        other => panic!("expected a transport error, got {other:?}"),
    }
}
