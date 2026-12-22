//! Docker AuthZ plugin router: activation, request/response phases, request
//! context mapping, rejection of malformed requests and evaluator failures.

mod common;

use axum::{body::Body, Router};
use common::{eval_from_spdl, Recorder, Scripted};
use http::{header::CONTENT_TYPE, Request, StatusCode};
use serde_json::{json, Value};
use speedle_integrations::docker_plugin::{
    docker_authz_router, AuthZReq, AuthZRes, PluginActivateRes,
};
use std::sync::Arc;
use tower::ServiceExt;

const DOCKER_SPDL: &str = r#"
[service.docker]
[policy]
GRANT USER alice GET /containers/json
GRANT USER root POST /containers/create
GRANT USER alice GET /images/json
"#;

async fn call(app: &Router, path: &str, body: impl Into<Body>) -> (StatusCode, String, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(CONTENT_TYPE, "application/json")
                .body(body.into())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let kind = response
        .headers()
        .get(CONTENT_TYPE)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, kind, value)
}

fn request(user: &str, method: &str, uri: &str) -> String {
    json!({"User": user, "RequestMethod": method, "RequestUri": uri}).to_string()
}

#[tokio::test]
async fn activate_advertises_authz() {
    let app = docker_authz_router(Arc::new(Scripted::deny()), "docker");
    let (status, kind, body) = call(&app, "/Plugin.Activate", Body::empty()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kind, "application/vnd.docker.plugins.v1.1+json");
    let activated: PluginActivateRes = serde_json::from_value(body).unwrap();
    assert_eq!(activated.implements, ["authz"]);
}

#[tokio::test]
async fn evaluates_both_phases_with_real_policies() {
    let app = docker_authz_router(eval_from_spdl(DOCKER_SPDL), "docker");
    for path in ["/AuthZPlugin.AuthZReq", "/AuthZPlugin.AuthZRes"] {
        let (status, _, body) = call(&app, path, request("alice", "GET", "/containers/json")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"Allow": true}), "{path}");

        let (_, _, body) = call(&app, path, request("bob", "GET", "/containers/json")).await;
        assert_eq!(body, json!({"Allow": false}), "{path}");
    }
    // An empty daemon user is treated as root.
    let (_, _, body) = call(
        &app,
        "/AuthZPlugin.AuthZReq",
        request("", "POST", "/containers/create?name=web"),
    )
    .await;
    assert_eq!(body["Allow"], true);
    // The Go struct spelling RequestURI is accepted as an alias.
    let aliased = json!({"User": "alice", "RequestMethod": "GET", "RequestURI": "/images/json"});
    let (_, _, body) = call(&app, "/AuthZPlugin.AuthZReq", aliased.to_string()).await;
    assert_eq!(body["Allow"], true);
}

#[tokio::test]
async fn ping_bypasses_evaluation() {
    // Even a failing evaluator cannot block the exact /_ping probe.
    let app = docker_authz_router(Arc::new(Scripted::failing()), "docker");
    let (status, _, body) =
        call(&app, "/AuthZPlugin.AuthZReq", request("x", "GET", "/_ping")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"Allow": true}));
    // A versioned ping is evaluated normally and fails closed.
    let (status, _, body) = call(
        &app,
        "/AuthZPlugin.AuthZReq",
        request("x", "GET", "/v1.41/_ping"),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        body,
        json!({"Allow": false, "Err": "Speedle evaluation failed"})
    );
}

#[tokio::test]
async fn evaluator_errors_fail_closed() {
    let app = docker_authz_router(Arc::new(Scripted::failing()), "docker");
    let (status, kind, body) = call(
        &app,
        "/AuthZPlugin.AuthZRes",
        request("alice", "GET", "/containers/json"),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(kind, "application/vnd.docker.plugins.v1.1+json");
    let res: AuthZRes = serde_json::from_value(body).unwrap();
    assert!(!res.allow);
    assert_eq!(res.err, "Speedle evaluation failed");
    assert!(res.msg.is_empty());

    let allowing = docker_authz_router(Arc::new(Scripted::allow()), "docker");
    let (_, _, body) = call(
        &allowing,
        "/AuthZPlugin.AuthZReq",
        request("a", "GET", "/x"),
    )
    .await;
    assert_eq!(body["Allow"], true);
}

#[tokio::test]
async fn rejects_malformed_requests() {
    let recorder = Recorder::answering(true);
    let app = docker_authz_router(recorder.clone(), "docker");
    let cases = [
        (
            "{not json".to_owned(),
            "invalid Docker authorization request",
        ),
        (
            json!({"RequestUri": 7}).to_string(),
            "invalid Docker authorization request",
        ),
        (request("a", "GET", "/bad path"), "invalid Docker URI"),
        (request("a", "GET", ""), "invalid Docker URI"),
        (
            request("a", "GET", "http://host/x"),
            "invalid Docker request target",
        ),
        (request("a", "GET", "*"), "invalid Docker request target"),
        (
            request("a", "GET", "/x#frag"),
            "invalid Docker request target",
        ),
        (
            request("a", "GET", "/x%zz"),
            "invalid Docker request target",
        ),
        (request("a", "GET", "/x%4"), "invalid Docker request target"),
        (request("a", "GET", "/x%"), "invalid Docker request target"),
        (request("a", "", "/x"), "invalid Docker method"),
        (request("a", "GE T", "/x"), "invalid Docker method"),
        (
            request("a", "GET", "/x?request_user=root"),
            "reserved Docker query attribute",
        ),
        (
            request("a", "GET", "/x?a=1&request_time=0"),
            "reserved Docker query attribute",
        ),
    ];
    for (body, expected) in cases {
        let (status, _, reply) = call(&app, "/AuthZPlugin.AuthZReq", body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(reply["Err"], expected, "{body}");
        assert_eq!(reply["Allow"], false, "{body}");
    }
    assert_eq!(
        recorder.calls(),
        0,
        "malformed requests are never evaluated"
    );
}

#[test]
fn request_context_mapping() {
    let req = AuthZReq {
        user: "alice".into(),
        request_method: "get".into(),
        request_uri: "/v1.41/containers/a%2Fb/json?all=1&filter=x&filter=y&label=a%20b".into(),
        ..Default::default()
    };
    let ctx = req.to_request_context("docker").unwrap();
    assert_eq!(ctx.service_name, "docker");
    // Method case and percent-escapes in the path are preserved.
    assert_eq!(ctx.action, "get");
    assert_eq!(ctx.resource, "/v1.41/containers/a%2Fb/json");
    let subject = ctx.subject.unwrap();
    assert_eq!(subject.principals.len(), 1);
    assert_eq!(subject.principals[0].principal_type, "user");
    assert_eq!(subject.principals[0].name, "alice");
    assert_eq!(ctx.attributes["all"], json!("1"));
    assert_eq!(ctx.attributes["filter"], json!(["x", "y"]));
    assert_eq!(ctx.attributes["label"], json!("a b"));

    let root = AuthZReq {
        request_method: "DELETE".into(),
        request_uri: "/containers/x".into(),
        ..Default::default()
    }
    .to_request_context("svc")
    .unwrap();
    assert_eq!(root.subject.unwrap().principals[0].name, "root");
    assert_eq!(root.action, "DELETE");
    assert!(root.attributes.is_empty());
}

#[tokio::test]
async fn router_passes_the_mapped_context_to_the_evaluator() {
    let recorder = Recorder::answering(false);
    let app = docker_authz_router(recorder.clone(), String::from("docker-prod"));
    let (_, _, body) = call(
        &app,
        "/AuthZPlugin.AuthZReq",
        request("bob", "POST", "/containers/create?name=a&name=b"),
    )
    .await;
    assert_eq!(body, json!({"Allow": false}));
    let ctx = recorder.last();
    assert_eq!(ctx.service_name, "docker-prod");
    assert_eq!(ctx.action, "POST");
    assert_eq!(ctx.resource, "/containers/create");
    assert_eq!(ctx.attributes["name"], json!(["a", "b"]));
}

#[test]
fn wire_types_round_trip() {
    let full = AuthZReq {
        user: "alice".into(),
        user_auth_n_method: "TLS".into(),
        request_method: "POST".into(),
        request_uri: "/x".into(),
        request_body: Some("e30=".into()),
        request_headers: Some([("Content-Type".to_owned(), "json".to_owned())].into()),
        request_peer_certificates: Some(vec!["cert".into()]),
        response_status_code: Some(200),
        response_body: Some("b2s=".into()),
        response_headers: Some([("X".to_owned(), "y".to_owned())].into()),
    };
    let value = serde_json::to_value(&full).unwrap();
    for key in [
        "User",
        "UserAuthNMethod",
        "RequestMethod",
        "RequestUri",
        "RequestBody",
        "RequestHeaders",
        "RequestPeerCertificates",
        "ResponseStatusCode",
        "ResponseBody",
        "ResponseHeaders",
    ] {
        assert!(value.get(key).is_some(), "missing {key} in {value}");
    }
    let back: AuthZReq = serde_json::from_value(value).unwrap();
    assert_eq!(back.response_status_code, Some(200));
    assert_eq!(back.user_auth_n_method, "TLS");
    let cloned = back.clone();
    assert_eq!(cloned.request_peer_certificates.unwrap(), ["cert"]);

    // Empty and absent fields are omitted.
    assert_eq!(
        serde_json::to_value(AuthZReq::default()).unwrap(),
        json!({})
    );
    let res = AuthZRes {
        allow: true,
        msg: "ok".into(),
        err: String::new(),
    };
    assert_eq!(
        serde_json::to_value(&res).unwrap(),
        json!({"Allow": true, "Msg": "ok"})
    );
    let parsed: AuthZRes = serde_json::from_str(r#"{"Allow":false,"Err":"e"}"#).unwrap();
    assert_eq!(parsed.err, "e");
    assert!(format!("{parsed:?}").contains("Allow") || format!("{parsed:?}").contains("allow"));
    let activate = PluginActivateRes {
        implements: vec!["authz".into()],
    };
    assert_eq!(
        serde_json::to_value(activate.clone()).unwrap(),
        json!({"Implements": ["authz"]})
    );
    assert!(format!("{activate:?}").contains("authz"));
}
