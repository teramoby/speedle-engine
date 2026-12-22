//! Kubernetes SubjectAccessReview webhook: request mapping, validation,
//! explicit denials and evaluator failures, through the Axum router.

mod common;

use axum::{body::Body, Router};
use common::{eval_from_spdl, Recorder, Scripted};
use http::{header::CONTENT_TYPE, Request, StatusCode};
use serde_json::{json, Value};
use speedle_integrations::k8s_webhook::{
    k8s_webhook_router, NonResourceAttributes, ResourceAttributes, SubjectAccessReview,
    SubjectAccessReviewResponse, SubjectAccessReviewSpec, SubjectAccessReviewStatus, V1, V1BETA1,
};
use std::sync::Arc;
use tower::ServiceExt;

const K8S_SPDL: &str = r#"
[service.cluster]
[policy]
GRANT USER alice get /pods/
GRANT GROUP ops list /pods/web/log
GRANT USER alice get non-res:/healthz
"#;

async fn post(app: &Router, body: impl Into<Body>) -> (StatusCode, Value, String) {
    let response = app
        .clone()
        .oneshot(
            Request::post("/")
                .header(CONTENT_TYPE, "application/json")
                .body(body.into())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    )
}

fn resource_review(user: &str, verb: &str, resource: &str, name: &str, sub: &str) -> Value {
    json!({
        "apiVersion": V1,
        "kind": "SubjectAccessReview",
        "spec": {
            "user": user,
            "groups": ["system:authenticated"],
            "resourceAttributes": {
                "namespace": "default", "verb": verb, "group": "", "version": "v1",
                "resource": resource, "subresource": sub, "name": name
            }
        }
    })
}

fn review(spec: SubjectAccessReviewSpec) -> SubjectAccessReview {
    SubjectAccessReview {
        api_version: V1.into(),
        kind: "SubjectAccessReview".into(),
        spec,
    }
}

fn resource(verb: &str, resource: &str, name: &str, sub: &str) -> Option<ResourceAttributes> {
    Some(ResourceAttributes {
        namespace: "ns".into(),
        verb: verb.into(),
        group: "apps".into(),
        version: "v1".into(),
        resource: resource.into(),
        subresource: sub.into(),
        name: name.into(),
    })
}

#[tokio::test]
async fn real_policies_allow_and_deny_explicitly() {
    let app = k8s_webhook_router(eval_from_spdl(K8S_SPDL), "cluster");

    let (status, body, _) = post(
        &app,
        resource_review("alice", "get", "pods", "", "").to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["apiVersion"], V1);
    assert_eq!(body["kind"], "SubjectAccessReview");
    assert_eq!(body["status"], json!({"allowed": true, "denied": false}));

    let (_, body, _) = post(
        &app,
        resource_review("bob", "get", "pods", "", "").to_string(),
    )
    .await;
    assert_eq!(body["status"], json!({"allowed": false, "denied": true}));

    // Group principals and subresource paths.
    let mut log = resource_review("carol", "list", "pods", "web", "log");
    log["spec"]["groups"] = json!(["ops"]);
    log["apiVersion"] = json!(V1BETA1);
    let (_, body, _) = post(&app, log.to_string()).await;
    assert_eq!(body["apiVersion"], V1BETA1);
    assert_eq!(body["status"]["allowed"], true);

    let health = json!({
        "apiVersion": V1, "kind": "SubjectAccessReview",
        "spec": {"user": "alice", "nonResourceAttributes": {"path": "/healthz", "verb": "get"}}
    });
    let (_, body, _) = post(&app, health.to_string()).await;
    assert_eq!(body["status"]["allowed"], true);
}

#[tokio::test]
async fn evaluator_failure_is_an_explicit_denial() {
    let app = k8s_webhook_router(Arc::new(Scripted::failing()), "cluster");
    let (status, body, _) = post(
        &app,
        resource_review("alice", "get", "pods", "", "").to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response: SubjectAccessReviewResponse = serde_json::from_value(body).unwrap();
    assert!(!response.status.allowed);
    assert!(response.status.denied);
    assert_eq!(
        response.status.evaluation_error,
        "Speedle evaluation failed"
    );
    assert!(response.status.reason.is_empty());
}

#[tokio::test]
async fn rejects_invalid_reviews() {
    let recorder = Recorder::answering(true);
    let app = k8s_webhook_router(recorder.clone(), String::from("cluster"));
    let (status, _, text) = post(&app, "{nope").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(text, "invalid SubjectAccessReview");
    let (status, _, text) = post(&app, json!({"kind": "SubjectAccessReview"}).to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(text, "invalid SubjectAccessReview");

    let mut wrong_kind = resource_review("alice", "get", "pods", "", "");
    wrong_kind["kind"] = json!("TokenReview");
    let (status, _, text) = post(&app, wrong_kind.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(text, "unsupported SubjectAccessReview kind or API version");

    let (status, _, text) =
        post(&app, resource_review("", "get", "pods", "", "").to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(text, "missing Kubernetes identity");
    assert_eq!(recorder.calls(), 0);
}

#[test]
fn validation_messages() {
    let spec = |user: &str, groups: &[&str]| SubjectAccessReviewSpec {
        user: user.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        resource_attributes: resource("get", "pods", "", ""),
        ..Default::default()
    };
    let err = |r: SubjectAccessReview| r.to_request_context("c").unwrap_err();

    let mut bad_version = review(spec("alice", &[]));
    bad_version.api_version = "authorization.k8s.io/v2".into();
    assert_eq!(
        err(bad_version),
        "unsupported SubjectAccessReview kind or API version"
    );
    assert_eq!(err(review(spec("  ", &[]))), "missing Kubernetes identity");
    assert_eq!(
        err(review(spec("alice", &["ok", " "]))),
        "missing Kubernetes identity"
    );

    let with = |r: Option<ResourceAttributes>, n: Option<NonResourceAttributes>| {
        review(SubjectAccessReviewSpec {
            user: "alice".into(),
            resource_attributes: r,
            non_resource_attributes: n,
            ..Default::default()
        })
    };
    for bad in [
        resource("get", "", "", ""),
        resource("get", " ", "", ""),
        resource("get", "pods/x", "", ""),
        resource("get", "pods", "a/b", ""),
        resource("get", "pods", "a", "log/x"),
    ] {
        assert_eq!(err(with(bad, None)), "invalid Kubernetes resource");
    }
    let one_of = "expected exactly one valid resourceAttributes or nonResourceAttributes";
    assert_eq!(err(with(None, None)), one_of);
    let path = |p: &str, verb: &str| {
        Some(NonResourceAttributes {
            path: p.into(),
            verb: verb.into(),
        })
    };
    assert_eq!(err(with(None, path("healthz", "get"))), one_of);
    assert_eq!(
        err(with(
            resource("get", "pods", "", ""),
            path("/healthz", "get")
        )),
        one_of
    );
    assert_eq!(
        err(with(resource(" ", "pods", "", ""), None)),
        "missing Kubernetes verb"
    );
    assert_eq!(
        err(with(None, path("/healthz", ""))),
        "missing Kubernetes verb"
    );
}

#[test]
fn resource_context_mapping() {
    let input = review(SubjectAccessReviewSpec {
        user: "alice".into(),
        groups: vec!["dev".into(), "ops".into()],
        uid: "u-1".into(),
        extra: [
            ("scopes".to_owned(), vec!["a".to_owned()]),
            ("tags".to_owned(), vec!["x".to_owned(), "y".to_owned()]),
        ]
        .into(),
        resource_attributes: resource("update", "deployments", "web", "scale"),
        non_resource_attributes: None,
    });
    let ctx = input.to_request_context("prod").unwrap();
    assert_eq!(ctx.service_name, "prod");
    assert_eq!(ctx.resource, "/deployments/web/scale");
    assert_eq!(ctx.action, "update");
    let principals = ctx.subject.unwrap().principals;
    let names: Vec<_> = principals
        .iter()
        .map(|p| format!("{}:{}", p.principal_type, p.name))
        .collect();
    assert_eq!(names, ["user:alice", "group:dev", "group:ops"]);
    let a = &ctx.attributes;
    assert_eq!(a["uid"], json!("u-1"));
    // Extra values stay lists even with a single entry.
    assert_eq!(a["extra_scopes"], json!(["a"]));
    assert_eq!(a["extra_tags"], json!(["x", "y"]));
    assert_eq!(a["namespace"], json!("ns"));
    assert_eq!(a["name"], json!("web"));
    assert_eq!(a["group"], json!("apps"));
    assert_eq!(a["version"], json!("v1"));
    assert_eq!(a["resource"], json!("deployments"));
    assert_eq!(a["subresource"], json!("scale"));

    // Named resources keep a trailing slash; collections end with one too.
    let path = |name: &str, sub: &str| {
        review(SubjectAccessReviewSpec {
            user: "alice".into(),
            resource_attributes: resource("get", "pods", name, sub),
            ..Default::default()
        })
        .to_request_context("c")
        .unwrap()
        .resource
    };
    assert_eq!(path("", ""), "/pods/");
    assert_eq!(path("web", ""), "/pods/web/");
    assert_eq!(path("", "status"), "/pods/status");

    let ctx = review(SubjectAccessReviewSpec {
        user: "alice".into(),
        non_resource_attributes: Some(NonResourceAttributes {
            path: "/metrics".into(),
            verb: "get".into(),
        }),
        ..Default::default()
    })
    .to_request_context("c")
    .unwrap();
    assert_eq!(ctx.resource, "non-res:/metrics");
    assert_eq!(ctx.action, "get");
    // Without uid or extras only resource attributes would be added.
    assert!(ctx.attributes.is_empty());
}

#[tokio::test]
async fn router_forwards_the_mapped_context() {
    let recorder = Recorder::answering(true);
    let app = k8s_webhook_router(recorder.clone(), "cluster-a");
    let (status, body, _) = post(
        &app,
        resource_review("alice", "delete", "secrets", "db", "").to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"]["allowed"], true);
    let ctx = recorder.last();
    assert_eq!(ctx.service_name, "cluster-a");
    assert_eq!(ctx.resource, "/secrets/db/");
    assert_eq!(ctx.action, "delete");
    assert_eq!(ctx.attributes["namespace"], json!("default"));
}

#[test]
fn wire_types_serialize_like_kubernetes() {
    let response = SubjectAccessReviewResponse {
        api_version: V1.into(),
        kind: "SubjectAccessReview".into(),
        status: SubjectAccessReviewStatus {
            allowed: false,
            denied: true,
            reason: "policy".into(),
            evaluation_error: "e".into(),
        },
    };
    assert_eq!(
        serde_json::to_value(&response).unwrap(),
        json!({
            "apiVersion": V1, "kind": "SubjectAccessReview",
            "status": {"allowed": false, "denied": true, "reason": "policy", "evaluationError": "e"}
        })
    );
    let default_status = serde_json::to_value(SubjectAccessReviewStatus::default()).unwrap();
    assert_eq!(default_status, json!({"allowed": false, "denied": false}));

    let input = review(SubjectAccessReviewSpec {
        user: "alice".into(),
        resource_attributes: resource("get", "pods", "", ""),
        ..Default::default()
    });
    let value = serde_json::to_value(input.clone()).unwrap();
    assert_eq!(value["spec"]["resourceAttributes"]["resource"], "pods");
    assert!(value["spec"].get("nonResourceAttributes").is_none());
    let back: SubjectAccessReview = serde_json::from_value(value).unwrap();
    assert_eq!(back.spec.user, "alice");
    assert!(format!("{back:?}").contains("alice"));
    let parsed: SubjectAccessReviewStatus = serde_json::from_str(r#"{"allowed":true}"#).unwrap();
    assert!(parsed.allowed && !parsed.denied);
}
