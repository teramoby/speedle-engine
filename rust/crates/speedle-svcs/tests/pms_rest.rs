//! Ports pkg/svcs/pmsrest/handlers_test.go and manager_test.go: every REST
//! route, metadata stamping, content-type enforcement, CORS, body decoding,
//! discovery, and SPDL error code to HTTP status mapping.
mod common;

use axum::{body::Body, Router};
use common::{call, send, MockStore};
use http::{Request, StatusCode};
use serde_json::{json, Value};
use speedle_api::{pms::PolicyStoreManager, ErrorCode};
use speedle_store_file::FileStore;
use speedle_svcs::{pms_rest_router, PmsService};
use std::sync::Arc;

const BASE: &str = "/policy-mgmt/v1";

fn file_router() -> (tempfile::TempDir, Router) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open(dir.path().join("policies.json")).unwrap());
    (dir, pms_rest_router(store))
}
fn mock_router(store: MockStore) -> Router {
    let store: Arc<dyn PolicyStoreManager> = Arc::new(store);
    pms_rest_router(store)
}
fn url(tail: &str) -> String {
    format!("{BASE}{tail}")
}

#[tokio::test]
async fn service_handlers() {
    let (_dir, router) = file_router();
    let svc = json!({"name":"svc","type":"application",
        "policies":[{"name":"p","effect":"grant","principals":[["user:alice"]],
            "permissions":[{"resource":"doc","actions":["read"]}]}],
        "rolePolicies":[{"name":"r","effect":"grant","roles":["reader"],"principals":["user:alice"]}]});
    let (status, headers, body) = call(&router, "POST", &url("/service"), svc.to_string()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert_eq!(body["metadata"]["createby"], "creator");
    assert!(body["metadata"]["createtime"].as_str().unwrap().len() >= 20);
    assert!(!body["policies"][0]["id"].as_str().unwrap().is_empty());
    assert!(!body["rolePolicies"][0]["id"].as_str().unwrap().is_empty());

    // Already exists is a Go-compatible 400 with a fixed body.
    let (status, _, body) = call(&router, "POST", &url("/service"), svc.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error":"Service already exists."}));

    // A service without nested policies is returned without a store reload,
    // and requests without a principal header carry no creator.
    let request = Request::post(url("/service"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"name":"plain"}"#))
        .unwrap();
    let (status, _, body) = send(&router, request).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["metadata"].get("createby").is_none());

    let (status, _, body) = call(&router, "GET", &url("/service"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 2);
    let (status, _, body) = call(&router, "GET", &url("/service/svc"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "svc");
    let (status, _, body) = call(&router, "GET", &url("/service/ghost"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body["error"].as_str().unwrap().starts_with("SPDL-1002"));

    let (status, _, body) = call(&router, "GET", &url("/policy-counts"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["svc"]["policycount"], 1);
    assert_eq!(body["svc"]["rolePolicycount"], 1);

    let (status, _, body) = call(&router, "DELETE", &url("/service/plain"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(body, Value::Null);
    let (status, _, _) = call(&router, "DELETE", &url("/service/plain"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&router, "DELETE", &url("/service"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, body) = call(&router, "GET", &url("/service"), "").await;
    assert_eq!(body, json!([]));
}

#[tokio::test]
async fn global_service_rules() {
    let (_dir, router) = file_router();
    let global = json!({"name":"global","policies":[{"name":"p","effect":"grant"}]});
    let (status, _, body) = call(&router, "POST", &url("/service"), global.to_string()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"],
        "SPDL-0004 global policy doesn't support authorization policies"
    );
    let (status, _, _) = call(&router, "POST", &url("/service"), r#"{"name":"global"}"#).await;
    assert_eq!(status, StatusCode::CREATED);
    let role = json!({"name":"r","effect":"grant","roles":["x"]});
    let (status, _, body) = call(
        &router,
        "POST",
        &url("/service/global/role-policy"),
        role.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("global policy"));
    let policy = json!({"name":"p","effect":"grant"});
    let (status, _, _) = call(
        &router,
        "POST",
        &url("/service/global/policy"),
        policy.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn policy_handlers() {
    let (_dir, router) = file_router();
    call(&router, "POST", &url("/service"), r#"{"name":"svc"}"#).await;
    let policy = json!({"name":"read","effect":"grant","principals":[["user:alice"]],
        "permissions":[{"resource":"doc","actions":["read"]}]});
    let (status, _, created) = call(
        &router,
        "POST",
        &url("/service/svc/policy"),
        policy.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["metadata"]["createby"], "creator");
    let id = created["id"].as_str().unwrap();

    // Invalid conditions and missing effects are rejected by the limits.
    let (status, _, body) = call(
        &router,
        "POST",
        &url("/service/svc/policy"),
        r#"{"name":"bad","effect":"grant","condition":"a >"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, body) = call(
        &router,
        "POST",
        &url("/service/svc/policy"),
        r#"{"name":"noeffect"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("no effect"));
    let (status, _, _) = call(
        &router,
        "POST",
        &url("/service/ghost/policy"),
        policy.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, body) = call(&router, "GET", &url("/service/svc/policy"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);
    let (_, _, body) = call(
        &router,
        "GET",
        &url("/service/svc/policy?filter=name+eq+nothing"),
        "",
    )
    .await;
    assert_eq!(body, json!([]));
    let (status, _, body) = call(
        &router,
        "GET",
        &url(&format!("/service/svc/policy/{id}")),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "read");
    let (status, _, _) = call(&router, "GET", &url("/service/svc/policy/none"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(
        &router,
        "DELETE",
        &url(&format!("/service/svc/policy/{id}")),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call(&router, "DELETE", &url("/service/svc/policy/none"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&router, "DELETE", &url("/service/svc/policy"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn role_policy_handlers() {
    let (_dir, router) = file_router();
    call(&router, "POST", &url("/service"), r#"{"name":"svc"}"#).await;
    let role =
        json!({"name":"reader","effect":"grant","roles":["reader"],"principals":["user:alice"]});
    let (status, _, created) = call(
        &router,
        "POST",
        &url("/service/svc/role-policy"),
        role.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap();
    let (status, _, _) = call(
        &router,
        "POST",
        &url("/service/svc/role-policy"),
        r#"{"name":"x"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, body) = call(&router, "GET", &url("/service/svc/role-policy"), "").await;
    assert_eq!(body.as_array().unwrap().len(), 1);
    let (_, _, body) = call(
        &router,
        "GET",
        &url("/service/svc/role-policy?filter=name+eq+reader"),
        "",
    )
    .await;
    assert_eq!(body.as_array().unwrap().len(), 1);
    let (status, _, body) = call(
        &router,
        "GET",
        &url(&format!("/service/svc/role-policy/{id}")),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["roles"], json!(["reader"]));
    let (status, _, _) = call(
        &router,
        "DELETE",
        &url(&format!("/service/svc/role-policy/{id}")),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call(&router, "GET", &url("/service/svc/role-policy/none"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&router, "DELETE", &url("/service/svc/role-policy"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn function_handlers() {
    let (_dir, router) = file_router();
    let f = json!({"name":"fn1","funcURL":"https://example.invalid/fn","description":"d"});
    let (status, _, body) = call(&router, "POST", &url("/function"), f.to_string()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["metadata"]["createby"], "creator");
    let (status, _, body) = call(&router, "POST", &url("/function"), f.to_string()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("SPDL-1003"));
    let (_, _, body) = call(&router, "GET", &url("/function"), "").await;
    assert_eq!(body.as_array().unwrap().len(), 1);
    let (status, _, body) = call(&router, "GET", &url("/function/fn1"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "fn1");
    let (status, _, _) = call(&router, "GET", &url("/function/none"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&router, "DELETE", &url("/function/fn1"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call(&router, "DELETE", &url("/function/fn1"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&router, "DELETE", &url("/function"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn function_limit_is_forbidden() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open(dir.path().join("p.json")).unwrap());
    let mut service = PmsService::from(store);
    service.limits.max_function_num = 0;
    service.limits.max_service_num = 1;
    let router = pms_rest_router(service);
    let (status, _, _) = call(&router, "POST", &url("/service"), r#"{"name":"a"}"#).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, body) = call(&router, "POST", &url("/service"), r#"{"name":"b"}"#).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("SPDL-1004"));
}

/// TestDecodeServiceRequest and request_test.go: Go json.Decoder semantics.
#[tokio::test]
async fn body_decoding() {
    let (_dir, router) = file_router();
    for (input, expected) in [
        ("", "SPDL-0004 failed to decode request body: EOF"),
        ("  \n", "SPDL-0004 failed to decode request body: EOF"),
        (
            "{\"name\":",
            "SPDL-0004 failed to decode request body: unexpected EOF",
        ),
    ] {
        let (status, _, body) = call(&router, "POST", &url("/function"), input).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], expected, "{input:?}");
    }
    let (status, _, body) = call(&router, "POST", &url("/function"), "[1,2]").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .starts_with("SPDL-0004 failed to decode request body"));
    // Only the first JSON value is consumed; trailing data is ignored.
    let (status, _, body) = call(
        &router,
        "POST",
        &url("/service"),
        r#"{"name":"first"} {"name":"second"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["name"], "first");

    // A failing body stream is reported as an unreadable request.
    let stream = futures::stream::iter([
        Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"{")),
        Err(std::io::Error::other("connection reset")),
    ]);
    let request = Request::post(url("/service"))
        .header("content-type", "application/json")
        .body(Body::from_stream(stream))
        .unwrap();
    let (status, _, body) = send(&router, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("unable to read request"));
}

#[tokio::test]
async fn content_type_and_cors() {
    let (_dir, router) = file_router();
    for ct in [None, Some("text/plain"), Some("application/jsonx")] {
        let mut builder = Request::post(url("/service"));
        if let Some(ct) = ct {
            builder = builder.header("content-type", ct);
        }
        let response = send(&router, builder.body(Body::from("{}")).unwrap()).await;
        assert_eq!(response.0, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{ct:?}");
    }
    let request = Request::post(url("/service"))
        .header("content-type", "application/json; charset=utf-8")
        .body(Body::from(r#"{"name":"cs"}"#))
        .unwrap();
    assert_eq!(send(&router, request).await.0, StatusCode::CREATED);
    let request = Request::builder()
        .method("OPTIONS")
        .uri(url("/function"))
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(&router, request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["access-control-allow-headers"],
        "X-Requested-With, Content-Type"
    );
    let (status, headers, _) = call(&router, "GET", "/not-a-route", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(headers["access-control-allow-origin"], "*");
}

/// TestDiscoverHandlers against the file store.
#[tokio::test]
async fn discover_handlers_file_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open(dir.path().join("p.json")).unwrap());
    let mgr = store.as_discover_manager().unwrap();
    for svc in ["a", "b"] {
        let mut ctx = common::recorded_request();
        ctx.service_name = svc.into();
        mgr.save_discover_request(&ctx).await.unwrap();
    }
    let router = pms_rest_router(store.clone());
    let (status, _, body) = call(&router, "GET", &url("/discover-request"), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["requests"].as_array().unwrap().len(), 2);
    assert_eq!(body["revision"], 1);
    let (_, _, body) = call(&router, "GET", &url("/discover-request/a"), "").await;
    assert_eq!(body["requests"].as_array().unwrap().len(), 1);
    let (_, _, body) = call(&router, "GET", &url("/discover-request?revision=0"), "").await;
    assert_eq!(body["requests"].as_array().unwrap().len(), 1, "{body}");
    let (_, _, body) = call(&router, "GET", &url("/discover-request/b?last=TRUE"), "").await;
    assert_eq!(body["requests"][0]["serviceName"], "b");
    let (status, _, body) = call(&router, "GET", &url("/discover-request?revision=x"), "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "SPDL-0004 invlid revision number \"x\"");

    let (status, _, body) = call(
        &router,
        "GET",
        &url("/discover-policy?principalType=user&principalName=alice"),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["services"].as_array().unwrap().len(), 2);
    let (_, _, body) = call(&router, "GET", &url("/discover-policy/a"), "").await;
    assert_eq!(body["services"][0]["name"], "a");

    let (status, _, _) = call(&router, "DELETE", &url("/discover-request/a"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, body) = call(&router, "GET", &url("/discover-request"), "").await;
    assert_eq!(body["requests"].as_array().unwrap().len(), 1);
    let (status, _, _) = call(&router, "DELETE", &url("/discover-request"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call(&router, "GET", &url("/discover-request/a?last=true"), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn discover_handlers_mock_store() {
    let router = mock_router(MockStore {
        discover: true,
        ..Default::default()
    });
    let (status, _, body) = call(&router, "GET", &url("/discover-request?last=true"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"requests":[],"revision":3}));
    let (_, _, body) = call(&router, "GET", &url("/discover-request/svc?revision=4"), "").await;
    assert_eq!(body["revision"], 5);
    assert_eq!(body["requests"][0]["attributes"]["f"], 1.5);
    let (_, _, body) = call(&router, "GET", &url("/discover-policy/svc"), "").await;
    assert_eq!(body, json!({"services":[{"name":"svc"}],"revision":9}));
}

/// TestDiscoverNeedsADiscoverStore.
#[tokio::test]
async fn discover_needs_a_discover_store() {
    let router = mock_router(MockStore::default());
    for (method, path) in [
        ("GET", "/discover-request"),
        ("GET", "/discover-request/s"),
        ("DELETE", "/discover-request"),
        ("GET", "/discover-policy"),
    ] {
        let (status, _, body) = call(&router, method, &url(path), "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["error"],
            "SPDL-0004 \"mock\" policy store doesn't support discover request management"
        );
    }
}

/// TestHandlersReportStoreErrors: SPDL codes map to HTTP statuses.
#[tokio::test]
async fn store_errors_map_to_http_status() {
    for (code, expected) in [
        (ErrorCode::EntityNotFound, StatusCode::NOT_FOUND),
        (ErrorCode::EntityAlreadyExists, StatusCode::CONFLICT),
        (ErrorCode::InvalidRequest, StatusCode::BAD_REQUEST),
        (ErrorCode::ExceedLimit, StatusCode::FORBIDDEN),
        (ErrorCode::StoreError, StatusCode::INTERNAL_SERVER_ERROR),
        (
            ErrorCode::SerializationError,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (ErrorCode::UnknownError, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let (status, _, body) = call(
            &mock_router(MockStore::failing(code)),
            "GET",
            &url("/service"),
            "",
        )
        .await;
        assert_eq!(status, expected, "{code:?}");
        assert_eq!(body["error"], format!("{code} mock failure"));
    }
    let router = mock_router(MockStore::failing(ErrorCode::StoreError));
    let policy = r#"{"name":"p","effect":"grant"}"#;
    for (method, path, body) in [
        ("POST", "/service", r#"{"name":"s"}"#),
        ("GET", "/service/s", ""),
        ("DELETE", "/service", ""),
        ("DELETE", "/service/s", ""),
        ("GET", "/policy-counts", ""),
        ("POST", "/service/s/policy", policy),
        ("GET", "/service/s/policy", ""),
        ("GET", "/service/s/policy/1", ""),
        ("DELETE", "/service/s/policy", ""),
        ("DELETE", "/service/s/policy/1", ""),
        ("POST", "/service/s/role-policy", policy),
        ("GET", "/service/s/role-policy", ""),
        ("GET", "/service/s/role-policy/1", ""),
        ("DELETE", "/service/s/role-policy", ""),
        ("DELETE", "/service/s/role-policy/1", ""),
        ("POST", "/function", r#"{"name":"f"}"#),
        ("GET", "/function", ""),
        ("GET", "/function/f", ""),
        ("DELETE", "/function", ""),
        ("DELETE", "/function/f", ""),
        ("GET", "/discover-request", ""),
        ("GET", "/discover-request?last=true", ""),
        ("GET", "/discover-request?revision=2", ""),
        ("DELETE", "/discover-request/s", ""),
        ("GET", "/discover-policy/s", ""),
    ] {
        let (status, _, response) = call(&router, method, &url(path), body).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{method} {path}: {response}"
        );
    }
}

/// A store that succeeds on create but fails to reload the stored copy.
#[tokio::test]
async fn create_service_reload_failure() {
    // MockStore reports NotFound on every get_service, so a nested create
    // passes the existence check and fails on reload.
    let router = mock_router(MockStore::default());
    let (status, _, body) = call(
        &router,
        "POST",
        &url("/service"),
        r#"{"name":"s","policies":[{"name":"p","effect":"grant"}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _, body) = call(&router, "POST", &url("/service"), r#"{"name":"s"}"#).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["name"], "s");
}
