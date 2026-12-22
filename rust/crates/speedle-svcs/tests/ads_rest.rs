//! Ports pkg/svcs/adsrest (handlers_test.go, request_test.go,
//! is_allowed_cond_attribute_test.go, granted_*_test.go, gate_metadata_test.go,
//! custom_function_failure_test.go): probes, typed attribute conversion,
//! local and gated decisions, error mapping and REST audit records.
mod common;

use axum::Router;
use common::{call, logger, policy_store, MockEvaluator, TestGate};
use http::StatusCode;
use serde_json::{json, Value};
use speedle_api::{
    ads::{PolicyEvaluator, Principal, Reason},
    ErrorCode, SpeedleError,
};
use speedle_runtime::logging::Format;
use speedle_svcs::{ads_rest_router, AdsService};
use std::sync::Arc;

const ATZ: &str = "/authz-check/v1/";

fn eval() -> speedle_eval::PolicyEvalImpl {
    speedle_eval::new_from_policy_store(policy_store()).unwrap()
}
fn alice(extra: Value) -> Value {
    let mut body = json!({"subject":{"principals":[{"type":"user","name":"alice"}]},
        "serviceName":"demo","resource":"doc","action":"read",
        "attributes":[{"name":"level","type":"numeric","value":2}]});
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    body
}
async fn post(router: &Router, op: &str, body: Value) -> (StatusCode, http::HeaderMap, Value) {
    call(router, "POST", &format!("{ATZ}{op}"), body.to_string()).await
}
fn mock(error: Option<ErrorCode>) -> AdsService {
    let eval: Arc<dyn PolicyEvaluator> = Arc::new(MockEvaluator {
        error,
        allowed: false,
    });
    AdsService::from(eval)
}

#[tokio::test]
async fn health_and_readiness_probes() {
    let router = ads_rest_router(eval());
    let (status, headers, body) = call(&router, "GET", "/healthz", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(body, json!({"status":"ok"}));
    let (status, headers, body) = call(&router, "GET", "/readyz", "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(
        body,
        json!({"ready":true,"servicesTotal":0,"servicesUsable":0})
    );
    let (status, headers, _) = call(&router, "OPTIONS", &format!("{ATZ}is-allowed"), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["access-control-allow-origin"], "*");
}

#[tokio::test]
async fn is_allowed_local_decisions() {
    let router = ads_rest_router(Arc::new(eval()));
    let (status, headers, body) = post(&router, "is-allowed", alice(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"allowed":true,"reason":Reason::GrantPolicyFound.code()})
    );
    assert_eq!(headers["speedle-principals"], "alice");
    // Deny overrides grant.
    let (_, _, body) = post(&router, "is-allowed", alice(json!({"resource":"secret-1"}))).await;
    assert_eq!(body["allowed"], false);
    assert_eq!(body["reason"], Reason::DenyPolicyFound.code());
    // The grant condition fails without the attribute.
    let (_, _, body) = post(&router, "is-allowed", alice(json!({"attributes":null}))).await;
    assert_eq!(body["allowed"], false);
    // JSON nulls decode as empty values.
    let (status, headers, body) = post(
        &router,
        "is-allowed",
        json!({"subject":{"principals":null,"tokenType":null,"token":null},
            "serviceName":null,"resource":null,"action":null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reason"], Reason::ServiceNotFound.code());
    assert!(headers.get("speedle-principals").is_none());
    let (status, _, body) = post(&router, "is-allowed", json!(null)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["allowed"], false);
}

/// is_allowed_cond_attribute_test.go and TestConvertValues.
#[tokio::test]
async fn typed_attribute_conversion() {
    let router = ads_rest_router(eval());
    let ok = |name: &str, ty: &str, value: Value| json!({"serviceName":"demo","attributes":[{"name":name,"type":ty,"value":value}]});
    for (ty, value, expected) in [
        ("", json!("x"), json!("x")),
        ("", json!([1, 2]), json!([1, 2])),
        ("string", json!("s"), json!("s")),
        ("numeric", json!(3.5), json!(3.5)),
        ("bool", json!(true), json!(true)),
        ("bool", json!([true, false]), json!([true, false])),
        ("datetime", json!("1970-01-01T00:01:00Z"), json!(60)),
        (
            "datetime",
            json!("Thu Jan  1 00:02:00 +0000 1970"),
            json!(120),
        ),
        (
            "datetime",
            json!("Thu Jan  1 00:03:00 UTC 1970"),
            json!(180),
        ),
        (
            "datetime",
            json!(["1970-01-01T00:00:01Z", "1970-01-01T00:00:02Z"]),
            json!([1, 2]),
        ),
    ] {
        let (status, _, body) = post(&router, "diagnose", ok("v", ty, value.clone())).await;
        assert_eq!(status, StatusCode::OK, "{ty} {value}: {body}");
        assert_eq!(body["attributes"]["v"], expected, "{ty} {value}");
    }
    for (ty, value, message) in [
        (
            "weird",
            json!("x"),
            "inputted data type weird is not supported",
        ),
        (
            "numeric",
            json!("x"),
            "value data type string is not equals to inputted data type numeric",
        ),
        (
            "string",
            json!(1),
            "value data type float64 is not equals to inputted data type string",
        ),
        (
            "numeric",
            json!(true),
            "value data type bool is not equals to inputted data type numeric",
        ),
        (
            "numeric",
            json!([[1]]),
            "value data type []interface {} is not equals to inputted data type numeric",
        ),
        (
            "bool",
            json!([{"a": 1}]),
            "value data type map[string]interface {} is not equals to inputted data type bool",
        ),
        ("", json!(null), "null value is not allowed"),
        (
            "",
            json!(["a", null]),
            "null value is not allowed in an array",
        ),
        (
            "",
            json!(["a", 1]),
            "types of all items in a array should be same",
        ),
        (
            "datetime",
            json!("yesterday"),
            "value \"yesterday\" is not a supported date time",
        ),
    ] {
        let (status, _, body) = post(&router, "is-allowed", ok("v", ty, value.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{ty} {value}");
        assert_eq!(
            body["error"],
            format!("SPDL-0004 {message}"),
            "{ty} {value}"
        );
    }
}

#[tokio::test]
async fn request_decoding_errors() {
    let router = ads_rest_router(eval());
    for (input, message) in [
        ("", "SPDL-0004 unable to decode request: EOF"),
        (
            "{\"serviceName\":\"a\"",
            "SPDL-0004 unable to decode request: unexpected EOF",
        ),
    ] {
        let (status, _, body) = call(&router, "POST", &format!("{ATZ}is-allowed"), input).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], message);
    }
    let (status, _, body) = call(
        &router,
        "POST",
        &format!("{ATZ}all-granted-roles"),
        r#"{"subject":5}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .starts_with("SPDL-0004 unable to decode request"));
    // Diagnose and discover accept bodies beyond the 1 MiB decision limit.
    let big = format!(
        "{}{}",
        " ".repeat((1 << 20) + 8),
        r#"{"serviceName":"demo"}"#
    );
    let (status, _, body) = call(&router, "POST", &format!("{ATZ}diagnose"), big).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// granted_roles_test.go and granted_perms_test.go.
#[tokio::test]
async fn granted_roles_permissions_and_diagnose() {
    let router = ads_rest_router(eval());
    let (status, _, roles) = post(&router, "all-granted-roles", alice(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(roles, json!(["reader"]));
    let (status, _, perms) = post(&router, "all-granted-permissions", alice(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(perms, json!([{"resource":"doc","actions":["read"]}]));
    let (status, _, debug) = post(&router, "diagnose", alice(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(debug["allowed"], true);
    assert_eq!(debug["reason"], "GRANT_POLICY_FOUND");
    assert_eq!(debug["requestContext"]["serviceName"], "demo");
    assert_eq!(debug["requestContext"]["attributes"][0]["name"], "level");
    let policies = debug["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 1, "{debug}");
    for p in policies {
        assert!(p.get("condition").is_some(), "{p}");
    }
    assert_eq!(debug["grantedRoles"], json!(["reader"]), "{debug}");
    assert_eq!(
        debug["rolePolicies"][0]["condition"]["evaluationResult"],
        "true"
    );
    assert_eq!(debug["attributes"]["request_user"], "alice");
    // Unknown services are an evaluation engine error.
    let (status, _, body) = post(&router, "all-granted-roles", json!({"serviceName":"x"})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body["error"].as_str().unwrap().starts_with("SPDL-2001"));
}

#[tokio::test]
async fn discover_mode() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(speedle_store_file::FileStore::open(dir.path().join("p.json")).unwrap());
    let eval = speedle_eval::new_from_store(store.clone()).await.unwrap();
    let router = ads_rest_router(eval);
    let (status, _, body) = post(&router, "discover", alice(json!({"serviceName":"new"}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"allowed":true,"reason":Reason::DiscoverMode.code()})
    );
    use speedle_api::pms::PolicyStoreManager;
    let (items, _) = store
        .as_discover_manager()
        .unwrap()
        .get_discover_requests("new")
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].attributes["level"], 2);
}

/// Token assertion through the native evaluator.
#[tokio::test]
async fn token_assertion() {
    let eval = eval();
    eval.set_asserter_func(|ctx| {
        let subject = ctx.subject.as_mut().unwrap();
        if subject.token != "good" {
            return Err(SpeedleError::new(ErrorCode::InvalidRequest, "bad token"));
        }
        subject.principals.push(Principal {
            principal_type: "user".into(),
            name: "alice".into(),
            ..Default::default()
        });
        Ok(())
    });
    let router = ads_rest_router(eval);
    let token = |t: &str| {
        json!({"subject":{"tokenType":"jwt","token":t},"serviceName":"demo","resource":"doc",
            "action":"read","attributes":[{"name":"level","type":"numeric","value":5}]})
    };
    let (_, headers, body) = post(&router, "is-allowed", token("good")).await;
    assert_eq!(body["allowed"], true, "{body}");
    assert_eq!(headers["speedle-principals"], "alice");
    let (status, _, body) = post(&router, "is-allowed", token("bad")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["allowed"], false);
    assert_eq!(body["reason"], Reason::ServiceNotFound.code());
    assert!(body["errorMessage"].as_str().unwrap().contains("bad token"));
    // Discover records even when assertion fails.
    let (status, _, body) = post(&router, "discover", token("bad")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["allowed"], true);
}

/// A custom evaluator with an explicit asserter hook.
#[tokio::test]
async fn custom_evaluator_and_asserter() {
    let hook = |ctx: &mut speedle_api::ads::RequestContext| -> speedle_api::Result<()> {
        if let Some(s) = ctx.subject.as_mut() {
            s.principals.push(Principal {
                principal_type: "user".into(),
                name: "hooked".into(),
                ..Default::default()
            });
        }
        Ok(())
    };
    let service = mock(None).with_asserter(Arc::new(hook));
    let router = ads_rest_router(service);
    let (status, _, body) = post(&router, "discover", json!({"serviceName":"x"})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["reason"], Reason::DiscoverMode.code());
    let (_, _, body) = post(&router, "all-granted-permissions", json!({})).await;
    assert_eq!(body, json!([{"resource":"mock-res","actions":["read"]}]));
    let (_, _, body) = post(&router, "diagnose", json!({})).await;
    assert_eq!(body["allowed"], false);
    assert_eq!(body["reason"], "GRANT_POLICY_FOUND");
}

/// custom_function_failure_test.go and TestHandlersReportEvaluationErrors.
#[tokio::test]
async fn evaluation_errors() {
    let router = ads_rest_router(mock(Some(ErrorCode::CustomerFuncError)));
    let (status, _, body) = post(&router, "is-allowed", json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "SPDL-2004 mock evaluation failure");
    // Discover reports the failure inside a 200 decision.
    let (status, _, body) = post(&router, "discover", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["errorMessage"], "SPDL-2004 mock evaluation failure");

    let router = ads_rest_router(mock(Some(ErrorCode::EvalEngineError)));
    let (status, _, body) = post(&router, "is-allowed", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["allowed"], false);
    assert_eq!(body["reason"], Reason::ErrorInEvaluation.code());
    assert_eq!(body["errorMessage"], "SPDL-2001 mock evaluation failure");
    for op in ["all-granted-roles", "all-granted-permissions", "diagnose"] {
        let (status, _, body) = post(&router, op, json!({})).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{op}");
        assert_eq!(body["error"], "SPDL-2001 mock evaluation failure");
    }
    let router = ads_rest_router(mock(Some(ErrorCode::InvalidRequest)));
    let (status, _, _) = post(&router, "all-granted-roles", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// gate.go and gate_metadata_test.go for every REST operation.
#[tokio::test]
async fn gated_rest_operations() {
    let (log, capture) = logger("json");
    let service = AdsService::from(eval())
        .with_gate(Some(Arc::new(TestGate)))
        .with_audit(log, Format::Json);
    let router = ads_rest_router(service);
    let forward = json!({"serviceName":"forward"});

    let (status, h, body) = post(&router, "is-allowed", forward.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"allowed":true,"reason":0}));
    assert_eq!(h["x-speedle-decision-source"], "upstream");
    assert_eq!(h["cache-control"], "no-store");
    let values: Vec<_> = h.get_all("x-test").iter().collect();
    assert_eq!(values, ["ok", "again"]);
    assert!(h.get("x-bad-value").is_none());
    let (_, h, body) = post(&router, "all-granted-roles", forward.clone()).await;
    assert_eq!(body, json!(["up-role"]));
    assert_eq!(h["x-speedle-decision-source"], "upstream");
    let (_, _, body) = post(&router, "all-granted-permissions", forward.clone()).await;
    assert_eq!(body, json!([{"resource":"up-res","actions":["write"]}]));

    // Upstream evaluation errors: decisions carry the message, lists fail.
    let error = json!({"serviceName":"error"});
    let (status, h, body) = post(&router, "is-allowed", error.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"allowed":false,"reason":Reason::ErrorInEvaluation.code(),"errorMessage":"upstream failed"})
    );
    assert!(h.get("x-test").is_none(), "metadata dropped on error");
    for op in ["all-granted-roles", "all-granted-permissions"] {
        let (status, h, body) = post(&router, op, error.clone()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, json!({"error":"upstream failed"}));
        assert_eq!(h["x-speedle-decision-source"], "upstream");
    }

    // Fail-closed routes.
    for (service, op, reason) in [
        ("down", "is-allowed", "offline"),
        ("other", "all-granted-roles", "offline"),
        ("none", "is-allowed", "fallback_unavailable"),
        ("fail", "all-granted-permissions", "upstream_down"),
        ("forward", "diagnose", "fallback_unavailable"),
        ("forward", "discover", "fallback_unavailable"),
    ] {
        let (status, h, body) = post(&router, op, json!({ "serviceName": service })).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{service} {op}");
        assert_eq!(h["retry-after"], "30");
        assert_eq!(h["cache-control"], "no-store");
        assert_eq!(
            body,
            json!({"error":"authorization_unavailable","reason":reason})
        );
    }

    // Local routes still evaluate locally and are not audited as gated.
    capture.clear();
    let (_, _, body) = post(&router, "is-allowed", alice(json!({"serviceName":"local"}))).await;
    assert_eq!(body["reason"], Reason::ServiceNotFound.code());
    assert!(capture.text().is_empty());

    // REST audit records use the bare operation name and flattened fields.
    post(&router, "is-allowed", forward.clone()).await;
    post(&router, "is-allowed", error.clone()).await;
    post(&router, "is-allowed", json!({"serviceName":"down"})).await;
    let records = capture.records();
    assert_eq!(records.len(), 3, "{records:?}");
    assert_eq!(records[0]["msg"], "[AUDIT]IsAllowed");
    assert_eq!(records[0]["response"], "succeeded");
    assert_eq!(records[0]["serviceName"], "forward");
    assert_eq!(records[0]["decisionSource"], "upstream");
    assert_eq!(records[0]["allowed"], true);
    assert_eq!(records[0]["roles"], json!(["up-role"]));
    assert_eq!(records[1]["response"], "failed");
    assert_eq!(records[1]["reason"], "upstream failed");
    assert_eq!(records[1]["level"], "error");
    assert_eq!(records[2]["reason"], "offline");
    assert!(records[2].get("allowed").is_none());
}

/// A gate attached to the evaluator itself is discovered automatically;
/// with_gate(None) removes it.
#[tokio::test]
async fn gate_can_be_removed() {
    let router = ads_rest_router(
        AdsService::from(eval())
            .with_gate(Some(Arc::new(TestGate)))
            .with_gate(None),
    );
    let (status, _, _) = post(&router, "is-allowed", json!({"serviceName":"down"})).await;
    assert_eq!(status, StatusCode::OK);
}
