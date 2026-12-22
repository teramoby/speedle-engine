//! Ports pkg/svcs/adsgrpc (impl_test.go, audit_records_test.go,
//! audit_compatibility_test.go, recovery_test.go): Evaluator RPCs with local
//! and gated decisions, protobuf conversion, token assertion and the JSON and
//! text audit record formats.
mod common;

use common::{logger, policy_store, Broken, MockEvaluator, TestGate};
use serde_json::json;
use speedle_api::{
    ads::{PolicyEvaluator, Principal, Reason},
    ErrorCode, SpeedleError,
};
use speedle_runtime::{
    cfg::LogConfig,
    logging::{Format, Logger},
};
use speedle_svcs::{
    ads_pb::{self as pb, evaluator_server::Evaluator},
    AdsService,
};
use std::sync::Arc;
use tonic::{Code, Request};

fn eval() -> speedle_eval::PolicyEvalImpl {
    speedle_eval::new_from_policy_store(policy_store()).unwrap()
}
async fn file_eval() -> (tempfile::TempDir, speedle_eval::PolicyEvalImpl) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p.json");
    std::fs::write(&path, serde_json::to_vec(&policy_store()).unwrap()).unwrap();
    let store = Arc::new(speedle_store_file::FileStore::open(&path).unwrap());
    let eval = speedle_eval::new_from_store(store).await.unwrap();
    (dir, eval)
}
fn alice(service: &str) -> pb::ContextRequest {
    pb::ContextRequest {
        subject: Some(pb::Subject {
            principals: vec![pb::Principal {
                r#type: "user".into(),
                name: "alice".into(),
                idd: String::new(),
            }],
            token_type: String::new(),
            token: String::new(),
        }),
        service_name: service.into(),
        resource: "doc".into(),
        action: "read".into(),
        attributes: Default::default(),
    }
}
fn req(r: pb::ContextRequest) -> Request<pb::ContextRequest> {
    Request::new(r)
}

/// TestIsAllowed, TestGetAllGrantedRolesAndPermissions, TestDiscover.
#[tokio::test]
async fn local_evaluation() {
    let svc = AdsService::from(Arc::new(eval()));
    let d = svc
        .is_allowed(req(alice("demo")))
        .await
        .unwrap()
        .into_inner();
    // The gRPC string attribute "level" is missing, so the condition fails.
    assert!(!d.allowed);
    assert_eq!(d.reason, Reason::NoApplicablePolicies.code());
    let mut secret = alice("demo");
    secret.resource = "secret-x".into();
    let d = svc.is_allowed(req(secret)).await.unwrap().into_inner();
    assert_eq!(d.reason, Reason::DenyPolicyFound.code());
    let missing = svc.is_allowed(req(alice("ghost"))).await.unwrap_err();
    assert_eq!(missing.code(), Code::Unknown);
    assert!(missing.message().contains("SPDL-2001"), "{missing:?}");

    let roles = svc
        .get_all_granted_roles(req(alice("demo")))
        .await
        .unwrap()
        .into_inner();
    assert!(roles.roles.is_empty());
    let perms = svc
        .get_all_permissions(req(alice("demo")))
        .await
        .unwrap()
        .into_inner();
    assert!(perms.permissions.is_empty());
    assert_eq!(
        svc.get_all_granted_roles(req(alice("ghost")))
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
    assert_eq!(
        svc.get_all_permissions(req(alice("ghost")))
            .await
            .unwrap_err()
            .code(),
        Code::Unknown
    );
}

#[tokio::test]
async fn local_discover_and_granted_lists() {
    let (_dir, eval) = file_eval().await;
    let svc = AdsService::from(eval);
    let d = svc
        .discover(req(alice("anything")))
        .await
        .unwrap()
        .into_inner();
    assert!(d.allowed);
    assert_eq!(d.reason, Reason::DiscoverMode.code());

    // Mock evaluator: lists come straight from the evaluator.
    let mock: Arc<dyn PolicyEvaluator> = Arc::new(MockEvaluator::default());
    let svc = AdsService::from(mock);
    let roles = svc
        .get_all_granted_roles(req(alice("x")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(roles.roles, ["mock-role"]);
    let perms = svc
        .get_all_permissions(req(alice("x")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        perms.permissions,
        vec![pb::all_permission_response::Permission {
            resource: "mock-res".into(),
            actions: vec!["read".into()],
        }]
    );
}

/// TestDiagnose and TestConvertAPIPolicies.
#[tokio::test]
async fn diagnose_converts_evaluated_policies() {
    let svc = AdsService::from(eval());
    let mut input = alice("demo");
    input.attributes.insert("level".into(), "2".into());
    let d = svc.diagnose(req(input.clone())).await.unwrap().into_inner();
    assert_eq!(d.request_context.as_ref(), Some(&input));
    assert_eq!(d.policies.len(), 1);
    let p = &d.policies[0];
    assert_eq!(p.id, "p1");
    assert_eq!(p.effect, "grant");
    assert_eq!(p.principals, ["user:alice"]);
    assert_eq!(p.permissions[0].resource, "doc");
    let cond = p.condition.as_ref().unwrap();
    assert_eq!(cond.condition_expression, "level > 1");
    assert!(!cond.evaluation_result.is_empty());
    let r = &d.role_policies[0];
    assert_eq!(r.id, "r1");
    assert_eq!(r.roles, ["reader"]);
    assert_eq!(r.resources, ["doc"]);
    assert!(r.condition.is_some());
    assert!(!d.reason.is_empty());
    assert_eq!(
        svc.diagnose(req(alice("ghost"))).await.unwrap_err().code(),
        Code::Unknown
    );
}

/// TestEvaluationErrors: evaluation and assertion failures map to Unknown.
#[tokio::test]
async fn evaluation_and_assertion_errors() {
    let mock: Arc<dyn PolicyEvaluator> = Arc::new(MockEvaluator {
        error: Some(ErrorCode::EvalEngineError),
        allowed: false,
    });
    let svc = AdsService::from(mock);
    for status in [
        svc.is_allowed(req(alice("x"))).await.unwrap_err(),
        svc.discover(req(alice("x"))).await.unwrap_err(),
        svc.get_all_granted_roles(req(alice("x")))
            .await
            .unwrap_err(),
        svc.get_all_permissions(req(alice("x"))).await.unwrap_err(),
        svc.diagnose(req(alice("x"))).await.unwrap_err(),
    ] {
        assert_eq!(status.code(), Code::Unknown);
        assert_eq!(status.message(), "SPDL-2001 mock evaluation failure");
    }

    let failing = |_: &mut speedle_api::ads::RequestContext| -> speedle_api::Result<()> {
        Err(SpeedleError::new(
            ErrorCode::InvalidRequest,
            "token rejected",
        ))
    };
    let mock: Arc<dyn PolicyEvaluator> = Arc::new(MockEvaluator::default());
    let svc = AdsService::from(mock).with_asserter(Arc::new(failing));
    let status = svc.is_allowed(req(alice("x"))).await.unwrap_err();
    assert_eq!(status.code(), Code::Unknown);
    assert_eq!(status.message(), "SPDL-0004 token rejected");

    // A successful hook adds principals before evaluation.
    let adding = |ctx: &mut speedle_api::ads::RequestContext| -> speedle_api::Result<()> {
        ctx.subject
            .get_or_insert_with(Default::default)
            .principals
            .push(Principal {
                principal_type: "user".into(),
                name: "hooked".into(),
                ..Default::default()
            });
        Ok(())
    };
    let mock: Arc<dyn PolicyEvaluator> = Arc::new(MockEvaluator::default());
    let svc = AdsService::from(mock).with_asserter(Arc::new(adding));
    let d = svc
        .is_allowed(req(pb::ContextRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert!(d.allowed);
}

/// gate.go: forwarded, failed and unavailable gRPC decisions.
#[tokio::test]
async fn gated_grpc_operations() {
    let (log, capture) = logger("json");
    let svc = AdsService::from(eval())
        .with_gate(Some(Arc::new(TestGate)))
        .with_audit(log, Format::Json);
    let roles = svc
        .get_all_granted_roles(req(alice("forward")))
        .await
        .unwrap();
    assert_eq!(
        roles.metadata().get("x-speedle-decision-source").unwrap(),
        "upstream"
    );
    let values: Vec<_> = roles.metadata().get_all("x-test").iter().collect();
    assert_eq!(values, ["ok", "again"]);
    assert_eq!(roles.into_inner().roles, ["up-role"]);
    let perms = svc
        .get_all_permissions(req(alice("forward")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(perms.permissions[0].resource, "up-res");
    assert_eq!(perms.permissions[0].actions, ["write"]);
    let d = svc
        .is_allowed(req(alice("forward")))
        .await
        .unwrap()
        .into_inner();
    assert!(d.allowed);
    assert_eq!(d.reason, Reason::GrantPolicyFound.code());

    for (service, code, message) in [
        ("error", Code::Internal, "upstream failed"),
        ("down", Code::Unavailable, "offline"),
        ("none", Code::Unavailable, "fallback_unavailable"),
        ("fail", Code::Unavailable, "upstream_down"),
    ] {
        let status = svc
            .get_all_granted_roles(req(alice(service)))
            .await
            .unwrap_err();
        assert_eq!(
            (status.code(), status.message()),
            (code, message),
            "{service}"
        );
    }
    let status = svc.diagnose(req(alice("forward"))).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(status.message(), "fallback_unavailable");
    let status = svc.discover(req(alice("forward"))).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
    let status = svc
        .get_all_permissions(req(alice("down")))
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);

    // gRPC gated audit records keep the nested request and response values.
    let records = capture.records();
    assert_eq!(records[0]["msg"], "[AUDIT][gRPC]GetAllGrantedRoles");
    assert_eq!(
        records[0]["requestValue"],
        json!({"serviceName":"forward","decisionSource":"upstream"})
    );
    assert_eq!(records[0]["responseValue"]["roles"], json!(["up-role"]));
    assert_eq!(records[1]["msg"], "[AUDIT][gRPC]GetAllGrantedPermissions");
    assert_eq!(records[2]["msg"], "[AUDIT][gRPC]IsAllowed");
    let failed: Vec<_> = records
        .iter()
        .filter(|r| r["response"] == "failed")
        .map(|r| r["reason"].as_str().unwrap().to_string())
        .collect();
    assert!(
        failed.contains(&"upstream failed".to_string()),
        "{failed:?}"
    );
    assert!(failed.contains(&"offline".to_string()), "{failed:?}");
}

/// audit_records_test.go: local gRPC audit records in JSON.
#[tokio::test]
async fn local_audit_records_json() {
    let (log, capture) = logger("json");
    let (_dir, eval) = file_eval().await;
    let svc = AdsService::from(eval).with_audit(log, Format::Json);
    let mut input = alice("demo");
    input.attributes.insert("level".into(), "2".into());
    input.subject.as_mut().unwrap().token = "secret-token".into();
    svc.is_allowed(req(input.clone())).await.unwrap();
    svc.get_all_granted_roles(req(input.clone())).await.unwrap();
    svc.get_all_permissions(req(input.clone())).await.unwrap();
    svc.diagnose(req(input.clone())).await.unwrap();
    svc.discover(req(input.clone())).await.unwrap();
    svc.is_allowed(req(alice("ghost"))).await.unwrap_err();
    let text = capture.text();
    assert!(!text.contains("secret-token"), "token must be redacted");
    let records = capture.records();
    let names: Vec<_> = records.iter().map(|r| r["msg"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "[AUDIT][gRPC]IsAllowed",
            "[AUDIT][gRPC]GetAllGrantedRoles",
            "[AUDIT][gRPC]GetAllGrantedPermissions",
            "[AUDIT][gRPC]Diagnose",
            "[AUDIT][gRPC]Discovery",
            "[AUDIT][gRPC]IsAllowed",
        ]
    );
    assert_eq!(records[0]["requestValue"]["serviceName"], "demo");
    assert!(records[0]["requestValue"]["subject"].get("token").is_none());
    assert!(records[0]["responseValue"].is_object());
    assert!(records[1]["responseValue"].is_array());
    assert!(records[2]["responseValue"].is_array());
    let debug = &records[3]["responseValue"];
    assert_eq!(debug["requestContext"]["serviceName"], "demo");
    assert!(debug["requestContext"]["subject"].get("token").is_none());
    assert!(records[4].get("responseValue").is_none());
    assert_eq!(records[4]["response"], "succeeded");
    assert_eq!(records[5]["response"], "failed");
    assert!(records[5]["reason"].as_str().unwrap().contains("SPDL-2001"));
}

/// audit_compatibility_test.go: Go's protobuf text format for text audits.
#[tokio::test]
async fn local_audit_records_text() {
    let (log, capture) = logger("text");
    let mock: Arc<dyn PolicyEvaluator> = Arc::new(MockEvaluator {
        error: None,
        allowed: true,
    });
    let svc = AdsService::from(mock).with_audit(log.clone(), Format::Text);
    svc.get_all_permissions(req(alice("x"))).await.unwrap();
    let text = capture.text();
    assert!(
        text.contains(r#"responseValue="[resource:\"mock-res\" actions:\"read\" ]""#),
        "{text}"
    );

    capture.clear();
    let mut store = policy_store();
    store.services[0].policies.push(
        serde_json::from_value(json!({"id":"p3","name":"open","effect":"grant",
            "principals":[["user:alice"]],"permissions":[{"resource":"open","actions":["read"]}]}))
        .unwrap(),
    );
    let eval = speedle_eval::new_from_policy_store(store).unwrap();
    let svc = AdsService::from(eval).with_audit(log, Format::Text);
    let mut input = alice("demo");
    input.attributes.insert("level".into(), "2".into());
    input
        .attributes
        .insert("note".into(), "a\"b\\c\nd\re\tf".into());
    svc.diagnose(req(input.clone())).await.unwrap();
    input.resource = "open".into();
    svc.diagnose(req(input)).await.unwrap();
    let text = capture.text();
    assert!(text.contains("[AUDIT][gRPC]Diagnose"), "{text}");
    // Escapes are applied once by the protobuf text writer and again by the
    // logfmt quoting, so match on the protobuf-level fragments.
    for fragment in [
        "allowed:true",
        "reason:",
        "requestContext:<",
        "policies:<",
        "rolePolicies:<",
        "Condition:<ConditionExpression:",
        r#"a\\\"b\\\\c\\nd\\re\\tf"#,
    ] {
        assert!(text.contains(fragment), "missing {fragment}: {text}");
    }
}

/// A failing audit writer must not fail the request.
#[tokio::test]
async fn audit_write_failure_is_ignored() {
    let config = LogConfig {
        level: "info".into(),
        formatter: "json".into(),
        ..Default::default()
    };
    let log = Logger::with_writer(&config, Broken).unwrap();
    let svc = AdsService::from(eval()).with_audit(log, Format::Json);
    let d = svc
        .is_allowed(req(alice("demo")))
        .await
        .unwrap()
        .into_inner();
    assert!(!d.allowed);
}
