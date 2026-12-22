use std::collections::BTreeMap;
use std::str::FromStr;

use serde_json::json;
use speedle_api::ads::{
    Decision, EvaluationResult, EvaluationStatus, Principal, Reason, RequestContext, Subject,
    BUILTIN_ATTR_REQUEST_ACTION, BUILTIN_ATTR_REQUEST_DAY, BUILTIN_ATTR_REQUEST_ENTITY,
    BUILTIN_ATTR_REQUEST_GROUPS, BUILTIN_ATTR_REQUEST_HOUR, BUILTIN_ATTR_REQUEST_MONTH,
    BUILTIN_ATTR_REQUEST_RESOURCE, BUILTIN_ATTR_REQUEST_TIME, BUILTIN_ATTR_REQUEST_USER,
    BUILTIN_ATTR_REQUEST_WEEKDAY, BUILTIN_ATTR_REQUEST_YEAR, BUILTIN_ROLE_ANONYMOUS,
    BUILTIN_ROLE_AUTHENTICATED, BUILTIN_ROLE_EVERYONE, EVALUATION_CONDITION_FAILED,
    EVALUATION_IGNORED, EVALUATION_TAKE_EFFECT, PRINCIPAL_TYPE_ENTITY, PRINCIPAL_TYPE_GROUP,
    PRINCIPAL_TYPE_ROLE, PRINCIPAL_TYPE_USER,
};
use speedle_api::pms::{Permission, Policy, RolePolicy};

#[test]
fn test_add_role_policy() {
    let mut result = EvaluationResult::default();
    let role_policy = RolePolicy {
        id: "rp".into(),
        name: "n".into(),
        effect: "grant".into(),
        roles: vec!["r".into()],
        principals: vec!["user:a".into()],
        resources: vec!["x".into()],
        resource_expressions: vec!["y.*".into()],
        condition: "a > 1".into(),
        ..Default::default()
    };
    result.add_role_policy(&role_policy, true);
    result.add_role_policy(
        &RolePolicy {
            id: "plain".into(),
            ..Default::default()
        },
        false,
    );

    let first = &result.role_policies[0];
    let second = &result.role_policies[1];
    assert_eq!(first.status, EvaluationStatus::TakeEffect);
    assert_eq!(first.resource_expressions[0], "y.*");
    let first_cond = first.condition.as_ref().unwrap();
    assert_eq!(first_cond.condition_expression, "a > 1");
    assert_eq!(first_cond.evaluation_result, "true");

    assert_eq!(second.status, EvaluationStatus::ConditionFailed);
    assert!(second.condition.is_none());
}

#[test]
fn test_add_policy_and_policies() {
    let mut result = EvaluationResult::default();
    let policy = Policy {
        id: "p".into(),
        effect: "grant".into(),
        condition: "c".into(),
        permissions: vec![Permission {
            resource: "r".into(),
            actions: vec!["get".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    result.add_policy(&policy, EvaluationStatus::ConditionFailed, false);
    let got = &result.policies[0];
    assert_eq!(got.status, EvaluationStatus::ConditionFailed);
    assert_eq!(got.condition.as_ref().unwrap().evaluation_result, "false");
    assert_eq!(got.permissions[0].resource, "r");

    let mut result = EvaluationResult::default();
    let deny1 = Policy {
        id: "d1".into(),
        ..Default::default()
    };
    let deny2 = Policy {
        id: "d2".into(),
        ..Default::default()
    };
    let grant = Policy {
        id: "g".into(),
        ..Default::default()
    };
    result.add_policies(
        std::slice::from_ref(&grant),
        &[deny1.clone(), deny2],
    );
    let statuses: Vec<String> = result
        .policies
        .iter()
        .map(|p| format!("{}:{}", p.id, p.status))
        .collect();
    assert_eq!(statuses, vec!["d1:takeEffect", "d2:ignored", "g:ignored"]);

    let mut result = EvaluationResult::default();
    result.add_policies(&[grant, deny1], &[]);
    assert_eq!(result.policies[0].status, EvaluationStatus::TakeEffect);
    assert_eq!(result.policies[1].status, EvaluationStatus::Ignored);
}

#[test]
fn test_reason_string_and_serde() {
    let expected = [
        (Reason::GrantPolicyFound, 0, "GRANT_POLICY_FOUND"),
        (Reason::DenyPolicyFound, 1, "DENY_POLICY_FOUND"),
        (Reason::ServiceNotFound, 2, "SERVICE_NOT_FOUND"),
        (Reason::NoApplicablePolicies, 3, "NO_APPLICABLE_POLICIES"),
        (Reason::ErrorInEvaluation, 4, "ERROR_IN_EVALUATION"),
        (Reason::DiscoverMode, 5, "DISCOVER_MODE"),
        (Reason::ReasonNotAvailable, 6, "REASON_NOT_AVAILABLE"),
    ];

    for (reason, code, name) in expected {
        assert_eq!(reason.code(), code);
        assert_eq!(reason.as_str(), name);
        assert_eq!(reason.to_string(), name);
        assert_eq!(Reason::try_from(code).unwrap(), reason);
        assert_eq!(Reason::from_str(name).unwrap(), reason);
        assert_eq!(serde_json::to_string(&reason).unwrap(), code.to_string());
        assert_eq!(serde_json::from_str::<Reason>(&code.to_string()).unwrap(), reason);
        assert_eq!(
            serde_json::from_str::<Reason>(&format!("{name:?}")).unwrap(),
            reason
        );
    }

    assert_eq!(
        serde_json::from_str::<Reason>("null").unwrap(),
        Reason::GrantPolicyFound
    );
    assert!(Reason::try_from(7).is_err());
    assert!(Reason::from_str("BAD").is_err());
    assert!(serde_json::from_str::<Reason>("-1").is_err());
    assert!(serde_json::from_str::<Reason>("true").is_err());
}

#[test]
fn test_ads_types_constants_and_json_compat() {
    assert_eq!(EVALUATION_TAKE_EFFECT, "takeEffect");
    assert_eq!(EVALUATION_CONDITION_FAILED, "conditionFailed");
    assert_eq!(EVALUATION_IGNORED, "ignored");

    assert_eq!(BUILTIN_ROLE_ANONYMOUS, "anonymous_role");
    assert_eq!(BUILTIN_ROLE_AUTHENTICATED, "authenticated_role");
    assert_eq!(BUILTIN_ROLE_EVERYONE, "everyone_role");

    assert_eq!(BUILTIN_ATTR_REQUEST_USER, "request_user");
    assert_eq!(BUILTIN_ATTR_REQUEST_GROUPS, "request_groups");
    assert_eq!(BUILTIN_ATTR_REQUEST_RESOURCE, "request_resource");
    assert_eq!(BUILTIN_ATTR_REQUEST_ACTION, "request_action");
    assert_eq!(BUILTIN_ATTR_REQUEST_ENTITY, "request_entity");
    assert_eq!(BUILTIN_ATTR_REQUEST_TIME, "request_time");
    assert_eq!(BUILTIN_ATTR_REQUEST_YEAR, "request_year");
    assert_eq!(BUILTIN_ATTR_REQUEST_MONTH, "request_month");
    assert_eq!(BUILTIN_ATTR_REQUEST_DAY, "request_day");
    assert_eq!(BUILTIN_ATTR_REQUEST_HOUR, "request_hour");
    assert_eq!(BUILTIN_ATTR_REQUEST_WEEKDAY, "request_weekday");

    assert_eq!(PRINCIPAL_TYPE_USER, "user");
    assert_eq!(PRINCIPAL_TYPE_GROUP, "group");
    assert_eq!(PRINCIPAL_TYPE_ROLE, "role");
    assert_eq!(PRINCIPAL_TYPE_ENTITY, "entity");

    let principal = Principal {
        principal_type: PRINCIPAL_TYPE_USER.into(),
        name: "alice".into(),
        idd: "corp".into(),
    };
    assert_eq!(
        principal.to_string(),
        r#"{"type": "user", "name": "alice", "idd":"corp"}"#
    );

    let mut result = EvaluationResult {
        allowed: true,
        reason: Reason::GrantPolicyFound,
        request_ctx: Some(RequestContext {
            subject: Some(Subject {
                principals: vec![principal],
                token_type: "jwt".into(),
                token: "tok".into(),
                asserted: true,
            }),
            service_name: "svc".into(),
            resource: "/r".into(),
            action: "get".into(),
            attributes: BTreeMap::from([("env".into(), json!("prod"))]),
        }),
        ..Default::default()
    };
    result.add_role_policy(
        &RolePolicy {
            id: "rp1".into(),
            resource_expressions: vec!["/a.*".into()],
            ..Default::default()
        },
        true,
    );
    let serialized = serde_json::to_string(&result).unwrap();
    // Singular "resourceExpression" matches api/ads/types.go!
    assert!(serialized.contains(r#""resourceExpression":["/a.*"]"#));
    assert!(serialized.contains(r#""allowed":true,"reason":0"#));
    let roundtrip: EvaluationResult = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, result);

    assert_eq!(EvaluationStatus::from_str("").unwrap(), EvaluationStatus::Unset);
    assert_eq!(
        EvaluationStatus::from_str("takeEffect").unwrap(),
        EvaluationStatus::TakeEffect
    );
    assert_eq!(
        EvaluationStatus::from_str("conditionFailed").unwrap(),
        EvaluationStatus::ConditionFailed
    );
    assert_eq!(
        EvaluationStatus::from_str("ignored").unwrap(),
        EvaluationStatus::Ignored
    );
    assert_eq!(EvaluationStatus::ConditionFailed.as_str(), "conditionFailed");
    assert_eq!(EvaluationStatus::Ignored.as_str(), "ignored");
    assert!(EvaluationStatus::from_str("nope").is_err());

    let d1 = Decision::allow(Reason::GrantPolicyFound);
    assert!(<(bool, Reason, Option<_>)>::from(d1).0);
    let d2 = Decision::deny(Reason::DenyPolicyFound);
    assert!(!d2.allowed);
    let d3 = Decision::discover(None);
    assert_eq!(d3.reason, Reason::DiscoverMode);
    let d4 = Decision::with_error(
        false,
        Reason::ErrorInEvaluation,
        speedle_api::error::SpeedleError::new(
            speedle_api::error::ErrorCode::EvalEngineError,
            "eval failed",
        ),
    );
    assert!(!d4.allowed);
    assert_eq!(d4.reason, Reason::ErrorInEvaluation);
    assert_eq!(d4.error.unwrap().message(), "eval failed");
}
