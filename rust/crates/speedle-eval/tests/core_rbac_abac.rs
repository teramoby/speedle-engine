mod common;

use common::*;
use serde_json::json;
use speedle_api::{
    ads::{
        Diagnose, Discover, EvaluationStatus, PolicyEvaluator, Principal, Reason, RequestContext,
        Subject, PRINCIPAL_TYPE_ENTITY, PRINCIPAL_TYPE_GROUP, PRINCIPAL_TYPE_ROLE,
        PRINCIPAL_TYPE_USER,
    },
    pms::{Permission, Policy, PolicyStore, Service, DENY, GLOBAL_SERVICE, GRANT},
    ErrorCode,
};
use speedle_eval::{
    deny_overwrite_combiner, new_from_policy_store, new_from_policy_store_with_options,
    new_with_store_and_options, EvaluatorOptions,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

#[tokio::test]
async fn allowed_missing_and_empty_services() {
    let empty_eval = eval_from_json("{}");
    let d = empty_eval
        .is_allowed(&alice_ctx("dummy", "dummy", "dummy"))
        .await;
    assert!(!d.allowed);
    assert_eq!(d.reason, Reason::ServiceNotFound);
    assert_eq!(d.error.as_ref().unwrap().code(), ErrorCode::EvalEngineError);

    let erp_only = eval_from_json(r#"{"services":[{"name":"erp"}]}"#);
    let d2 = erp_only
        .is_allowed(&alice_ctx("dummy", "dummy", "dummy"))
        .await;
    assert!(!d2.allowed);
    assert_eq!(d2.reason, Reason::ServiceNotFound);

    assert_decision(
        &erp_only,
        &alice_ctx("erp", "/node1", "get"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
}

#[tokio::test]
async fn allowed_no_principal_def_and_dnf_matching() {
    let no_princ = eval_from_json(
        r#"{"services":[{"name":"erp","policies":[
            {"id":"p1","name":"policy1","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]}]}
        ]}]}"#,
    );
    assert_decision(
        &no_princ,
        &bill_ctx("erp", "/node1", "get"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &no_princ,
        &bill_ctx("erp", "/node1", "post"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert_decision(
        &no_princ,
        &bill_ctx("erp", "/node2", "get"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;

    let complex = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [
                {"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill","group:grp1"]},
                {"id":"rp2","effect":"grant","roles":["role2"],"principals":["role:role1"]}
            ],
            "policies": [
                {"id":"policy1","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]}],"principals":[["user:william"],["user:bill"]]},
                {"id":"policy2","effect":"grant","permissions":[{"resource":"/node2","actions":["post"]}],"principals":[["user:william"],["role:role1"]]},
                {"id":"policy3","effect":"grant","permissions":[{"resource":"/node3","actions":["delete"]}],"principals":[["group:grp2","user:cynthia"]]},
                {"id":"policy4","effect":"grant","permissions":[{"resource":"/node4","actions":["delete"]}],"principals":[["group:grp1","user:cynthia"]]},
                {"id":"policy5","effect":"grant","permissions":[{"resource":"/node5","actions":["list"]}],"principals":[["group:grp1"],["role:role2"]]},
                {"id":"policy6","effect":"grant","permissions":[{"resourceExpression":"/node/res_.*","actions":["list"]}],"principals":[["group:grp1"],["role:role2"]]},
                {"id":"policy7","effect":"deny","permissions":[{"resourceExpression":"/node/res_9999","actions":["list"]}],"principals":[["group:grp1"],["role:role2"]]},
                {"id":"policy8","effect":"grant","permissions":[{"resource":"/node8","actions":["list"]}],"principals":[["group:grp10","user:cynthia"],["group:grp2","user:cynthia"]]},
                {"id":"policy9","effect":"grant","permissions":[{"resource":"/node9","actions":["list"]}],"principals":[["group:grp10","user:cynthia"],["group:grp11","user:cynthia"]]}
            ]
        }]
    }"#,
    );

    let cynthia = Some(user_group_subject("cynthia", "grp2"));
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia.clone(), "/node1", "get"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia.clone(), "/node2", "post"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia.clone(), "/node3", "delete"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia.clone(), "/node4", "delete"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia.clone(), "/node5", "list"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia.clone(), "/node8", "list"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", cynthia, "/node9", "list"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;

    let bill_grp2 = Some(user_group_subject("bill", "grp2"));
    assert_decision(
        &complex,
        &req_ctx("erp", bill_grp2.clone(), "/node/res_1", "list"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", bill_grp2.clone(), "/node/res_1000", "list"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &complex,
        &req_ctx("erp", bill_grp2, "/node/res_9999", "list"),
        false,
        Reason::DenyPolicyFound,
    )
    .await;
}

fn bill_ctx(service: &str, resource: &str, action: &str) -> RequestContext {
    req_ctx(service, Some(bill_subject()), resource, action)
}

#[tokio::test]
async fn allowed_and_principals_in_role_policy_and_transitive_roles() {
    let eval = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [
                {"id":"rp1","effect":"grant","roles":["roleC"],"principals":["role:roleB"]},
                {"id":"rp2","effect":"grant","roles":["roleA"],"principals":["user:userA"]},
                {"id":"rp3","effect":"grant","roles":["roleB"],"principals":["user:userA"]}
            ],
            "policies": [{
                "id":"policy1","effect":"grant",
                "permissions":[{"resource":"book","actions":["read"]}],
                "principals":[["role:roleC"]]
            }]
        }]
    }"#,
    );
    let subj = Some(user_group_subject("userA", "groupB"));
    assert_decision(
        &eval,
        &req_ctx("erp", subj, "book", "read"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
}

#[tokio::test]
async fn allowed_with_idd_and_entity_principals() {
    let idd_eval = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "policies": [
                {"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["list"]}],"principals":[["idd=cisco:user:bill"]]},
                {"id":"p2","effect":"grant","permissions":[{"resource":"/node2","actions":["list"]}],"principals":[["user:bill"]]}
            ]
        }]
    }"#,
    );

    // Without IDD: p1 denied, p2 allowed
    assert_decision(
        &idd_eval,
        &bill_ctx("erp", "/node1", "list"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;

    let intel_bill = Some(make_subject(&[(PRINCIPAL_TYPE_USER, "bill", "intel")]));
    assert_decision(
        &idd_eval,
        &req_ctx("erp", intel_bill, "/node1", "list"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;

    let cisco_bill = Some(make_subject(&[(PRINCIPAL_TYPE_USER, "bill", "cisco")]));
    assert_decision(
        &idd_eval,
        &req_ctx("erp", cisco_bill.clone(), "/node1", "list"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    // Policy without IDD matches user with IDD too
    assert_decision(
        &idd_eval,
        &req_ctx("erp", cisco_bill, "/node2", "list"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;

    let entity_eval = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [{"id":"rp1","effect":"grant","roles":["role1"],"principals":["entity:spiffe://staging.acme.com/payments/mysql"]}],
            "policies": [
                {"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]}],"principals":[["role:role1"],["entity:spiffe://staging.acme.com/payments/etcd"]]},
                {"id":"p2","effect":"grant","permissions":[{"resource":"/node2","actions":["post"]}],"principals":[["entity:spiffe://staging.acme.com/payments/docker"]]}
            ]
        }]
    }"#,
    );
    let mysql = Some(make_subject(&[(
        PRINCIPAL_TYPE_ENTITY,
        "spiffe://staging.acme.com/payments/mysql",
        "",
    )]));
    let etcd = Some(make_subject(&[(
        PRINCIPAL_TYPE_ENTITY,
        "spiffe://staging.acme.com/payments/etcd",
        "",
    )]));
    let docker = Some(make_subject(&[(
        PRINCIPAL_TYPE_ENTITY,
        "spiffe://staging.acme.com/payments/docker",
        "",
    )]));
    assert_decision(
        &entity_eval,
        &req_ctx("erp", etcd, "/node1", "get"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &entity_eval,
        &req_ctx("erp", mysql, "/node1", "get"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    assert_decision(
        &entity_eval,
        &req_ctx("erp", docker.clone(), "/node1", "get"),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert_decision(
        &entity_eval,
        &req_ctx("erp", docker, "/node2", "post"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
}

#[tokio::test]
async fn empty_fields_and_builtin_roles() {
    let any_user = Some(make_subject(&[(PRINCIPAL_TYPE_USER, "anyUser", "")]));
    let empty_subj = Some(Subject::default());
    let role_only_subj = Some(make_subject(&[(PRINCIPAL_TYPE_ROLE, "ignored", "")]));

    let cases: &[(&str, Option<Subject>, &str, &str, bool)] = &[
        // any permission
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","principals":[["user:alice"]]}]}]}"#,
            Some(alice_subject()),
            "/any resource",
            "any action",
            true,
        ),
        // any principal with user
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["create","delete"]}]}]}]}"#,
            any_user.clone(),
            "/node1",
            "delete",
            true,
        ),
        // any principal with nil subject
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["create","delete"]}]}]}]}"#,
            None,
            "/node1",
            "delete",
            true,
        ),
        // any resource
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"actions":["create","delete"]}],"principals":[["user:alice"]]}]}]}"#,
            Some(alice_subject()),
            "any resource",
            "delete",
            true,
        ),
        // any action
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1"}],"principals":[["user:alice"]]}]}]}"#,
            Some(alice_subject()),
            "/node1",
            "any action",
            true,
        ),
        // anonymous_role (None, empty, role-only)
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:anonymous_role"]]}]}]}"#,
            None,
            "/node1",
            "delete",
            true,
        ),
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:anonymous_role"]]}]}]}"#,
            empty_subj.clone(),
            "/node1",
            "delete",
            true,
        ),
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:anonymous_role"]]}]}]}"#,
            role_only_subj.clone(),
            "/node1",
            "delete",
            true,
        ),
        // authenticated_role
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:authenticated_role"]]}]}]}"#,
            any_user.clone(),
            "/node1",
            "delete",
            true,
        ),
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:authenticated_role"]]}]}]}"#,
            empty_subj.clone(),
            "/node1",
            "delete",
            false,
        ),
        // everyone_role
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:everyone_role"]]}]}]}"#,
            any_user,
            "/node1",
            "delete",
            true,
        ),
        (
            r#"{"services":[{"name":"erp","policies":[{"id":"p","effect":"grant","permissions":[{"resource":"/node1","actions":["delete"]}],"principals":[["role:everyone_role"]]}]}]}"#,
            empty_subj,
            "/node1",
            "delete",
            true,
        ),
    ];

    for (idx, (json, subj, res, act, want)) in cases.iter().enumerate() {
        let eval = eval_from_json(json);
        let d = eval
            .is_allowed(&req_ctx("erp", subj.clone(), res, act))
            .await;
        assert_eq!(d.allowed, *want, "case {idx}: {d:?}");
        assert!(d.error.is_none());
    }

    // deny_overwrite_combiner direct check
    assert_eq!(deny_overwrite_combiner(0, 0), (false, Reason::NoApplicablePolicies));
    assert_eq!(deny_overwrite_combiner(2, 0), (true, Reason::GrantPolicyFound));
    assert_eq!(deny_overwrite_combiner(2, 1), (false, Reason::DenyPolicyFound));
}

#[tokio::test]
async fn get_all_granted_permissions_cases() {
    // Missing service errors
    let empty = eval_from_json("{}");
    assert!(empty
        .get_all_granted_permissions(&bill_ctx("dummy", "", ""))
        .await
        .is_err());

    let no_pol = eval_from_json(r#"{"services":[{"name":"erp"}]}"#);
    assert!(no_pol
        .get_all_granted_permissions(&bill_ctx("dummy", "", ""))
        .await
        .is_err());
    assert_eq!(
        no_pol
            .get_all_granted_permissions(&bill_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec![]
    );

    // Partial deny + regex deny + full deny
    let stream1 = r#"{
        "services": [{
            "name": "erp",
            "policies": [
                {"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["get","create","delete"]},{"resource":"/node2","actions":["get"]}],"principals":[["user:alice"]]},
                {"id":"p2","effect":"grant","permissions":[{"resource":"/node1","actions":["get","create","delete"]},{"resource":"/node2","actions":["get"]}],"principals":[["user:bill"]]},
                {"id":"p3","effect":"deny","permissions":[{"resource":"/node1","actions":["create","delete"]}],"principals":[["user:alice"]]}
            ]
        }]
    }"#;
    let eval1 = eval_from_json(stream1);
    assert_eq!(
        eval1
            .get_all_granted_permissions(&alice_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec![
            Permission {
                resource: "/node1".into(),
                resource_expression: String::new(),
                actions: vec!["get".into()],
            },
            Permission {
                resource: "/node2".into(),
                resource_expression: String::new(),
                actions: vec!["get".into()],
            },
        ]
    );
    assert_eq!(
        eval1
            .get_all_granted_permissions(&bill_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec![
            Permission {
                resource: "/node1".into(),
                resource_expression: String::new(),
                actions: vec!["get".into(), "create".into(), "delete".into()],
            },
            Permission {
                resource: "/node2".into(),
                resource_expression: String::new(),
                actions: vec!["get".into()],
            },
        ]
    );

    // Regex deny removes /node2 completely and trims /node1
    let eval_regex = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "policies": [
                {"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["get","create","delete"]},{"resource":"/node2","actions":["create"]}],"principals":[["user:alice"]]},
                {"id":"p3","effect":"deny","permissions":[{"resourceExpression":"/node.*","actions":["create","delete"]}],"principals":[["user:alice"]]}
            ]
        }]
    }"#,
    );
    assert_eq!(
        eval_regex
            .get_all_granted_permissions(&alice_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec![Permission {
            resource: "/node1".into(),
            resource_expression: String::new(),
            actions: vec!["get".into()],
        }]
    );

    // Empty deny permissions denies everything
    let eval_deny_all = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "policies": [
                {"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]}],"principals":[["user:alice"]]},
                {"id":"p2","effect":"deny","principals":[["user:alice"]]}
            ]
        }]
    }"#,
    );
    assert!(eval_deny_all
        .get_all_granted_permissions(&alice_ctx("erp", "", ""))
        .await
        .unwrap()
        .is_empty());

    // Deny with empty actions denies all actions on matching resource;
    // role hierarchy in GetAllGrantedPermissions
    let eval_roles = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [
                {"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill","group:grp1"]},
                {"id":"rp2","effect":"grant","roles":["role2"],"principals":["role:role1"]}
            ],
            "policies": [
                {"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]}],"principals":[["group:grp1","user:bill"]]},
                {"id":"p2","effect":"grant","permissions":[{"resource":"/node2","actions":["get"]}],"principals":[["user:william","role:role1"]]},
                {"id":"p3","effect":"grant","permissions":[{"resource":"/node3","actions":["get"]}],"principals":[["group:grp2","user:cynthia"]]},
                {"id":"p4","effect":"grant","permissions":[{"resource":"/node4","actions":["get"]}],"principals":[["role:role2"]]}
            ]
        }]
    }"#,
    );
    let perms = eval_roles
        .get_all_granted_permissions(&req_ctx("erp", Some(user_group_subject("bill", "grp1")), "", ""))
        .await
        .unwrap();
    let res_names: HashSet<_> = perms.into_iter().map(|p| p.resource).collect();
    assert_eq!(res_names, HashSet::from(["/node1".into(), "/node4".into()]));

    // Deny with empty actions on resource
    let deny_empty_act = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "policies": [
                {"id":"g","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]},{"resource":"/node2","actions":["get"]}],"principals":[["user:alice"]]},
                {"id":"d","effect":"deny","permissions":[{"resource":"/node1"}],"principals":[["user:alice"]]}
            ]
        }]
    }"#,
    );
    assert_eq!(
        deny_empty_act
            .get_all_granted_permissions(&alice_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec![Permission {
            resource: "/node2".into(),
            resource_expression: String::new(),
            actions: vec!["get".into()],
        }]
    );
}

#[tokio::test]
async fn get_all_granted_roles_and_role_policy_conditions() {
    let empty = eval_from_json("{}");
    assert!(empty.get_all_granted_roles(&bill_ctx("", "", "")).await.is_err());

    let erp_empty = eval_from_json(r#"{"services":[{"name":"erp"}]}"#);
    assert!(erp_empty
        .get_all_granted_roles(&bill_ctx("dummy", "", ""))
        .await
        .is_err());
    assert!(erp_empty
        .get_all_granted_roles(&bill_ctx("erp", "", ""))
        .await
        .unwrap()
        .is_empty());

    // Direct + hierarchy + resource + condition + empty principals/resources + builtin attrs
    let eval = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [
                {"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:cynthia","group:grp3"],"resources":["/node1","/node2"],"condition":"rt_str_attr=='abc'"},
                {"id":"rp2","effect":"grant","roles":["role2"],"principals":["role:role1"],"resources":["/node1"],"condition":"rt_str_attr=='abc'"},
                {"id":"rp3","effect":"grant","roles":["role3"],"principals":["role:role2"]},
                {"id":"rp4","effect":"grant","roles":["anyuser"],"condition":"request_user =~ 'al.*'"},
                {"id":"rp5","effect":"grant","roles":["nodeuser"],"principals":["user:alice"],"resourceExpressions":["/node.*"]}
            ]
        }]
    }"#,
    );
    let mut ctx = req_ctx(
        "erp",
        Some(user_group_subject("cynthia", "grp3")),
        "/node1",
        "get",
    );
    ctx.attributes
        .insert("rt_str_attr".into(), json!("abc"));
    assert_eq!(
        eval.get_all_granted_roles(&ctx).await.unwrap(),
        vec!["role1", "role2", "role3"]
    );

    ctx.resource = "/node2".into();
    assert_eq!(
        eval.get_all_granted_roles(&ctx).await.unwrap(),
        vec!["role1"]
    );

    ctx.resource = String::new();
    ctx.attributes.clear();
    assert!(eval.get_all_granted_roles(&ctx).await.unwrap().is_empty());

    // Alice with built-in request_user regex & resource expression
    assert_eq!(
        eval.get_all_granted_roles(&alice_ctx("erp", "/node99", "get"))
            .await
            .unwrap(),
        vec!["anyuser", "nodeuser"]
    );
    assert_eq!(
        eval.get_all_granted_roles(&alice_ctx("erp", "/other", "get"))
            .await
            .unwrap(),
        vec!["anyuser"]
    );
}

#[tokio::test]
async fn diagnose_and_evaluation_result_details() {
    let empty = eval_from_json("{}");
    assert!(empty.diagnose(&bill_ctx("dummy", "dummy", "dummy")).await.is_err());

    let mut er = Default::default();
    let d = empty
        .internal_is_allowed(&bill_ctx("dummy", "dummy", "dummy"), Some(&mut er))
        .await;
    assert!(!d.allowed);
    assert_eq!(d.reason, Reason::ServiceNotFound);
    assert_eq!(er.reason, Reason::ServiceNotFound);
    assert!(!er.allowed);
    assert!(er.policies.is_empty());

    let eval = eval_from_json(
        r#"{
        "services": [{
            "name": "erp",
            "rolePolicies": [
                {"id":"rp1","effect":"grant","roles":["r1"],"principals":["user:alice"],"condition":"level >= 1"},
                {"id":"rp2","effect":"grant","roles":["r2"],"principals":["user:alice"],"condition":"level >= 10"}
            ],
            "policies": [
                {"id":"p_cond_fail","name":"fail","effect":"grant","principals":[["role:r1"]],"permissions":[{"resource":"/node1","actions":["get"]}],"condition":"level >= 10"},
                {"id":"p_grant1","name":"g1","effect":"grant","principals":[["role:r1"]],"permissions":[{"resource":"/node1","actions":["get"]}],"condition":"level >= 1"},
                {"id":"p_grant2","name":"g2","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"/node1","actions":["get"]}],"condition":"level >= 1"},
                {"id":"p_deny","name":"d1","effect":"deny","principals":[["user:alice"]],"permissions":[{"resource":"/node1","actions":["get"]}],"condition":"block == true"}
            ]
        }]
    }"#,
    );

    let mut ctx = alice_ctx("erp", "/node1", "get");
    ctx.attributes.insert("level".into(), json!(5));
    ctx.attributes.insert("block".into(), json!(true));
    let res = eval.diagnose(&ctx).await.unwrap();
    assert!(!res.allowed);
    assert_eq!(res.reason, Reason::DenyPolicyFound);
    assert_eq!(res.granted_roles, vec!["r1"]);
    assert_eq!(res.role_policies.len(), 2);
    assert_eq!(res.role_policies[0].status, EvaluationStatus::TakeEffect);
    assert_eq!(res.role_policies[1].status, EvaluationStatus::ConditionFailed);
    // Policies: ConditionFailed (p_cond_fail), ConditionFailed? No, p_deny matches first in denies.chain(grants) -> TakeEffect, then p_grant1 & p_grant2 -> Ignored with cleared evaluation_result!
    let take_effect: Vec<_> = res
        .policies
        .iter()
        .filter(|p| p.status == EvaluationStatus::TakeEffect)
        .collect();
    assert_eq!(take_effect.len(), 1);
    assert_eq!(take_effect[0].id, "p_deny");
    assert_eq!(
        take_effect[0].condition.as_ref().unwrap().evaluation_result,
        "true"
    );
    let ignored: Vec<_> = res
        .policies
        .iter()
        .filter(|p| p.status == EvaluationStatus::Ignored)
        .collect();
    assert_eq!(ignored.len(), 2);
    for p in ignored {
        assert_eq!(p.condition.as_ref().unwrap().evaluation_result, "");
    }
    let cond_failed: Vec<_> = res
        .policies
        .iter()
        .filter(|p| p.status == EvaluationStatus::ConditionFailed)
        .collect();
    assert_eq!(cond_failed.len(), 1);
    assert_eq!(cond_failed[0].id, "p_cond_fail");
    assert_eq!(
        cond_failed[0].condition.as_ref().unwrap().evaluation_result,
        "false"
    );
}

#[tokio::test]
async fn global_service_roles_232_1_to_4_and_single_eval() {
    // 232_1: global grant role1 -> erp policy allows
    let e1 = eval_from_json(
        r#"{
        "services": [
            {"name":"global","rolePolicies":[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]}]},
            {"name":"erp","policies":[{"id":"p1","effect":"grant","permissions":[{"resource":"/node1","actions":["get"]}],"principals":[["role:role1"]]}]}
        ]
    }"#,
    );
    assert_eq!(
        e1.get_all_granted_roles(&bill_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec!["role1"]
    );
    assert_decision(
        &e1,
        &bill_ctx("erp", "/node1", "get"),
        true,
        Reason::GrantPolicyFound,
    )
    .await;
    // Querying "global" directly should also evaluate once without duplicating role policies
    assert_eq!(
        e1.get_all_granted_roles(&bill_ctx(GLOBAL_SERVICE, "", ""))
            .await
            .unwrap(),
        vec!["role1"]
    );

    // 232_2: combine global and local
    let e2 = eval_from_json(
        r#"{
        "services": [
            {"name":"global","rolePolicies":[{"id":"rp1","effect":"grant","roles":["role1","role2"],"principals":["user:bill"]}]},
            {"name":"erp","rolePolicies":[{"id":"rp2","effect":"grant","roles":["role2","role3"],"principals":["user:bill"]}]}
        ]
    }"#,
    );
    assert_eq!(
        e2.get_all_granted_roles(&bill_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec!["role1", "role2", "role3"]
    );

    // 232_3: transitivity across global -> local
    let e3 = eval_from_json(
        r#"{
        "services": [
            {"name":"global","rolePolicies":[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]}]},
            {"name":"erp","rolePolicies":[{"id":"rp2","effect":"grant","roles":["role2"],"principals":["role:role1"]}]}
        ]
    }"#,
    );
    assert_eq!(
        e3.get_all_granted_roles(&bill_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec!["role1", "role2"]
    );

    // 232_4: deny transitivity across global & local
    let e4 = eval_from_json(
        r#"{
        "services": [
            {"name":"global","rolePolicies":[
                {"id":"rp1","effect":"grant","roles":["role1","role2"],"principals":["user:bill"]},
                {"id":"rp2","effect":"deny","roles":["role3"],"principals":["user:bill"]}
            ]},
            {"name":"erp","rolePolicies":[
                {"id":"rp3","effect":"grant","roles":["role2","role3"],"principals":["user:bill"]},
                {"id":"rp4","effect":"deny","roles":["role1"],"principals":["user:bill"]}
            ]}
        ]
    }"#,
    );
    assert_eq!(
        e4.get_all_granted_roles(&bill_ctx("erp", "", ""))
            .await
            .unwrap(),
        vec!["role2"]
    );
}

#[tokio::test]
async fn deny_role_graph_cases_120_all_16() {
    // All 16 cases from evaluator_deny_role_test.go
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "120",
            r#"[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["role2"],"principals":["role:role1"]},
                {"id":"rp3","effect":"grant","roles":["role3"],"principals":["role:role2"]},
                {"id":"rp4","effect":"grant","roles":["role4"],"principals":["role:role3"]},
                {"id":"rp5","effect":"deny","roles":["role3"],"principals":["user:bill"]}]"#,
            &["role1", "role2"],
        ),
        (
            "120_1",
            r#"[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["role2","role3"],"principals":["role:role1"]},
                {"id":"rp3","effect":"grant","roles":["role3"],"principals":["role:role2"]},
                {"id":"rp4","effect":"deny","roles":["role2"],"principals":["role:role1"]},
                {"id":"rp5","effect":"deny","roles":["role3"],"principals":["role:role2"]}]"#,
            &["role1", "role3"],
        ),
        (
            "120_2",
            r#"[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["role2","role3"],"principals":["role:role1"]},
                {"id":"rp3","effect":"grant","roles":["role3"],"principals":["role:role2"]},
                {"id":"rp4","effect":"grant","roles":["role4"],"principals":["role:role3"]},
                {"id":"rp5","effect":"grant","roles":["role1"],"principals":["role:role4"]}]"#,
            &["role1", "role2", "role3", "role4"],
        ),
        (
            "120_3",
            r#"[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["role2","role3"],"principals":["role:role1"]},
                {"id":"rp3","effect":"grant","roles":["role2"],"principals":["user:bill"]},
                {"id":"rp4","effect":"grant","roles":["role3","role4"],"principals":["role:role2"]},
                {"id":"rp5","effect":"grant","roles":["role5"],"principals":["role:role4"]},
                {"id":"rp6","effect":"deny","roles":["role1"],"principals":["role:role5"]}]"#,
            &["role2", "role3", "role4", "role5"],
        ),
        (
            "120_4",
            r#"[{"id":"rp1","effect":"grant","roles":["role1"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["role2","role3"],"principals":["role:role1"]},
                {"id":"rp3","effect":"grant","roles":["role4"],"principals":["role:role3"]},
                {"id":"rp4","effect":"grant","roles":["role2"],"principals":["user:bill"]},
                {"id":"rp5","effect":"grant","roles":["role3","role4"],"principals":["role:role2"]},
                {"id":"rp6","effect":"grant","roles":["role5"],"principals":["role:role4"]},
                {"id":"rp7","effect":"deny","roles":["role3"],"principals":["role:role5"]}]"#,
            &["role1", "role2", "role4", "role5"],
        ),
        (
            "120_5",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["C","B","D"],"principals":["role:A"]},
                {"id":"rp3","effect":"grant","roles":["E"],"principals":["role:C"]},
                {"id":"rp4","effect":"grant","roles":["F"],"principals":["role:B"]},
                {"id":"rp5","effect":"grant","roles":["H"],"principals":["role:F"]},
                {"id":"rp6","effect":"grant","roles":["G"],"principals":["role:D"]},
                {"id":"rp7","effect":"deny","roles":["B"],"principals":["role:E"]},
                {"id":"rp8","effect":"deny","roles":["D"],"principals":["role:H"]}]"#,
            &["A", "C", "D", "E", "G"],
        ),
        (
            "120_6",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["C","B"],"principals":["role:A"]},
                {"id":"rp3","effect":"grant","roles":["D"],"principals":["role:C"]},
                {"id":"rp4","effect":"grant","roles":["E"],"principals":["role:D"]},
                {"id":"rp5","effect":"grant","roles":["F"],"principals":["role:E"]},
                {"id":"rp6","effect":"grant","roles":["E"],"principals":["role:B"]},
                {"id":"rp7","effect":"deny","roles":["D"],"principals":["role:F"]}]"#,
            &["A", "B", "C", "E", "F"],
        ),
        (
            "120_7",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["C","B"],"principals":["role:A"]},
                {"id":"rp3","effect":"grant","roles":["D"],"principals":["role:C"]},
                {"id":"rp4","effect":"grant","roles":["E"],"principals":["role:D"]},
                {"id":"rp5","effect":"grant","roles":["F"],"principals":["role:E"]},
                {"id":"rp6","effect":"grant","roles":["E"],"principals":["role:B"]},
                {"id":"rp7","effect":"deny","roles":["D"],"principals":["role:F"]},
                {"id":"rp8","effect":"grant","roles":["G"],"principals":["role:A"]},
                {"id":"rp9","effect":"deny","roles":["E"],"principals":["role:G"]}]"#,
            &["A", "B", "C", "D", "G"],
        ),
        (
            "120_8",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["C","B"],"principals":["role:A"]},
                {"id":"rp3","effect":"grant","roles":["D"],"principals":["role:C"]},
                {"id":"rp4","effect":"grant","roles":["E"],"principals":["role:D"]},
                {"id":"rp5","effect":"grant","roles":["F"],"principals":["role:E"]},
                {"id":"rp7","effect":"deny","roles":["D"],"principals":["role:F"]}]"#,
            &["A", "B", "C"],
        ),
        (
            "120_9",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["B"],"principals":["user:bill"]},
                {"id":"rp3","effect":"grant","roles":["C","D"],"principals":["role:A"]},
                {"id":"rp4","effect":"grant","roles":["D","E"],"principals":["role:B"]},
                {"id":"rp5","effect":"grant","roles":["G"],"principals":["role:C"]},
                {"id":"rp6","effect":"grant","roles":["F"],"principals":["role:E"]},
                {"id":"rp7","effect":"deny","roles":["D"],"principals":["role:G"]},
                {"id":"rp8","effect":"deny","roles":["E"],"principals":["role:D"]}]"#,
            &["A", "B", "C", "E", "F", "G"],
        ),
        (
            "120_10",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["D"],"principals":["user:bill"]},
                {"id":"rp3","effect":"grant","roles":["B"],"principals":["role:A"]},
                {"id":"rp4","effect":"grant","roles":["E"],"principals":["role:D"]},
                {"id":"rp5","effect":"grant","roles":["F"],"principals":["role:E"]},
                {"id":"rp6","effect":"deny","roles":["B"],"principals":["role:F"]},
                {"id":"rp7","effect":"deny","roles":["E"],"principals":["role:B"]}]"#,
            &["A", "D"],
        ),
        (
            "120_11",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["D"],"principals":["user:bill"]},
                {"id":"rp3","effect":"grant","roles":["B"],"principals":["role:A"]},
                {"id":"rp4","effect":"grant","roles":["E"],"principals":["role:D"]},
                {"id":"rp5","effect":"grant","roles":["F"],"principals":["role:E"]},
                {"id":"rp6","effect":"grant","roles":["G"],"principals":["role:F"]},
                {"id":"rp7","effect":"grant","roles":["F"],"principals":["role:A"]},
                {"id":"rp8","effect":"deny","roles":["B"],"principals":["role:G"]},
                {"id":"rp9","effect":"deny","roles":["E"],"principals":["role:B"]}]"#,
            &["A", "D", "E", "F", "G"],
        ),
        (
            "120_12",
            r#"[{"id":"rp1","effect":"grant","roles":["A"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["B"],"principals":["user:bill"]},
                {"id":"rp3","effect":"grant","roles":["D","E"],"principals":["role:A"]},
                {"id":"rp4","effect":"grant","roles":["E","F"],"principals":["role:B"]},
                {"id":"rp5","effect":"grant","roles":["G"],"principals":["role:E"]},
                {"id":"rp6","effect":"grant","roles":["G","H"],"principals":["role:F"]},
                {"id":"rp7","effect":"deny","roles":["E"],"principals":["user:bill"]},
                {"id":"rp8","effect":"deny","roles":["H"],"principals":["role:G"]}]"#,
            &["A", "B", "D", "F", "G"],
        ),
        (
            "120_13",
            r#"[{"id":"rp1","effect":"grant","roles":["role1","role2"],"principals":["user:bill","role:A"]},
                {"id":"rp2","effect":"grant","roles":["role2","role3"],"principals":["role:role1","role:B"]},
                {"id":"rp3","effect":"grant","roles":["role4"],"principals":["role:role3","role:C"]},
                {"id":"rp4","effect":"grant","roles":["role2"],"principals":["user:bill","role:role1"]},
                {"id":"rp5","effect":"grant","roles":["role3","role4"],"principals":["role:role2","role:E"]},
                {"id":"rp6","effect":"grant","roles":["role5"],"principals":["role:role4","role:F"]},
                {"id":"rp7","effect":"deny","roles":["role3"],"principals":["role:role5","role:A"]}]"#,
            &["role1", "role2", "role4", "role5"],
        ),
        (
            "120_14",
            r#"[{"id":"rp1","effect":"grant","roles":["A","G"],"principals":["user:bill","role:role1"]},
                {"id":"rp2","effect":"grant","roles":["B","D","I"],"principals":["role:role1","role:A"]},
                {"id":"rp3","effect":"grant","roles":["H"],"principals":["role:role3","role:G"]},
                {"id":"rp4","effect":"grant","roles":["C"],"principals":["role:B"]},
                {"id":"rp5","effect":"grant","roles":["E"],"principals":["role:role2","role:C"]},
                {"id":"rp6","effect":"grant","roles":["F"],"principals":["role:role4","role:D"]},
                {"id":"rp7","effect":"grant","roles":["I"],"principals":["role:role4","role:H"]},
                {"id":"rp8","effect":"deny","roles":["H"],"principals":["role:role4","role:A"]},
                {"id":"rp9","effect":"deny","roles":["G"],"principals":["role:role5","role:F"]},
                {"id":"rp10","effect":"deny","roles":["D"],"principals":["role:role5","role:E"]}]"#,
            &["A", "B", "C", "E", "G", "I"],
        ),
        (
            "120_15",
            r#"[{"id":"rp1","effect":"grant","roles":["role1","role2","role3"],"principals":["user:bill"]},
                {"id":"rp2","effect":"grant","roles":["role12","role1-12"],"principals":["role:role1"]},
                {"id":"rp3","effect":"grant","roles":["role12-3","role12-3-3"],"principals":["role:role3"]},
                {"id":"rp4","effect":"grant","roles":["role1-12","role121","role12-3"],"principals":["role:role12"]},
                {"id":"rp5","effect":"grant","roles":["role12-3-3"],"principals":["role:role12-3"]},
                {"id":"rp6","effect":"deny","roles":["role12"],"principals":["role:role2"]},
                {"id":"rp7","effect":"deny","roles":["role3"],"principals":["role:role1-12"]}]"#,
            &["role1", "role1-12", "role2"],
        ),
    ];

    for (name, rps, want) in cases {
        let json = format!(r#"{{"services":[{{"name":"erp","rolePolicies":{rps}}}]}}"#);
        let eval = eval_from_json(&json);
        let mut got = eval
            .get_all_granted_roles(&bill_ctx("erp", "", ""))
            .await
            .unwrap();
        got.sort();
        let mut expected: Vec<String> = want.iter().map(|s| (*s).to_string()).collect();
        expected.sort();
        assert_eq!(got, expected, "case {name}");
    }
}

#[tokio::test]
async fn role_dependency_cycle_errors_and_idless_rules() {
    // Cycle with no independent subject source fails closed with EvalEngineError
    let cyclic = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![make_grant_policy("g", "alice", "book", &["read"])],
            role_policies: vec![
                make_role_policy("missing-subject", GRANT, &["A"], &[]),
                make_role_policy("subject", GRANT, &["victim"], &["user:alice"]),
                make_role_policy("c1", GRANT, &["B"], &["role:A"]),
                make_role_policy("c2", GRANT, &["A"], &["role:B"]),
                make_role_policy("deny", DENY, &["victim"], &["role:B"]),
            ],
            ..Service::default()
        }],
    })
    .unwrap();

    let d = cyclic.is_allowed(&alice_ctx("app", "book", "read")).await;
    assert!(!d.allowed);
    assert_eq!(d.reason, Reason::ErrorInEvaluation);
    assert_eq!(d.error.unwrap().code(), ErrorCode::EvalEngineError);
    assert_eq!(
        cyclic
            .get_all_granted_roles(&alice_ctx("app", "", ""))
            .await
            .unwrap_err()
            .code(),
        ErrorCode::EvalEngineError
    );

    // Every rule has explicit principals, pending denial of entry isolates A<->B cycle
    let isolated_cycle = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            policies: vec![make_grant_policy("g", "alice", "book", &["read"])],
            role_policies: vec![
                make_role_policy("roots", GRANT, &["entry", "blocker", "victim"], &["user:alice"]),
                make_role_policy("start", GRANT, &["A"], &["role:entry"]),
                make_role_policy("ab", GRANT, &["B"], &["role:A"]),
                make_role_policy("ba", GRANT, &["A"], &["role:B"]),
                make_role_policy("deny-entry", DENY, &["entry"], &["role:blocker"]),
                make_role_policy("deny-victim", DENY, &["victim"], &["role:A"]),
            ],
            ..Service::default()
        }],
    })
    .unwrap();
    let d2 = isolated_cycle
        .is_allowed(&alice_ctx("app", "book", "read"))
        .await;
    assert!(!d2.allowed);
    assert_eq!(d2.reason, Reason::ErrorInEvaluation);

    // ID-less in-memory role policies still keep distinct identities (RuleKey::Position)
    let idless = new_from_policy_store(PolicyStore {
        functions: vec![],
        services: vec![Service {
            name: "app".into(),
            role_policies: vec![
                make_role_policy("", GRANT, &["r1"], &["user:alice"]),
                make_role_policy("", GRANT, &["r2"], &["role:r1"]),
            ],
            ..Service::default()
        }],
    })
    .unwrap();
    assert_eq!(
        idless
            .get_all_granted_roles(&alice_ctx("app", "", ""))
            .await
            .unwrap(),
        vec!["r1", "r2"]
    );
}

#[tokio::test]
async fn attribute_precedence_and_builtin_attributes() {
    let opts = EvaluatorOptions::default()
        .with_clock(fixed_clock("2017-11-13T14:05:06+00:00"));
    let eval = eval_from_json_with_options(
        r#"{
        "services": [{
            "name": "app",
            "policies": [
                {"id":"u","effect":"grant","condition":"request_user == 'mallory'","permissions":[{"resource":"user-profile","actions":["read"]}]},
                {"id":"g","effect":"grant","condition":"'staff' in request_groups","permissions":[{"resource":"team-files","actions":["read"]}]},
                {"id":"t","effect":"grant","condition":"request_time < '2000-01-01T00:00:00Z'","permissions":[{"resource":"archive","actions":["read"]}]},
                {"id":"builtins","effect":"grant","condition":"request_year == 2017 && request_month == 11 && request_day == 13 && request_hour == 14 && request_weekday == 'Monday' && request_resource == 'clock' && request_action == 'read' && request_entity == 'worker'","permissions":[{"resource":"clock","actions":["read"]}]},
                {"id":"cg","effect":"grant","condition":"department == 'finance'","permissions":[{"resource":"report","actions":["read"]}]},
                {"id":"ug","effect":"grant","permissions":[{"resource":"memo","actions":["read"]}]},
                {"id":"cd","effect":"deny","condition":"department == 'finance'","permissions":[{"resource":"memo","actions":["read"]}]}
            ]
        }]
    }"#,
        opts,
    );

    let subj = Some(make_subject(&[
        (PRINCIPAL_TYPE_USER, "alice", ""),
        (PRINCIPAL_TYPE_GROUP, "staff", ""),
        (PRINCIPAL_TYPE_ENTITY, "worker", ""),
    ]));

    let check = |resource: &str, attrs: BTreeMap<String, serde_json::Value>| {
        let mut ctx = req_ctx("app", subj.clone(), resource, "read");
        ctx.attributes = attrs;
        ctx
    };

    assert!(!eval.is_allowed(&check("user-profile", BTreeMap::new())).await.allowed);
    assert!(
        eval.is_allowed(&check(
            "user-profile",
            BTreeMap::from([("request_user".into(), json!("mallory"))]),
        ))
        .await
        .allowed
    );

    assert!(eval.is_allowed(&check("team-files", BTreeMap::new())).await.allowed);
    assert!(
        !eval
            .is_allowed(&check(
                "team-files",
                BTreeMap::from([("request_groups".into(), json!(["visitor"]))]),
            ))
            .await
            .allowed
    );

    assert!(!eval.is_allowed(&check("archive", BTreeMap::new())).await.allowed);
    assert!(
        eval.is_allowed(&check(
            "archive",
            BTreeMap::from([("request_time".into(), json!(0))]),
        ))
        .await
        .allowed
    );

    assert!(eval.is_allowed(&check("clock", BTreeMap::new())).await.allowed);

    // Missing attribute does not match grant or deny
    assert_decision(
        &eval,
        &check("report", BTreeMap::new()),
        false,
        Reason::NoApplicablePolicies,
    )
    .await;
    assert!(
        eval.is_allowed(&check(
            "report",
            BTreeMap::from([("department".into(), json!("finance"))]),
        ))
        .await
        .allowed
    );
    assert!(
        !eval
            .is_allowed(&check(
                "report",
                BTreeMap::from([("department".into(), json!("sales"))]),
            ))
            .await
            .allowed
    );
    assert!(eval.is_allowed(&check("memo", BTreeMap::new())).await.allowed);
    assert!(
        !eval
            .is_allowed(&check(
                "memo",
                BTreeMap::from([("department".into(), json!("finance"))]),
            ))
            .await
            .allowed
    );
    assert!(
        eval.is_allowed(&check(
            "memo",
            BTreeMap::from([("department".into(), json!("sales"))]),
        ))
        .await
        .allowed
    );
}

#[tokio::test]
async fn discover_and_gate_hooks() {
    // Memory evaluator (no backing store) -> DiscoverError
    let mem_eval = eval_from_json(r#"{"services":[{"name":"discover-token"}]}"#);
    assert!(mem_eval.distribution_store().is_none());
    assert!(mem_eval.distribution_store_gate().is_none());
    let d_mem = mem_eval
        .discover(&alice_ctx("discover-token", "/r", "get"))
        .await;
    assert!(d_mem.allowed);
    assert_eq!(d_mem.reason, Reason::DiscoverMode);
    assert_eq!(d_mem.error.unwrap().code(), ErrorCode::DiscoverError);

    // Store without discover manager -> DiscoverError with store_type
    let store_no_disc = MockStore::new(PolicyStore {
        services: vec![Service {
            name: "discover-token".into(),
            ..Service::default()
        }],
        ..PolicyStore::default()
    });
    let eval_no_disc =
        new_with_store_and_options(store_no_disc, EvaluatorOptions::default())
            .await
            .unwrap();
    let d_unsup = eval_no_disc
        .discover(&alice_ctx("discover-token", "/r", "get"))
        .await;
    assert_eq!(d_unsup.error.unwrap().code(), ErrorCode::DiscoverError);

    // Store with discover manager & gate -> strips token without mutating caller subject
    let store_disc = MockStore::with_state(|s| {
        s.snapshot = PolicyStore {
            services: vec![Service {
                name: "discover-token".into(),
                ..Service::default()
            }],
            ..PolicyStore::default()
        };
        s.expose_discover = true;
        s.gate = Some(Arc::new(DummyGate));
    });
    let eval_disc =
        new_with_store_and_options(store_disc.clone(), EvaluatorOptions::default())
            .await
            .unwrap();
    assert!(eval_disc.distribution_store().is_some());
    assert!(eval_disc.distribution_store_gate().is_some());

    let mut ctx = alice_ctx("discover-token", "/r", "get");
    let subj = ctx.subject.as_mut().unwrap();
    subj.token_type = "bearer".into();
    subj.token = "secret-token".into();
    let d_ok = eval_disc.discover(&ctx).await;
    assert!(d_ok.allowed);
    assert_eq!(d_ok.reason, Reason::DiscoverMode);
    assert!(d_ok.error.is_none());
    assert_eq!(ctx.subject.as_ref().unwrap().token, "secret-token");

    let saved = &store_disc.state.lock().discover_requests;
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].subject.as_ref().unwrap().token, "");
    assert_eq!(saved[0].subject.as_ref().unwrap().token_type, "bearer");
}

#[tokio::test]
async fn drop_condition_tokens_option_parity() {
    let fixture = r#"{
        "services": [{
            "name": "svc",
            "policies": [
                {"id":"arith","effect":"grant","permissions":[{"resource":"/arith","actions":["get"]}],"condition":"a + 2 * 3 == 8 && b > 1"},
                {"id":"regex","effect":"grant","permissions":[{"resource":"/regex","actions":["get"]}],"condition":"s =~ '^ab' && s !~ 'z$'"},
                {"id":"ternary","effect":"grant","permissions":[{"resource":"/ternary","actions":["get"]}],"condition":"a > 1 ? flag : !flag"},
                {"id":"function","effect":"grant","permissions":[{"resource":"/function","actions":["get"]}],"condition":"Max(a, 2) == 3 && Sqrt(9) == 3"},
                {"id":"membership","effect":"grant","permissions":[{"resource":"/membership","actions":["get"]}],"condition":"'x' in arr && a in (1, 2, 3)"},
                {"id":"bitwise","effect":"grant","permissions":[{"resource":"/bitwise","actions":["get"]}],"condition":"(a & 2) == 2 && (a | 1) == 3 && (a ^ 3) == 1 && (a << 1) == 4 && (a >> 1) == 1 && (~a) == -3"},
                {"id":"missing","effect":"grant","permissions":[{"resource":"/missing","actions":["get"]}],"condition":"missing == 1"},
                {"id":"type-error","effect":"grant","permissions":[{"resource":"/type","actions":["get"]}],"condition":"a && flag"},
                {"id":"coalesce","effect":"grant","permissions":[{"resource":"/coalesce","actions":["get"]}],"condition":"(missing ?? a) == 2"},
                {"id":"elided","effect":"grant","permissions":[{"resource":"/elided","actions":["get"]}],"condition":"1 + 2 == 3"},
                {"id":"deny","effect":"deny","permissions":[{"resource":"/deny","actions":["get"]}],"condition":"a < 0"}
            ],
            "rolePolicies": [
                {"id":"role","effect":"grant","roles":["reader"],"principals":["user:alice"],"resources":["/role"],"condition":"flag"}
            ]
        }]
    }"#;

    let base: BTreeMap<String, serde_json::Value> = serde_json::from_value(json!({
        "a": 2.0, "b": 2.0, "s": "abc", "flag": true, "arr": ["x", "y"]
    }))
    .unwrap();
    let with_change = |k: &str, v: serde_json::Value| {
        let mut m = base.clone();
        m.insert(k.to_string(), v);
        m
    };

    let cases = vec![
        ("/arith", base.clone(), true),
        ("/arith", with_change("a", json!(0.0)), false),
        ("/regex", base.clone(), true),
        ("/regex", with_change("s", json!("zzz")), false),
        ("/ternary", base.clone(), true),
        ("/ternary", with_change("flag", json!(false)), false),
        ("/function", with_change("a", json!(3.0)), true),
        ("/function", with_change("a", json!(1.0)), false),
        ("/membership", base.clone(), true),
        ("/membership", with_change("a", json!(4.0)), false),
        ("/bitwise", base.clone(), true),
        ("/bitwise", with_change("a", json!(1.0)), false),
        ("/missing", BTreeMap::from([("missing".into(), json!(1.0))]), true),
        ("/missing", BTreeMap::new(), false),
        ("/type", base.clone(), false),
        ("/coalesce", base.clone(), false),
        ("/coalesce", with_change("missing", json!(null)), true),
        ("/coalesce", with_change("a", json!(3.0)), false),
        ("/elided", BTreeMap::new(), true),
        ("/deny", with_change("a", json!(-1.0)), false),
        ("/deny", base.clone(), false),
    ];

    for drop_tokens in [false, true] {
        let opts = EvaluatorOptions {
            drop_condition_tokens: drop_tokens,
            ..EvaluatorOptions::default()
        };
        let ps: PolicyStore = serde_json::from_str(fixture).unwrap();
        let eval = new_from_policy_store_with_options(ps, opts).unwrap();
        for (res, attrs, want) in &cases {
            let mut ctx = alice_ctx("svc", res, "get");
            ctx.attributes = attrs.clone();
            let d = eval.is_allowed(&ctx).await;
            assert_eq!(d.allowed, *want, "drop={drop_tokens} res={res}");
        }
        let mut role_ctx = alice_ctx("svc", "/role", "get");
        role_ctx.attributes = base.clone();
        assert_eq!(
            eval.get_all_granted_roles(&role_ctx).await.unwrap(),
            vec!["reader"]
        );
    }
}

#[tokio::test]
async fn principals_truth_table_and_regex_differential() {
    // 512-case principals + attributes + resource + action truth table across both rule orders
    let grant = Policy {
        id: "grant".into(),
        name: "grant".into(),
        effect: GRANT.into(),
        principals: vec![
            vec!["idd=corp:user:alice".into(), "group:devs".into()],
            vec!["role:reader".into()],
        ],
        permissions: vec![Permission {
            resource: "book".into(),
            actions: vec!["read".into()],
            ..Permission::default()
        }],
        condition: "amount < 100 && risk < 50 && Avg(Min(3,4),Max(2,8),Sqrt(4)) == 13 / 3".into(),
        ..Policy::default()
    };
    let mut deny = grant.clone();
    deny.id = "deny".into();
    deny.effect = DENY.into();
    deny.principals = vec![];
    deny.condition = "blocked".into();

    let mut svc = Service {
        name: "app".into(),
        policies: vec![grant, deny],
        role_policies: vec![
            make_role_policy("r1", GRANT, &["admin"], &["group:ops"]),
            make_role_policy("r2", GRANT, &["reader"], &["role:admin"]),
        ],
        ..Service::default()
    };

    for order in 0..2 {
        let eval = new_from_policy_store(PolicyStore {
            functions: vec![],
            services: vec![svc.clone()],
        })
        .unwrap();
        for mask in 0u32..512 {
            let bit = |i: u32| (mask & (1 << i)) != 0;
            let mut principals = Vec::new();
            if bit(0) {
                principals.push(Principal {
                    principal_type: PRINCIPAL_TYPE_USER.into(),
                    name: "alice".into(),
                    idd: if bit(3) { "corp".into() } else { "other".into() },
                });
            }
            if bit(1) {
                principals.push(Principal {
                    principal_type: PRINCIPAL_TYPE_GROUP.into(),
                    name: "devs".into(),
                    idd: String::new(),
                });
            }
            if bit(2) {
                principals.push(Principal {
                    principal_type: PRINCIPAL_TYPE_GROUP.into(),
                    name: "ops".into(),
                    idd: String::new(),
                });
            }
            let ctx = RequestContext {
                subject: Some(Subject {
                    principals,
                    ..Subject::default()
                }),
                service_name: "app".into(),
                resource: if bit(8) { "book".into() } else { "other".into() },
                action: if bit(7) { "read".into() } else { "write".into() },
                attributes: BTreeMap::from([
                    ("amount".into(), json!(if bit(4) { 1.0 } else { 1000.0 })),
                    ("risk".into(), json!(if bit(5) { 1.0 } else { 1000.0 })),
                    ("blocked".into(), json!(bit(6))),
                ]),
            };
            let want = (bit(0) && bit(1) && bit(3) || bit(2))
                && bit(4)
                && bit(5)
                && !bit(6)
                && bit(7)
                && bit(8);
            let d = eval.is_allowed(&ctx).await;
            assert_eq!(d.allowed, want, "order={order} mask={mask:#011b}");
            if mask % 16 == 0 {
                let diag = eval.diagnose(&ctx).await.unwrap();
                assert_eq!(diag.allowed, want);
            }
        }
        svc.policies.reverse();
        svc.role_policies.reverse();
    }

    // Regex differential across policy & role policy grant/deny
    let patterns = [
        "book/.*",
        "^book/.*",
        ".*book",
        ".*book$",
        "^book/.*$",
        ".*书籍$",
        "book/(one|two)$",
        ".*",
        "^.*$",
    ];
    let resources = [
        "book/one",
        "prefixbook/one",
        "booktail",
        "xbooktail",
        "xbook",
        "x书籍",
        "\nbook/one",
        "",
        "unrelated",
    ];
    for effect in [GRANT, DENY] {
        let mut policies = Vec::new();
        for (i, pat) in patterns.iter().enumerate() {
            policies.push(Policy {
                id: i.to_string(),
                effect: effect.into(),
                principals: vec![vec!["user:alice".into()]],
                permissions: vec![Permission {
                    resource_expression: (*pat).into(),
                    actions: vec![i.to_string()],
                    ..Permission::default()
                }],
                ..Policy::default()
            });
        }
        if effect == DENY {
            policies.push(Policy {
                id: "base".into(),
                effect: GRANT.into(),
                ..Policy::default()
            });
        }
        let eval = new_from_policy_store(PolicyStore {
            functions: vec![],
            services: vec![Service {
                name: "app".into(),
                policies,
                ..Service::default()
            }],
        })
        .unwrap();
        for (i, pat) in patterns.iter().enumerate() {
            let re = regex::Regex::new(pat).unwrap();
            for res in resources {
                let matched = re.is_match(res);
                let want = if effect == DENY { !matched } else { matched };
                let d = eval
                    .is_allowed(&alice_ctx("app", res, &i.to_string()))
                    .await;
                assert_eq!(d.allowed, want, "effect={effect} pat={pat} res={res:?}");
            }
        }
    }
}

#[tokio::test]
async fn condition_evaluation_and_invalid_conditions() {
    // Datetime, arrays, complex boolean conditions from evaluator_condition_test.go
    let eval = eval_from_json(
        r#"{
        "services": [{
            "name": "crm",
            "policies": [
                {"id":"dt1","effect":"grant","permissions":[{"resource":"/dt1","actions":["get"]}],"condition":"a=='2017-01-02T00:00:00-00:00'"},
                {"id":"dt2","effect":"grant","permissions":[{"resource":"/dt2","actions":["get"]}],"condition":"a > '2017-01-02T00:00:00-00:00' && a < '2030-01-01'"},
                {"id":"arr1","effect":"grant","permissions":[{"resource":"/arr1","actions":["get"]}],"condition":"'2017-01-02T00:00:00-00:00' in a"},
                {"id":"c1","effect":"grant","permissions":[{"resource":"/c1","actions":["get"]}],"condition":"IsSubSet((1,3),a) && (b==c || d==3) && IsSubSet(e, ('s1','s2','s3'))"},
                {"id":"invalid","effect":"grant","permissions":[{"resource":"/invalid","actions":["get"]}],"condition":"1 +"}
            ]
        }]
    }"#,
    );

    let mut ctx = req_ctx("crm", None, "/dt1", "get");
    ctx.attributes.insert("a".into(), json!(1483315200));
    assert!(eval.is_allowed(&ctx).await.allowed);

    ctx.resource = "/dt2".into();
    ctx.attributes.insert("a".into(), json!(1500000000));
    assert!(eval.is_allowed(&ctx).await.allowed);

    ctx.resource = "/arr1".into();
    ctx.attributes
        .insert("a".into(), json!([1483315200.0, 1514851200.0]));
    assert!(eval.is_allowed(&ctx).await.allowed);

    ctx.resource = "/c1".into();
    ctx.attributes = serde_json::from_value(json!({
        "a": [1.0, 2.0, 3.0, 4.0],
        "b": "s1",
        "c": "s2",
        "d": 3,
        "e": ["s1", "s2"]
    }))
    .unwrap();
    assert!(eval.is_allowed(&ctx).await.allowed);

    // Invalid condition fails evaluation with EvalEngineError
    let inv = eval.is_allowed(&req_ctx("crm", None, "/invalid", "get")).await;
    assert!(!inv.allowed);
    assert_eq!(inv.reason, Reason::ErrorInEvaluation);
    assert_eq!(inv.error.unwrap().code(), ErrorCode::EvalEngineError);
}
