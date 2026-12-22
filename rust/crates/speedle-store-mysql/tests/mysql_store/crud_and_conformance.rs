use crate::common::{
    assert_err_code, make_function, make_policy, make_role_policy, make_service,
    sample_rich_store, IsolatedDb,
};
use speedle_api::{
    pms::{
        Function, FunctionManager, Policy, PolicyAndRolePolicyCount, PolicyManager, PolicyStore,
        PolicyStoreManager, RolePolicy, RolePolicyManager, Service, ServiceManager, StoreManager,
        DENY, GRANT, TYPE_APPLICATION,
    },
    ErrorCode,
};
use std::collections::BTreeMap;

#[tokio::test]
async fn store_capabilities_and_conformance_services() {
    let db = IsolatedDb::new("conf_svc").await;
    let s = db.open_store().await;

    assert_eq!(s.store_type(), "mysql");
    assert!(s.require_watch());
    assert!(s.as_health_checker().is_some());
    assert!(s.as_discover_manager().is_none());
    assert!(s.as_gate_provider().is_none());

    for name in ["app1", "app2"] {
        s.create_service(&Service {
            name: name.into(),
            service_type: TYPE_APPLICATION.into(),
            policies: vec![Policy {
                id: "supplied-p".into(),
                name: "p".into(),
                effect: GRANT.into(),
                ..Policy::default()
            }],
            role_policies: vec![RolePolicy {
                id: "supplied-rp".into(),
                name: "rp".into(),
                effect: GRANT.into(),
                roles: vec!["r".into()],
                ..RolePolicy::default()
            }],
            metadata: BTreeMap::new(),
        })
        .await
        .expect("create_service");
    }

    assert_err_code(
        s.create_service(&make_service("app1")).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service",
    );

    let svc = s.get_service("app1").await.expect("get_service");
    assert_eq!(svc.name, "app1");
    assert_eq!(svc.policies.len(), 1);
    // CreateService must generate fresh SUIDs and overwrite caller-supplied IDs.
    assert!(!svc.policies[0].id.is_empty());
    assert_ne!(svc.policies[0].id, "supplied-p");
    assert!(!svc.role_policies[0].id.is_empty());
    assert_ne!(svc.role_policies[0].id, "supplied-rp");

    assert_err_code(
        s.get_service("missing").await,
        ErrorCode::EntityNotFound,
        "missing service",
    );

    let services = s.list_all_services().await.unwrap();
    let mut names = s.get_service_names().await.unwrap();
    names.sort();
    let count = s.get_service_count().await.unwrap();
    assert_eq!(services.len(), 2);
    assert_eq!(count, 2);
    assert_eq!(names, vec!["app1", "app2"]);

    // Add a third service with 2 policies and 0 role policies to verify per-service count map
    s.create_service(&make_service("app3")).await.unwrap();
    s.create_policy("app3", &make_policy("p1")).await.unwrap();
    s.create_policy("app3", &make_policy("p2")).await.unwrap();

    let counts = s.get_policy_and_role_policy_counts().await.unwrap();
    assert_eq!(
        counts.get("app2"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 1,
            role_policy_count: 1
        })
    );
    assert_eq!(
        counts.get("app3"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 2,
            role_policy_count: 0
        })
    );

    s.delete_service("app1").await.unwrap();
    assert_err_code(
        s.delete_service("app1").await,
        ErrorCode::EntityNotFound,
        "delete missing service",
    );
    s.delete_services().await.unwrap();
    assert_eq!(s.get_service_count().await.unwrap(), 0);
    assert_eq!(s.get_policy_count("").await.unwrap(), 0);
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 0);

    s.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn conformance_policies_and_filters() {
    let db = IsolatedDb::new("conf_pol").await;
    let s = db.open_store().await;

    s.create_service(&make_service("app")).await.unwrap();
    s.create_service(&make_service("other")).await.unwrap();

    let mut ids = BTreeMap::new();
    for name in ["alpha", "beta", "gamma"] {
        let mut p = make_policy(name);
        p.id = format!("caller-{name}");
        let created = s.create_policy("app", &p).await.unwrap();
        assert!(!created.id.is_empty());
        assert_ne!(created.id, p.id, "CreatePolicy must overwrite ID with SUID");
        assert_eq!(created.name, name);
        ids.insert(name, created.id);
    }
    s.create_policy("other", &make_policy("delta"))
        .await
        .unwrap();
    assert_err_code(
        s.create_policy("missing", &make_policy("x")).await,
        ErrorCode::EntityNotFound,
        "policy in missing service",
    );

    let got = s.get_policy("app", &ids["beta"]).await.unwrap();
    assert_eq!(got.name, "beta");
    assert_eq!(got.permissions[0].resource, "r");

    assert_err_code(
        s.get_policy("app", "nope").await,
        ErrorCode::EntityNotFound,
        "missing policy",
    );
    assert_err_code(
        s.get_policy("missing", &ids["beta"]).await,
        ErrorCode::EntityNotFound,
        "policy of missing service",
    );

    let filter_cases = [
        ("", 3),
        ("name eq beta", 1),
        ("name co mm", 1),
        ("name sw al", 1),
        ("name pr", 3),
        ("name gt beta", 1),
        ("name ge beta", 2),
        ("name lt beta", 1),
        ("name le beta", 2),
        ("name xx beta", 3),
        ("id eq 1", 3),
        ("name", 3),
    ];
    for (filter, want) in filter_cases {
        let policies = s.list_all_policies("app", filter).await.unwrap();
        assert_eq!(policies.len(), want, "filter {filter:?}");
    }
    assert_err_code(
        s.list_all_policies("missing", "").await,
        ErrorCode::EntityNotFound,
        "list policies of missing service",
    );

    assert_eq!(s.get_policy_count("app").await.unwrap(), 3);
    assert_eq!(s.get_policy_count("").await.unwrap(), 4);

    s.delete_policy("app", &ids["alpha"]).await.unwrap();
    assert_err_code(
        s.delete_policy("app", &ids["alpha"]).await,
        ErrorCode::EntityNotFound,
        "delete deleted policy",
    );
    assert_err_code(
        s.delete_policy("missing", &ids["beta"]).await,
        ErrorCode::EntityNotFound,
        "delete policy of missing service",
    );
    assert_err_code(
        s.delete_policies("missing").await,
        ErrorCode::EntityNotFound,
        "delete policies of missing service",
    );
    s.delete_policies("app").await.unwrap();
    assert_eq!(s.get_policy_count("app").await.unwrap(), 0);
    assert_eq!(s.get_policy_count("").await.unwrap(), 1);

    s.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn conformance_role_policies_and_functions() {
    let db = IsolatedDb::new("conf_rp_fn").await;
    let s = db.open_store().await;

    s.create_service(&make_service("app")).await.unwrap();
    let mut ids = BTreeMap::new();
    for name in ["alpha", "beta"] {
        let mut rp = make_role_policy(name, "admin");
        rp.id = format!("caller-{name}");
        let created = s.create_role_policy("app", &rp).await.unwrap();
        assert!(!created.id.is_empty());
        assert_ne!(
            created.id, rp.id,
            "CreateRolePolicy must overwrite ID with SUID"
        );
        ids.insert(name, created.id);
    }
    assert_err_code(
        s.create_role_policy("missing", &make_role_policy("x", "r"))
            .await,
        ErrorCode::EntityNotFound,
        "role policy in missing service",
    );

    let got = s.get_role_policy("app", &ids["alpha"]).await.unwrap();
    assert_eq!(got.name, "alpha");
    assert_eq!(got.roles, vec!["admin"]);
    assert_err_code(
        s.get_role_policy("app", "nope").await,
        ErrorCode::EntityNotFound,
        "missing role policy",
    );
    assert_err_code(
        s.get_role_policy("missing", &ids["alpha"]).await,
        ErrorCode::EntityNotFound,
        "role policy of missing service",
    );

    for (filter, want) in [
        ("", 2),
        ("name eq alpha", 1),
        ("name sw b", 1),
        ("name co ph", 1),
        ("name ge alpha", 2),
        ("name lt beta", 1),
    ] {
        let rps = s.list_all_role_policies("app", filter).await.unwrap();
        assert_eq!(rps.len(), want, "role policy filter {filter:?}");
    }
    assert_eq!(s.get_role_policy_count("app").await.unwrap(), 2);
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 2);

    s.delete_role_policy("app", &ids["alpha"]).await.unwrap();
    assert_err_code(
        s.delete_role_policy("app", &ids["alpha"]).await,
        ErrorCode::EntityNotFound,
        "delete deleted role policy",
    );
    assert_err_code(
        s.delete_role_policy("missing", &ids["beta"]).await,
        ErrorCode::EntityNotFound,
        "delete role policy of missing service",
    );
    assert_err_code(
        s.delete_role_policies("missing").await,
        ErrorCode::EntityNotFound,
        "delete role policies of missing service",
    );
    s.delete_role_policies("app").await.unwrap();
    assert_eq!(s.get_role_policy_count("app").await.unwrap(), 0);

    // Functions CRUD & validation
    for name in ["f1", "f2"] {
        let f = Function {
            name: name.into(),
            func_url: format!("https://f/{name}"),
            result_cachable: true,
            result_ttl: 5,
            params: vec!["numeric".into(), "string[]".into()],
            result: "bool".into(),
            ..Function::default()
        };
        let created = s.create_function(&f).await.unwrap();
        assert_eq!(created.name, name);
    }
    assert_err_code(
        s.create_function(&make_function("f1", "https://f/1")).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate function",
    );
    assert_err_code(
        s.create_function(&Function {
            name: "nourl".into(),
            ..Function::default()
        })
        .await,
        ErrorCode::InvalidRequest,
        "function without URL",
    );
    for invalid in [
        Function {
            name: "bad-param".into(),
            func_url: "https://f/bad".into(),
            params: vec!["numeric".into(), "integer".into()],
            ..Function::default()
        },
        Function {
            name: "bad-result".into(),
            func_url: "https://f/bad".into(),
            result: "object".into(),
            ..Function::default()
        },
        Function {
            name: "nested-list".into(),
            func_url: "https://f/bad".into(),
            result: "string[][]".into(),
            ..Function::default()
        },
    ] {
        assert_err_code(
            s.create_function(&invalid).await,
            ErrorCode::InvalidRequest,
            "invalid function type declaration",
        );
    }

    let f2 = s.get_function("f2").await.unwrap();
    assert_eq!(f2.func_url, "https://f/f2");
    assert!(f2.result_cachable);
    assert_eq!(f2.result_ttl, 5);
    assert_eq!(f2.params, vec!["numeric", "string[]"]);
    assert_eq!(f2.result, "bool");
    assert_err_code(
        s.get_function("nope").await,
        ErrorCode::EntityNotFound,
        "missing function",
    );

    for (filter, want) in [("", 2), ("name eq f1", 1), ("name gt f1", 1)] {
        assert_eq!(s.list_all_functions(filter).await.unwrap().len(), want);
    }
    assert_eq!(s.get_function_count().await.unwrap(), 2);
    s.delete_function("f1").await.unwrap();
    assert_err_code(
        s.delete_function("f1").await,
        ErrorCode::EntityNotFound,
        "delete deleted function",
    );
    s.delete_functions().await.unwrap();
    assert_eq!(s.get_function_count().await.unwrap(), 0);

    s.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn round_trip_identity_keys_and_write_policy_store_id_preservation() {
    let db = IsolatedDb::new("roundtrip").await;
    let s = db.open_store().await;

    let input = sample_rich_store();
    s.write_policy_store(&input).await.unwrap();
    let got = s.read_policy_store().await.unwrap();
    assert_eq!(input, got);

    // WritePolicyStore preserves non-empty IDs and generates SUIDs for empty IDs.
    let mixed = PolicyStore {
        services: vec![Service {
            name: "app".into(),
            service_type: TYPE_APPLICATION.into(),
            policies: vec![
                Policy {
                    id: "kept-id".into(),
                    name: "p1".into(),
                    effect: DENY.into(),
                    ..Policy::default()
                },
                Policy {
                    id: String::new(),
                    name: "p2".into(),
                    effect: GRANT.into(),
                    ..Policy::default()
                },
            ],
            role_policies: vec![
                RolePolicy {
                    id: "kept-rp-id".into(),
                    name: "rp1".into(),
                    effect: GRANT.into(),
                    ..RolePolicy::default()
                },
                RolePolicy {
                    id: String::new(),
                    name: "rp2".into(),
                    effect: DENY.into(),
                    ..RolePolicy::default()
                },
            ],
            metadata: BTreeMap::new(),
        }],
        functions: vec![Function {
            name: "fn1".into(),
            func_url: "https://f".into(),
            params: vec!["bool".into()],
            result: "string[]".into(),
            ..Function::default()
        }],
    };
    s.write_policy_store(&mixed).await.unwrap();
    let out = s.read_policy_store().await.unwrap();
    assert_eq!(out.services.len(), 1);
    let policies = &out.services[0].policies;
    assert_eq!(policies.len(), 2);
    assert!(policies.iter().any(|p| p.id == "kept-id"));
    assert!(policies.iter().all(|p| !p.id.is_empty()));
    let rps = &out.services[0].role_policies;
    assert_eq!(rps.len(), 2);
    assert!(rps.iter().any(|rp| rp.id == "kept-rp-id"));
    assert!(rps.iter().all(|rp| !rp.id.is_empty()));

    // Restore rich store and verify case-sensitive + trailing-space identity and cascade delete.
    s.write_policy_store(&input).await.unwrap();
    for name in ["App", "app", "app "] {
        s.create_service(&make_service(name)).await.unwrap();
    }
    for name in ["App", "app", "app "] {
        let svc = s.get_service(name).await.unwrap();
        assert_eq!(svc.name, name);
    }

    // Key validation: empty and >255 Unicode chars rejected, 255 Unicode chars accepted.
    let valid_255 = "界".repeat(255);
    let too_long_256 = "界".repeat(256);
    s.create_service(&make_service(&valid_255)).await.unwrap();
    assert_eq!(s.get_service(&valid_255).await.unwrap().name, valid_255);
    for bad_key in ["", too_long_256.as_str()] {
        assert_err_code(
            s.create_service(&make_service(bad_key)).await,
            ErrorCode::InvalidRequest,
            "invalid service key",
        );
        assert_err_code(
            s.get_service(bad_key).await,
            ErrorCode::InvalidRequest,
            "get invalid service key",
        );
        assert_err_code(
            s.create_function(&make_function(bad_key, "https://f")).await,
            ErrorCode::InvalidRequest,
            "invalid function key",
        );
    }

    // Overlong effect column triggers MySQL 1406 -> InvalidRequest
    let mut long_effect = make_policy("too-long-effect");
    long_effect.effect = "x".repeat(64);
    assert_err_code(
        s.create_policy("App", &long_effect).await,
        ErrorCode::InvalidRequest,
        "overlong effect column (1406)",
    );

    // Cascade delete removes child policies & role policies
    s.delete_service(&input.services[0].name).await.unwrap();
    assert_eq!(s.get_policy_count("").await.unwrap(), 0);
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 0);

    // Invalid function declaration in WritePolicyStore fails with InvalidRequest
    assert_err_code(
        s.write_policy_store(&PolicyStore {
            services: vec![],
            functions: vec![Function {
                name: "f".into(),
                func_url: "https://f".into(),
                result: "number".into(),
                ..Function::default()
            }],
        })
        .await,
        ErrorCode::InvalidRequest,
        "invalid function in write_policy_store",
    );

    s.close().await.unwrap();
    db.cleanup().await;
}
