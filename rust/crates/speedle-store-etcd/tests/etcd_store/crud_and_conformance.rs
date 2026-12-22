use crate::common::{
    assert_err_code, make_function, make_policy, make_role_policy, make_service, IsolatedEtcd,
};
use speedle_api::{
    pms::{
        Function, FunctionManager, Permission, Policy, PolicyAndRolePolicyCount, PolicyManager,
        PolicyStore, RolePolicy, RolePolicyManager, Service, ServiceManager, StoreManager, DENY,
        GRANT, TYPE_APPLICATION,
    },
    ErrorCode,
};
use std::collections::{BTreeMap, HashSet};

#[tokio::test]
async fn conformance_services_and_counts() {
    let iso = IsolatedEtcd::new("conf_svc").await;
    let s = iso.store();
    assert_eq!(s.store_type(), "etcd");

    for name in ["app1", "app2"] {
        s.create_service(&Service {
            name: name.into(),
            service_type: TYPE_APPLICATION.into(),
            policies: vec![Policy {
                name: "p".into(),
                effect: GRANT.into(),
                ..Default::default()
            }],
            role_policies: vec![RolePolicy {
                name: "rp".into(),
                effect: GRANT.into(),
                roles: vec!["r".into()],
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    }

    assert_err_code(
        s.create_service(&make_service("app1")).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service",
    );
    assert_err_code(
        s.create_service(&make_service("bad/name")).await,
        ErrorCode::InvalidRequest,
        "slash in service name",
    );
    assert_err_code(
        s.create_service(&make_service("")).await,
        ErrorCode::InvalidRequest,
        "empty service name",
    );

    let svc = s.get_service("app1").await.unwrap();
    assert_eq!(svc.name, "app1");
    assert_eq!(svc.policies.len(), 1);
    assert!(!svc.policies[0].id.is_empty());
    assert_eq!(svc.role_policies.len(), 1);
    assert!(!svc.role_policies[0].id.is_empty());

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

    let counts = s.get_policy_and_role_policy_counts().await.unwrap();
    assert_eq!(
        counts.get("app2"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 1,
            role_policy_count: 1,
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
    iso.cleanup().await;
}

#[tokio::test]
async fn write_read_large_service_and_policy_store_txns() {
    let iso = IsolatedEtcd::new("large_ps").await;
    let s = iso.store();

    // TestWriteReadPolicyStore port: 10 services
    let mut ps = PolicyStore::default();
    for i in 0..10 {
        ps.services.push(make_service(&format!("app{i}")));
    }
    s.write_policy_store(&ps).await.unwrap();
    let read_ps = s.read_policy_store().await.unwrap();
    assert_eq!(read_ps.services.len(), 10);

    // TestWriteReadDeleteService port: 1000 policies + 1000 role policies (exercises grouped() 32-way Txn)
    let mut app = make_service("service1");
    for i in 0..1000 {
        app.role_policies.push(RolePolicy {
            name: format!("rp{i}"),
            effect: GRANT.into(),
            roles: vec![format!("role{i}")],
            principals: vec!["user:Alice".into()],
            ..Default::default()
        });
        app.policies.push(Policy {
            name: format!("policy{i}"),
            effect: GRANT.into(),
            permissions: vec![Permission {
                resource: "/node1".into(),
                actions: vec!["get".into(), "create".into(), "delete".into()],
                ..Default::default()
            }],
            principals: vec![vec!["user:Alice".into()]],
            ..Default::default()
        });
    }
    s.create_service(&app).await.unwrap();
    let fetched = s.get_service("service1").await.unwrap();
    assert_eq!(fetched.name, "service1");
    assert_eq!(fetched.service_type, TYPE_APPLICATION);
    assert_eq!(fetched.role_policies.len(), 1000);
    assert_eq!(fetched.policies.len(), 1000);

    s.delete_service("service1").await.unwrap();
    assert_err_code(
        s.get_service("service1").await,
        ErrorCode::EntityNotFound,
        "deleted large service",
    );
    assert_err_code(
        s.delete_service("nonexist-service").await,
        ErrorCode::EntityNotFound,
        "delete nonexist-service",
    );

    iso.cleanup().await;
}

#[tokio::test]
async fn policy_and_role_policy_crud_id_preservation_and_filters() {
    let iso = IsolatedEtcd::new("rules_crud").await;
    let s = iso.store();

    s.create_service(&make_service("app")).await.unwrap();
    s.create_service(&make_service("other")).await.unwrap();

    // Caller-supplied ID preservation + EntityAlreadyExists on collision (etcd-specific parity!)
    let custom = Policy {
        id: "caller-id-1".into(),
        ..make_policy("custom")
    };
    let created_custom = s.create_policy("app", &custom).await.unwrap();
    assert_eq!(created_custom.id, "caller-id-1");
    assert_err_code(
        s.create_policy("app", &custom).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate caller-supplied policy ID",
    );
    assert_err_code(
        s.create_policy(
            "app",
            &Policy {
                id: "bad/id".into(),
                ..make_policy("bad")
            },
        )
        .await,
        ErrorCode::InvalidRequest,
        "slash in policy ID",
    );
    s.delete_policy("app", "caller-id-1").await.unwrap();

    // Same ID preservation + collision check for RolePolicy
    let custom_rp = RolePolicy {
        id: "caller-rp-1".into(),
        ..make_role_policy("custom-rp", "admin")
    };
    let created_rp = s.create_role_policy("app", &custom_rp).await.unwrap();
    assert_eq!(created_rp.id, "caller-rp-1");
    assert_err_code(
        s.create_role_policy("app", &custom_rp).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate caller-supplied role policy ID",
    );
    s.delete_role_policy("app", "caller-rp-1").await.unwrap();

    // Conformance policies & filters
    let mut ids = BTreeMap::new();
    for name in ["alpha", "beta", "gamma"] {
        let c = s.create_policy("app", &make_policy(name)).await.unwrap();
        assert!(!c.id.is_empty());
        assert_eq!(c.name, name);
        ids.insert(name, c.id);
    }
    s.create_policy("other", &make_policy("delta"))
        .await
        .unwrap();

    assert_err_code(
        s.create_policy("missing", &make_policy("x")).await,
        ErrorCode::EntityNotFound,
        "policy in missing service",
    );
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

    let got = s.get_policy("app", &ids["beta"]).await.unwrap();
    assert_eq!(got.name, "beta");
    assert_eq!(got.permissions[0].resource, "/node1");

    for (filter, want) in [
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
    ] {
        let list = s.list_all_policies("app", filter).await.unwrap();
        assert_eq!(list.len(), want, "policy filter {filter:?}");
    }
    assert_err_code(
        s.list_all_policies("missing", "").await,
        ErrorCode::EntityNotFound,
        "list policies on missing service",
    );

    assert_eq!(s.get_policy_count("app").await.unwrap(), 3);
    assert_eq!(s.get_policy_count("").await.unwrap(), 4);

    s.delete_policy("app", &ids["alpha"]).await.unwrap();
    assert_err_code(
        s.delete_policy("app", &ids["alpha"]).await,
        ErrorCode::EntityNotFound,
        "delete already deleted policy",
    );
    assert_err_code(
        s.delete_policy("missing", &ids["beta"]).await,
        ErrorCode::EntityNotFound,
        "delete policy of missing service",
    );
    s.delete_policies("app").await.unwrap();
    assert_eq!(s.get_policy_count("app").await.unwrap(), 0);
    assert_err_code(
        s.delete_policies("missing").await,
        ErrorCode::EntityNotFound,
        "delete policies of missing service",
    );

    // RolePolicy conformance
    let mut rp_ids = BTreeMap::new();
    for name in ["alpha", "beta"] {
        let c = s
            .create_role_policy("app", &make_role_policy(name, "admin"))
            .await
            .unwrap();
        rp_ids.insert(name, c.id);
    }
    assert_err_code(
        s.create_role_policy("missing", &make_role_policy("x", "admin"))
            .await,
        ErrorCode::EntityNotFound,
        "role policy in missing service",
    );
    let got_rp = s.get_role_policy("app", &rp_ids["alpha"]).await.unwrap();
    assert_eq!(got_rp.name, "alpha");
    assert_err_code(
        s.get_role_policy("app", "nope").await,
        ErrorCode::EntityNotFound,
        "missing role policy",
    );
    for (filter, want) in [("", 2), ("name eq alpha", 1), ("name sw b", 1)] {
        let list = s.list_all_role_policies("app", filter).await.unwrap();
        assert_eq!(list.len(), want, "role policy filter {filter:?}");
    }
    assert_eq!(s.get_role_policy_count("app").await.unwrap(), 2);
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 2);

    s.delete_role_policy("app", &rp_ids["alpha"]).await.unwrap();
    assert_err_code(
        s.delete_role_policy("app", &rp_ids["alpha"]).await,
        ErrorCode::EntityNotFound,
        "delete already deleted role policy",
    );
    assert_err_code(
        s.delete_role_policy("missing", &rp_ids["beta"]).await,
        ErrorCode::EntityNotFound,
        "delete role policy of missing service",
    );
    s.delete_role_policies("app").await.unwrap();
    assert_eq!(s.get_role_policy_count("app").await.unwrap(), 0);

    iso.cleanup().await;
}

#[tokio::test]
async fn test_get_policy_and_role_policy_by_name_ported() {
    let iso = IsolatedEtcd::new("by_name").await;
    let s = iso.store();

    // Port of TestEtcdStore_GetPolicyByName
    let mut svc = make_service("svc_pol");
    let num_pol = 10;
    for i in 0..num_pol {
        svc.policies.push(make_policy(&format!("policy{i}")));
    }
    svc.policies.push(make_policy(""));
    svc.policies.push(make_policy("policy0"));
    s.create_service(&svc).await.unwrap();

    for (filter, want) in [
        ("name eq policy0", 2),
        ("name co policy0", 2),
        ("name sw policy0", 2),
        ("name gt policy0", num_pol - 1),
        ("name ge policy0", num_pol + 1),
        ("name lt policy0", 1),
        ("name le policy0", 3),
        ("name le ''", 1),
        ("name pr", num_pol + 1),
    ] {
        let res = s.list_all_policies("svc_pol", filter).await.unwrap();
        assert_eq!(res.len(), want, "policy filter {filter:?}");
    }

    // Port of TestEtcdStore_GetRolePolicyByName (with 1000 role policies)
    let mut svc_rp = make_service("svc_rp");
    let num_rp = 1000;
    for i in 0..num_rp {
        svc_rp
            .role_policies
            .push(make_role_policy(&format!("rp{i}"), &format!("role{i}")));
    }
    svc_rp
        .role_policies
        .push(make_role_policy("", &format!("role{num_rp}")));
    svc_rp
        .role_policies
        .push(make_role_policy("rp0", &format!("role{num_rp}")));
    s.create_service(&svc_rp).await.unwrap();

    for (filter, want) in [
        ("name eq rp0", 2),
        ("name co rp0", 2),
        ("name sw rp0", 2),
        ("name gt rp0", num_rp - 1),
        ("name ge rp0", num_rp + 1),
        ("name lt rp0", 1),
        ("name le rp0", 3),
        ("name le ''", 1),
        ("name pr", num_rp + 1),
    ] {
        let res = s.list_all_role_policies("svc_rp", filter).await.unwrap();
        assert_eq!(res.len(), want, "role policy filter {filter:?}");
    }

    iso.cleanup().await;
}

#[tokio::test]
async fn test_check_items_count_and_functions_and_write_policy_store() {
    let iso = IsolatedEtcd::new("counts_fns").await;
    let s = iso.store();

    // Port of TestCheckItemsCount
    s.create_service(&make_service("service1")).await.unwrap();
    assert_eq!(s.get_service_count().await.unwrap(), 1);
    for p in ["p01", "p02", "p03"] {
        s.create_policy("service1", &make_policy(p)).await.unwrap();
    }
    assert_eq!(s.get_policy_count("service1").await.unwrap(), 3);
    for rp in ["rp01", "rp02"] {
        s.create_role_policy("service1", &make_role_policy(rp, "role1"))
            .await
            .unwrap();
    }
    assert_eq!(s.get_role_policy_count("service1").await.unwrap(), 2);

    s.create_service(&make_service("service2")).await.unwrap();
    assert_eq!(s.get_service_count().await.unwrap(), 2);
    for p in ["p01", "p02", "p03"] {
        s.create_policy("service2", &make_policy(p)).await.unwrap();
    }
    assert_eq!(s.get_policy_count("service2").await.unwrap(), 3);
    assert_eq!(s.get_policy_count("").await.unwrap(), 6);
    for rp in ["rp01", "rp02"] {
        s.create_role_policy("service2", &make_role_policy(rp, "role2"))
            .await
            .unwrap();
    }
    assert_eq!(s.get_role_policy_count("service2").await.unwrap(), 2);
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 4);

    // Functions conformance
    for name in ["f1", "f2"] {
        let created = s
            .create_function(&make_function(name, &format!("https://f/{name}")))
            .await
            .unwrap();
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
            ..Default::default()
        })
        .await,
        ErrorCode::InvalidRequest,
        "function without URL",
    );
    for bad in [
        Function {
            name: "bad-param".into(),
            func_url: "https://f/bad".into(),
            params: vec!["numeric".into(), "integer".into()],
            ..Default::default()
        },
        Function {
            name: "bad-result".into(),
            func_url: "https://f/bad".into(),
            result: "object".into(),
            ..Default::default()
        },
        Function {
            name: "nested-list".into(),
            func_url: "https://f/bad".into(),
            result: "string[][]".into(),
            ..Default::default()
        },
    ] {
        assert_err_code(
            s.create_function(&bad).await,
            ErrorCode::InvalidRequest,
            &format!("invalid function {}", bad.name),
        );
    }

    let got_f2 = s.get_function("f2").await.unwrap();
    assert_eq!(got_f2.func_url, "https://f/f2");
    assert!(got_f2.result_cachable);
    assert_eq!(got_f2.result_ttl, 5);
    assert_eq!(got_f2.params, vec!["numeric", "string[]"]);
    assert_eq!(got_f2.result, "bool");
    assert_err_code(
        s.get_function("nope").await,
        ErrorCode::EntityNotFound,
        "missing function",
    );
    assert_eq!(s.list_all_functions("").await.unwrap().len(), 2);
    assert_eq!(s.list_all_functions("name eq f1").await.unwrap().len(), 1);
    assert_eq!(s.get_function_count().await.unwrap(), 2);

    s.delete_function("f1").await.unwrap();
    assert_err_code(
        s.delete_function("f1").await,
        ErrorCode::EntityNotFound,
        "delete missing function",
    );
    s.delete_functions().await.unwrap();
    assert_eq!(s.get_function_count().await.unwrap(), 0);

    // WritePolicyStore transactional behavior:
    // - replaces services, creates supplied functions, preserves unmentioned existing functions!
    s.create_function(&make_function("existing_fn", "https://f/existing"))
        .await
        .unwrap();
    let replacement = PolicyStore {
        services: vec![Service {
            name: "app".into(),
            service_type: TYPE_APPLICATION.into(),
            policies: vec![Policy {
                id: "p1".into(),
                name: "p1".into(),
                effect: DENY.into(),
                ..Default::default()
            }],
            role_policies: vec![RolePolicy {
                id: "rp1".into(),
                name: "rp1".into(),
                effect: GRANT.into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        functions: vec![Function {
            name: "new_fn".into(),
            func_url: "https://f/new".into(),
            params: vec!["bool".into()],
            result: "string[]".into(),
            ..Default::default()
        }],
    };
    s.write_policy_store(&replacement).await.unwrap();
    let out = s.read_policy_store().await.unwrap();
    assert_eq!(out.services.len(), 1);
    assert_eq!(out.services[0].name, "app");
    assert_eq!(out.services[0].policies[0].id, "p1");
    assert_eq!(out.services[0].role_policies[0].id, "rp1");
    let fn_names: HashSet<String> = out.functions.into_iter().map(|f| f.name).collect();
    assert_eq!(
        fn_names,
        HashSet::from(["existing_fn".to_string(), "new_fn".to_string()])
    );

    // Duplicate service in WritePolicyStore -> EntityAlreadyExists
    assert_err_code(
        s.write_policy_store(&PolicyStore {
            services: vec![make_service("dup"), make_service("dup")],
            functions: vec![],
        })
        .await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service in write_policy_store",
    );
    // Duplicate policy ID inside service -> EntityAlreadyExists
    assert_err_code(
        s.create_service(&Service {
            name: "dup-pol-svc".into(),
            policies: vec![
                Policy {
                    id: "same".into(),
                    ..make_policy("a")
                },
                Policy {
                    id: "same".into(),
                    ..make_policy("b")
                },
            ],
            ..Default::default()
        })
        .await,
        ErrorCode::EntityAlreadyExists,
        "duplicate policy id within service",
    );
    // Duplicate function within WritePolicyStore -> EntityAlreadyExists
    assert_err_code(
        s.write_policy_store(&PolicyStore {
            services: vec![],
            functions: vec![
                make_function("dup_fn", "https://f/1"),
                make_function("dup_fn", "https://f/2"),
            ],
        })
        .await,
        ErrorCode::EntityAlreadyExists,
        "duplicate function in write_policy_store",
    );
    // Function already existing in etcd supplied in WritePolicyStore -> EntityAlreadyExists
    assert_err_code(
        s.write_policy_store(&PolicyStore {
            services: vec![],
            functions: vec![make_function("existing_fn", "https://f/other")],
        })
        .await,
        ErrorCode::EntityAlreadyExists,
        "existing function collision in write_policy_store",
    );
    // Invalid function declaration in WritePolicyStore -> InvalidRequest
    assert_err_code(
        s.write_policy_store(&PolicyStore {
            services: vec![],
            functions: vec![Function {
                name: "bad".into(),
                func_url: "https://f".into(),
                result: "number".into(),
                ..Default::default()
            }],
        })
        .await,
        ErrorCode::InvalidRequest,
        "invalid function in write_policy_store",
    );

    // Corrupt JSON in etcd triggers SerializationError
    let mut raw = iso.raw_client().await;
    raw.put(format!("{}functions/corrupt_fn", iso.prefix), b"{not-json", None)
        .await
        .unwrap();
    assert_err_code(
        s.get_function("corrupt_fn").await,
        ErrorCode::SerializationError,
        "corrupt function JSON",
    );

    iso.cleanup().await;
}
