use serde_json::{json, Value};
use speedle_api::{
    pms::{
        Function, FunctionManager, Permission, Policy, PolicyAndRolePolicyCount, PolicyManager,
        PolicyStore, RolePolicy, RolePolicyManager, Service, ServiceManager, StoreManager, DENY,
        GLOBAL_SERVICE, GRANT, TYPE_APPLICATION, TYPE_K8S_CLUSTER,
    },
    ErrorCode,
};
use speedle_runtime::{
    cfg::StoreConfig,
    pmsimpl::SystemLimitation,
    store_registry::{StoreBuilder, StoreRegistry},
};
use speedle_store_file::{
    check_json, check_spdl, read_file_policy_store, read_spdl_store, register_file_store,
    FileStore, FileStoreBuilder, DEFAULT_FILE_LOCATION, FILE_LOCATION_FLAG_NAME,
    FILE_LOCATION_KEY, STORE_TYPE,
};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::PathBuf,
};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn want_code<T: std::fmt::Debug>(res: speedle_api::Result<T>, expected: ErrorCode, ctx: &str) {
    let err = res.expect_err(&format!("{ctx}: expected error {expected:?}"));
    assert_eq!(
        err.code(),
        expected,
        "{ctx}: got error {err:?}, expected {expected:?}"
    );
}

fn policy_named(name: &str) -> Policy {
    Policy {
        name: name.to_string(),
        effect: GRANT.to_string(),
        principals: vec![vec!["user:alice".to_string()]],
        permissions: vec![Permission {
            resource: "/node1".to_string(),
            actions: vec!["get".into(), "create".into(), "delete".into()],
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn role_policy_named(name: &str) -> RolePolicy {
    RolePolicy {
        name: name.to_string(),
        effect: GRANT.to_string(),
        roles: vec!["admin".to_string()],
        principals: vec!["user:alice".to_string()],
        ..Default::default()
    }
}

fn temp_store() -> (TempDir, FileStore) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("policies.json");
    let store = FileStore::open(&path).unwrap();
    (dir, store)
}

#[tokio::test]
async fn builder_and_registry_lifecycle() {
    assert_eq!(STORE_TYPE, "file");
    assert_eq!(FILE_LOCATION_KEY, "FileLocation");
    assert_eq!(FILE_LOCATION_FLAG_NAME, "filestore-loc");
    assert_eq!(DEFAULT_FILE_LOCATION, "/tmp/speedle-test-file-store.json");

    let builder = FileStoreBuilder;
    let params = builder.get_store_params();
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].flag, FILE_LOCATION_FLAG_NAME);
    assert_eq!(params[0].key, FILE_LOCATION_KEY);
    assert_eq!(params[0].default, DEFAULT_FILE_LOCATION);
    assert!(!params[0].boolean);

    let mut registry = StoreRegistry::new();
    register_file_store(&mut registry).unwrap();
    assert_eq!(registry.store_builders(), vec!["file"]);
    assert_eq!(
        registry.get_all_store_params().get(FILE_LOCATION_FLAG_NAME),
        Some(&FILE_LOCATION_KEY)
    );
    want_code(
        register_file_store(&mut registry).map(|_| ()),
        ErrorCode::ConfigError,
        "duplicate file store registration",
    );

    // Missing or non-string FileLocation returns ConfigError.
    let empty_props = BTreeMap::new();
    let err = builder.new_store(&empty_props).await.err().unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);
    assert!(err.message().contains("FileLocation"));

    let mut non_str_props = BTreeMap::new();
    non_str_props.insert(FILE_LOCATION_KEY.to_string(), json!(123));
    let err = builder.new_store(&non_str_props).await.err().unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    // Valid FileLocation initializes an empty JSON file and registers a working store.
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("store.json");
    assert!(!file_path.exists());

    let mut props = BTreeMap::new();
    props.insert(
        FILE_LOCATION_KEY.to_string(),
        Value::String(file_path.to_string_lossy().into_owned()),
    );
    let cfg = StoreConfig {
        store_type: STORE_TYPE.to_string(),
        store_props: props,
    };
    let mgr = registry.new_store(&cfg).await.unwrap();
    assert_eq!(mgr.store_type(), "file");
    assert!(file_path.is_file());
    assert_eq!(fs::read_to_string(&file_path).unwrap(), "{}");
    assert!(mgr.as_health_checker().is_some());
    assert!(mgr.as_discover_manager().is_some());

    // Re-opening existing populated JSON does not clobber it.
    mgr.create_service(&Service {
        name: "svc".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();
    let mgr2 = registry.new_store(&cfg).await.unwrap();
    assert_eq!(mgr2.get_service_count().await.unwrap(), 1);

    // FileStore::new does not touch the filesystem until a read/write occurs.
    let lazy_path = dir.path().join("lazy.json");
    let lazy = FileStore::new(&lazy_path);
    assert_eq!(lazy.file_location(), lazy_path.as_path());
    assert!(!lazy_path.exists());
    want_code(
        lazy.read_policy_store().await,
        ErrorCode::StoreError,
        "read before file exists",
    );
    lazy.write_policy_store(&PolicyStore::default())
        .await
        .unwrap();
    assert!(lazy_path.is_file());

    // Opening a directory fails with StoreError.
    want_code(
        FileStore::open(dir.path()).map(|_| ()),
        ErrorCode::StoreError,
        "open directory as file store",
    );
}

#[tokio::test]
async fn service_crud_and_suid_vs_verbatim_write() {
    let (_dir, store) = temp_store();
    assert_eq!(store.store_type(), "file");

    let mut seen_ids = HashSet::new();
    for name in ["app1", "app2"] {
        let svc = Service {
            name: name.to_string(),
            service_type: TYPE_APPLICATION.to_string(),
            policies: vec![Policy {
                id: "caller-policy-id".to_string(),
                ..policy_named("p")
            }],
            role_policies: vec![RolePolicy {
                id: "caller-role-id".to_string(),
                ..role_policy_named("rp")
            }],
            ..Default::default()
        };
        store.create_service(&svc).await.unwrap();
    }

    want_code(
        store
            .create_service(&Service {
                name: "app1".to_string(),
                ..Default::default()
            })
            .await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service",
    );

    let s1 = store.get_service("app1").await.unwrap();
    assert_eq!(s1.name, "app1");
    assert_eq!(s1.service_type, TYPE_APPLICATION);
    assert_eq!(s1.policies.len(), 1);
    assert_ne!(s1.policies[0].id, "caller-policy-id");
    assert_eq!(s1.policies[0].id.len(), 20);
    assert!(seen_ids.insert(s1.policies[0].id.clone()));
    assert_ne!(s1.role_policies[0].id, "caller-role-id");
    assert_eq!(s1.role_policies[0].id.len(), 20);
    assert!(seen_ids.insert(s1.role_policies[0].id.clone()));

    want_code(
        store.get_service("missing").await,
        ErrorCode::EntityNotFound,
        "get missing service",
    );

    let all = store.list_all_services().await.unwrap();
    let names = store.get_service_names().await.unwrap();
    let count = store.get_service_count().await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(count, 2);
    assert_eq!(names, vec!["app1", "app2"]);

    let counts = store.get_policy_and_role_policy_counts().await.unwrap();
    assert_eq!(
        counts.get("app2"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 1,
            role_policy_count: 1,
        })
    );

    // write_service preserves caller IDs verbatim and moves updated service to the end.
    let custom = Service {
        name: "app1".to_string(),
        service_type: TYPE_K8S_CLUSTER.to_string(),
        policies: vec![Policy {
            id: "keep-p-id".to_string(),
            ..policy_named("custom-p")
        }],
        role_policies: vec![RolePolicy {
            id: "keep-rp-id".to_string(),
            ..role_policy_named("custom-rp")
        }],
        ..Default::default()
    };
    store.write_service(&custom).await.unwrap();
    assert_eq!(store.get_service_names().await.unwrap(), vec!["app2", "app1"]);
    let reloaded = store.get_service("app1").await.unwrap();
    assert_eq!(reloaded.policies[0].id, "keep-p-id");
    assert_eq!(reloaded.role_policies[0].id, "keep-rp-id");

    // write_service inserts when service does not exist yet.
    store
        .write_service(&Service {
            name: "app3".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        store.get_service_names().await.unwrap(),
        vec!["app2", "app1", "app3"]
    );

    store.delete_service("app1").await.unwrap();
    want_code(
        store.delete_service("app1").await,
        ErrorCode::EntityNotFound,
        "delete missing service",
    );

    store.delete_services().await.unwrap();
    assert_eq!(store.get_service_count().await.unwrap(), 0);
}

#[tokio::test]
async fn policy_and_role_policy_crud_global_rules_and_filters() {
    let (_dir, store) = temp_store();
    store
        .create_service(&Service {
            name: GLOBAL_SERVICE.to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .create_service(&Service {
            name: "service1".to_string(),
            service_type: TYPE_APPLICATION.to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .create_service(&Service {
            name: "other".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

    // "global" service rejects authorization policies, but accepts role policies.
    want_code(
        store
            .create_policy(GLOBAL_SERVICE, &policy_named("forbidden"))
            .await,
        ErrorCode::InvalidRequest,
        "create policy in global service",
    );
    let global_rp = store
        .create_role_policy(
            GLOBAL_SERVICE,
            &RolePolicy {
                id: "caller-id".to_string(),
                ..role_policy_named("global-rp")
            },
        )
        .await
        .unwrap();
    assert_ne!(global_rp.id, "caller-id");
    assert_eq!(global_rp.id.len(), 20);
    assert_eq!(
        store.get_role_policy(GLOBAL_SERVICE, &global_rp.id).await.unwrap(),
        global_rp
    );

    // Create 10 numbered policies, 1 blank-name policy, and 1 duplicate-name "policy0"
    // (mirrors Go TestFileStore_GetPolicyByName).
    let mut created_ids = Vec::new();
    for i in 0..10 {
        let mut p = policy_named(&format!("policy{i}"));
        p.id = format!("ignored-{i}");
        let created = store.create_policy("service1", &p).await.unwrap();
        assert_ne!(created.id, p.id);
        assert_eq!(created.id.len(), 20);
        created_ids.push(created.id);
    }
    let blank_p = store
        .create_policy("service1", &policy_named(""))
        .await
        .unwrap();
    created_ids.push(blank_p.id.clone());
    let dup_p = store
        .create_policy("service1", &policy_named("policy0"))
        .await
        .unwrap();
    created_ids.push(dup_p.id.clone());

    store
        .create_policy("other", &policy_named("delta"))
        .await
        .unwrap();

    let policy_filter_cases = [
        ("", 12usize),
        ("name eq policy0", 2),
        ("name co policy0", 2),
        ("name sw policy0", 2),
        ("name gt policy0", 9),
        ("name ge policy0", 11),
        ("name lt policy0", 1),
        ("name le policy0", 3),
        ("name le ''", 1),
        ("name pr", 11),
        ("name xx policy0", 12),
        ("id eq 1", 12),
        ("name", 12),
        ("name_extra eq policy0", 12),
    ];
    for (filter, expected_len) in policy_filter_cases {
        let got = store.list_all_policies("service1", filter).await.unwrap();
        assert_eq!(
            got.len(),
            expected_len,
            "policy filter {filter:?} expected {expected_len}, got {}",
            got.len()
        );
    }

    assert_eq!(store.get_policy_count("service1").await.unwrap(), 12);
    assert_eq!(store.get_policy_count("").await.unwrap(), 13);
    want_code(
        store.get_policy_count("missing").await,
        ErrorCode::EntityNotFound,
        "policy count missing service",
    );

    assert_eq!(
        store.get_policy("service1", &blank_p.id).await.unwrap(),
        blank_p
    );
    want_code(
        store.get_policy("service1", "nope").await,
        ErrorCode::EntityNotFound,
        "get missing policy",
    );
    want_code(
        store.get_policy("missing", &blank_p.id).await,
        ErrorCode::EntityNotFound,
        "get policy in missing service",
    );
    want_code(
        store.create_policy("missing", &policy_named("x")).await,
        ErrorCode::EntityNotFound,
        "create policy in missing service",
    );

    store.delete_policy("service1", &blank_p.id).await.unwrap();
    want_code(
        store.delete_policy("service1", &blank_p.id).await,
        ErrorCode::EntityNotFound,
        "delete deleted policy",
    );
    want_code(
        store.delete_policy("missing", &dup_p.id).await,
        ErrorCode::EntityNotFound,
        "delete policy in missing service",
    );
    store.delete_policies("service1").await.unwrap();
    assert_eq!(store.get_policy_count("service1").await.unwrap(), 0);
    want_code(
        store.delete_policies("missing").await,
        ErrorCode::EntityNotFound,
        "delete policies in missing service",
    );

    // RolePolicy scale + filter test (mirrors Go TestFileStore_GetRolePolicyByName with 1000 entries).
    let mut bulk = Service {
        name: "rp-service".to_string(),
        service_type: TYPE_APPLICATION.to_string(),
        ..Default::default()
    };
    let num = 1000usize;
    for i in 0..num {
        bulk.role_policies.push(RolePolicy {
            name: format!("rp{i}"),
            effect: GRANT.to_string(),
            roles: vec![format!("role{i}")],
            principals: vec!["user:Alice".to_string()],
            ..Default::default()
        });
    }
    bulk.role_policies.push(role_policy_named(""));
    bulk.role_policies.push(role_policy_named("rp0"));
    store.create_service(&bulk).await.unwrap();

    let rp_filter_cases = [
        ("", num + 2),
        ("name eq rp0", 2),
        ("name co rp0", 2),
        ("name sw rp0", 2),
        ("name gt rp0", num - 1),
        ("name ge rp0", num + 1),
        ("name lt rp0", 1),
        ("name le rp0", 3),
        ("name le ''", 1),
        ("name pr", num + 1),
    ];
    for (filter, expected_len) in rp_filter_cases {
        let got = store
            .list_all_role_policies("rp-service", filter)
            .await
            .unwrap();
        assert_eq!(
            got.len(),
            expected_len,
            "role policy filter {filter:?} expected {expected_len}, got {}",
            got.len()
        );
    }

    // Individual RolePolicy CRUD & errors.
    let single_rp = store
        .create_role_policy(
            "service1",
            &RolePolicy {
                id: "ignored-rp".to_string(),
                ..role_policy_named("single-rp")
            },
        )
        .await
        .unwrap();
    assert_ne!(single_rp.id, "ignored-rp");
    assert_eq!(store.get_role_policy_count("service1").await.unwrap(), 1);
    assert_eq!(
        store.get_role_policy_count("").await.unwrap(),
        1 + (num as i64 + 2) + 1
    );
    want_code(
        store.create_role_policy("missing", &role_policy_named("x")).await,
        ErrorCode::EntityNotFound,
        "create role policy in missing service",
    );
    want_code(
        store.get_role_policy("service1", "nope").await,
        ErrorCode::EntityNotFound,
        "get missing role policy",
    );
    want_code(
        store.get_role_policy("missing", &single_rp.id).await,
        ErrorCode::EntityNotFound,
        "get role policy in missing service",
    );
    store
        .delete_role_policy("service1", &single_rp.id)
        .await
        .unwrap();
    want_code(
        store.delete_role_policy("service1", &single_rp.id).await,
        ErrorCode::EntityNotFound,
        "delete deleted role policy",
    );
    want_code(
        store.delete_role_policy("missing", &single_rp.id).await,
        ErrorCode::EntityNotFound,
        "delete role policy in missing service",
    );
    store.delete_role_policies("rp-service").await.unwrap();
    assert_eq!(store.get_role_policy_count("rp-service").await.unwrap(), 0);
}

#[tokio::test]
async fn function_crud_and_policy_store_roundtrip() {
    let (_dir, store) = temp_store();

    for name in ["f1", "f2"] {
        let created = store
            .create_function(&Function {
                name: name.to_string(),
                description: format!("desc {name}"),
                func_url: format!("https://localhost:23456/{name}"),
                result_cachable: true,
                result_ttl: 300,
                params: vec!["numeric".into(), "string[]".into()],
                result: "bool".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(created.name, name);
    }

    want_code(
        store
            .create_function(&Function {
                name: "f1".to_string(),
                func_url: "https://f/1".to_string(),
                ..Default::default()
            })
            .await,
        ErrorCode::EntityAlreadyExists,
        "duplicate function",
    );
    for invalid in [
        Function {
            name: String::new(),
            func_url: "https://f/empty-name".to_string(),
            ..Default::default()
        },
        Function {
            name: "no-url".to_string(),
            func_url: String::new(),
            ..Default::default()
        },
        Function {
            name: "bad-param".to_string(),
            func_url: "https://f/bad".to_string(),
            params: vec!["numeric".into(), "integer".into()],
            ..Default::default()
        },
        Function {
            name: "bad-result".to_string(),
            func_url: "https://f/bad".to_string(),
            result: "object".into(),
            ..Default::default()
        },
        Function {
            name: "nested-list".to_string(),
            func_url: "https://f/bad".to_string(),
            result: "string[][]".into(),
            ..Default::default()
        },
    ] {
        want_code(
            store.create_function(&invalid).await,
            ErrorCode::InvalidRequest,
            &format!("invalid function {}", invalid.name),
        );
    }

    let got = store.get_function("f2").await.unwrap();
    assert_eq!(got.func_url, "https://localhost:23456/f2");
    assert!(got.result_cachable);
    assert_eq!(got.result_ttl, 300);
    assert_eq!(got.params, vec!["numeric", "string[]"]);
    assert_eq!(got.result, "bool");

    want_code(
        store.get_function("nope").await,
        ErrorCode::EntityNotFound,
        "get missing function",
    );

    for (filter, expected) in [("", 2), ("name eq f1", 1), ("name sw f", 2), ("name gt f1", 1)] {
        assert_eq!(
            store.list_all_functions(filter).await.unwrap().len(),
            expected
        );
    }
    assert_eq!(store.get_function_count().await.unwrap(), 2);

    store.delete_function("f1").await.unwrap();
    want_code(
        store.delete_function("f1").await,
        ErrorCode::EntityNotFound,
        "delete deleted function",
    );
    store.delete_functions().await.unwrap();
    assert_eq!(store.get_function_count().await.unwrap(), 0);

    // write_policy_store preserves IDs and validates function type declarations.
    let ps = PolicyStore {
        services: vec![Service {
            name: "app".to_string(),
            service_type: TYPE_APPLICATION.to_string(),
            policies: vec![Policy {
                id: "p1".to_string(),
                name: "p1".to_string(),
                effect: DENY.to_string(),
                ..Default::default()
            }],
            role_policies: vec![RolePolicy {
                id: "rp1".to_string(),
                name: "rp1".to_string(),
                effect: GRANT.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        functions: vec![Function {
            name: "f".to_string(),
            func_url: "https://f".to_string(),
            params: vec!["bool".into()],
            result: "string[]".into(),
            ..Default::default()
        }],
    };
    store.write_policy_store(&ps).await.unwrap();
    let read_back = store.read_policy_store().await.unwrap();
    assert_eq!(read_back, ps);
    assert_eq!(read_file_policy_store(store.file_location()).unwrap(), ps);

    let invalid_store = PolicyStore {
        functions: vec![Function {
            name: "bad".to_string(),
            func_url: "https://f".to_string(),
            result: "number".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    want_code(
        store.write_policy_store(&invalid_store).await,
        ErrorCode::InvalidRequest,
        "write_policy_store rejects invalid function types",
    );
}

#[tokio::test]
async fn system_limitations_enforce_quotas_effects_sizes_and_conditions() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("limited.json");
    let store = FileStore::open(&path).unwrap().with_limits(SystemLimitation {
        max_service_num: 2,
        max_policy_num: 3,
        max_function_num: 1,
        max_policy_size: 260,
    });

    // Bulk create checks size (with HTML escaping adjustment) and condition syntax.
    let too_big_html = Policy {
        name: "big".to_string(),
        effect: GRANT.to_string(),
        condition: format!("x == '{}'", "<>&".repeat(25)),
        ..Default::default()
    };
    want_code(
        store
            .create_service(&Service {
                name: "s0".to_string(),
                policies: vec![too_big_html],
                ..Default::default()
            })
            .await,
        ErrorCode::ExceedLimit,
        "service bulk policy exceeds max_policy_size",
    );

    want_code(
        store
            .create_service(&Service {
                name: "s0".to_string(),
                policies: vec![Policy {
                    name: "bad-cond".to_string(),
                    effect: GRANT.to_string(),
                    condition: "amount >".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await,
        ErrorCode::InvalidRequest,
        "service bulk policy invalid condition",
    );

    store
        .create_service(&Service {
            name: "s1".to_string(),
            policies: vec![policy_named("p1")],
            role_policies: vec![role_policy_named("rp1")],
            ..Default::default()
        })
        .await
        .unwrap();

    // Exceed max_policy_num on bulk create (existing 2 + creating 2 > 3).
    want_code(
        store
            .create_service(&Service {
                name: "s2".to_string(),
                policies: vec![policy_named("p2"), policy_named("p3")],
                ..Default::default()
            })
            .await,
        ErrorCode::ExceedLimit,
        "bulk create exceeds max_policy_num",
    );

    store
        .create_service(&Service {
            name: "s2".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    want_code(
        store
            .create_service(&Service {
                name: "s3".to_string(),
                ..Default::default()
            })
            .await,
        ErrorCode::ExceedLimit,
        "create_service exceeds max_service_num",
    );

    // Empty effect rejected on single create when limits are active.
    want_code(
        store
            .create_policy(
                "s1",
                &Policy {
                    name: "no-effect".to_string(),
                    ..Default::default()
                },
            )
            .await,
        ErrorCode::InvalidRequest,
        "empty policy effect",
    );
    want_code(
        store
            .create_role_policy(
                "s1",
                &RolePolicy {
                    name: "no-effect".to_string(),
                    ..Default::default()
                },
            )
            .await,
        ErrorCode::InvalidRequest,
        "empty role policy effect",
    );

    // Third policy succeeds, fourth hits max_policy_num.
    store
        .create_policy(
            "s1",
            &Policy {
                name: "p2".to_string(),
                effect: GRANT.to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    want_code(
        store
            .create_role_policy(
                "s1",
                &RolePolicy {
                    name: "rp2".to_string(),
                    effect: GRANT.to_string(),
                    ..Default::default()
                },
            )
            .await,
        ErrorCode::ExceedLimit,
        "create_role_policy exceeds max_policy_num",
    );

    // Function quota.
    store
        .create_function(&Function {
            name: "fn1".to_string(),
            func_url: "https://f/1".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    want_code(
        store
            .create_function(&Function {
                name: "fn2".to_string(),
                func_url: "https://f/2".to_string(),
                ..Default::default()
            })
            .await,
        ErrorCode::ExceedLimit,
        "create_function exceeds max_function_num",
    );
}

#[tokio::test]
async fn spdl_store_is_readable_and_rejects_all_writes() {
    let dir = TempDir::new().unwrap();
    let missing_spdl = dir.path().join("missing.spdl");
    want_code(
        FileStore::open(&missing_spdl).map(|_| ()),
        ErrorCode::StoreError,
        "open missing spdl",
    );

    let spdl_path = repo_root().join("pkg/store/file/spdl_test.spdl");
    let store = FileStore::open(&spdl_path).unwrap();
    let ps = store.read_policy_store().await.unwrap();
    assert_eq!(ps.services.len(), 2);
    let mut names = store.get_service_names().await.unwrap();
    names.sort();
    assert_eq!(names, vec!["service1", "service2"]);
    assert_eq!(store.get_policy_count("").await.unwrap(), 2);
    assert_eq!(store.get_role_policy_count("").await.unwrap(), 1);
    assert_eq!(
        store.list_all_policies("service1", "").await.unwrap().len(),
        1
    );
    assert_eq!(
        store
            .list_all_role_policies("service1", "")
            .await
            .unwrap()
            .len(),
        1
    );
    let mut ps_direct = read_spdl_store(&spdl_path).unwrap();
    let mut ps_norm = ps.clone();
    for svc in &mut ps_direct.services {
        for p in &mut svc.policies {
            assert_eq!(p.id.len(), 20);
            p.id.clear();
        }
        for rp in &mut svc.role_policies {
            assert_eq!(rp.id.len(), 20);
            rp.id.clear();
        }
    }
    for svc in &mut ps_norm.services {
        for p in &mut svc.policies {
            p.id.clear();
        }
        for rp in &mut svc.role_policies {
            rp.id.clear();
        }
    }
    assert_eq!(ps_direct, ps_norm);

    // Every mutating operation must fail with StoreError ("SPDL policy store is read-only").
    let assert_ro = |res: speedle_api::Result<()>, op: &str| {
        let err = res.expect_err(&format!("{op} should reject spdl writes"));
        assert_eq!(err.code(), ErrorCode::StoreError, "{op}: {err:?}");
        assert!(
            err.message().contains("read-only"),
            "{op}: unexpected message {:?}",
            err.message()
        );
    };

    assert_ro(store.write_policy_store(&ps).await, "write_policy_store");
    assert_ro(
        store
            .write_service(&Service {
                name: "x".to_string(),
                ..Default::default()
            })
            .await,
        "write_service",
    );
    assert_ro(
        store
            .create_service(&Service {
                name: "x".to_string(),
                ..Default::default()
            })
            .await,
        "create_service",
    );
    assert_ro(store.delete_service("service1").await, "delete_service");
    assert_ro(store.delete_services().await, "delete_services");
    assert_ro(
        store
            .create_policy("service1", &policy_named("p"))
            .await
            .map(|_| ()),
        "create_policy",
    );
    assert_ro(
        store.delete_policy("service1", "id").await,
        "delete_policy",
    );
    assert_ro(store.delete_policies("service1").await, "delete_policies");
    assert_ro(
        store
            .create_role_policy("service1", &role_policy_named("rp"))
            .await
            .map(|_| ()),
        "create_role_policy",
    );
    assert_ro(
        store.delete_role_policy("service1", "id").await,
        "delete_role_policy",
    );
    assert_ro(
        store.delete_role_policies("service1").await,
        "delete_role_policies",
    );
    assert_ro(
        store
            .create_function(&Function {
                name: "f".to_string(),
                func_url: "https://f".to_string(),
                ..Default::default()
            })
            .await
            .map(|_| ()),
        "create_function",
    );
    assert_ro(store.delete_function("f").await, "delete_function");
    assert_ro(store.delete_functions().await, "delete_functions");

    // Verify re-exported offline checkers work on SPDL and JSON.
    let spdl_src = fs::read_to_string(&spdl_path).unwrap();
    let (checked_spdl, spdl_errs) = check_spdl(spdl_src.as_bytes(), "spdl_test.spdl");
    assert!(spdl_errs.is_empty());
    assert_eq!(checked_spdl.services.len(), 2);

    let json_path = dir.path().join("check.json");
    let json_store = FileStore::open(&json_path).unwrap();
    json_store.write_policy_store(&ps).await.unwrap();
    let json_bytes = fs::read(&json_path).unwrap();
    let (checked_json, json_errs) = check_json(&json_bytes[..], "check.json");
    assert!(json_errs.is_empty(), "json errs: {json_errs:?}");
    assert_eq!(checked_json.unwrap().services.len(), 2);
}
