mod common;

use bson::{doc, Bson, RawDocumentBuf};
use common::*;
use futures::StreamExt;
use serde_json::{json, Value};
use speedle_api::{
    pms::{
        EventType, Function, FunctionManager, Permission, Policy, PolicyAndRolePolicyCount,
        PolicyManager, PolicyStore, PolicyStoreManager, PolicyStoreWatcher, RolePolicy,
        RolePolicyManager, Service, ServiceManager, StoreChangeEvent, StoreEventContent,
        StoreManager,
    },
    ErrorCode,
};
use speedle_runtime::{
    cfg::StoreConfig,
    store_registry::{StoreBuilder, StoreRegistry},
};
use speedle_store_mongodb::{
    register_mongo_store, MongoStore, MongoStoreBuilder, DEFAULT_DATABASE_NAME, DEFAULT_URI,
    MONGO_DATABASE_NAME_FLAG, MONGO_DATABASE_NAME_KEY, MONGO_URI_FLAG, MONGO_URI_KEY, STORE_TYPE,
};
use std::{
    collections::BTreeMap,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::time::{sleep, timeout, Instant};

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length must be even");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

async fn next_event(
    stream: &mut speedle_api::pms::StorageChangeChannel,
    wait: Duration,
) -> Option<StoreChangeEvent> {
    timeout(wait, stream.next()).await.ok().flatten()
}

#[tokio::test]
async fn builder_params_registry_and_capabilities() {
    let builder = MongoStoreBuilder;
    let params = builder.get_store_params();
    assert_eq!(params.len(), 2);
    assert_eq!(params[0].flag, MONGO_URI_FLAG);
    assert_eq!(params[0].key, MONGO_URI_KEY);
    assert_eq!(params[0].default, DEFAULT_URI);
    assert!(!params[0].boolean);
    assert_eq!(params[1].flag, MONGO_DATABASE_NAME_FLAG);
    assert_eq!(params[1].key, MONGO_DATABASE_NAME_KEY);
    assert_eq!(params[1].default, DEFAULT_DATABASE_NAME);
    assert!(!params[1].boolean);

    let mut registry = StoreRegistry::new();
    register_mongo_store(&mut registry).expect("register mongo store");
    assert_err_code(
        register_mongo_store(&mut registry),
        ErrorCode::ConfigError,
        "duplicate register_mongo_store",
    );
    assert_eq!(registry.store_builders(), vec![STORE_TYPE]);

    let lease = replica_set().await;
    let db_name = unique_db_name("builder");
    let mut props = BTreeMap::new();
    props.insert(MONGO_URI_KEY.to_owned(), Value::String(lease.uri().to_owned()));
    props.insert(MONGO_DATABASE_NAME_KEY.to_owned(), Value::String(db_name.clone()));

    let mgr: Arc<dyn PolicyStoreManager> = registry
        .new_store(&StoreConfig {
            store_type: STORE_TYPE.to_owned(),
            store_props: props,
        })
        .await
        .expect("registry new_store");

    assert_eq!(mgr.store_type(), "mongodb");
    assert!(mgr.as_health_checker().is_some());
    assert!(mgr.as_discover_manager().is_none());
    assert!(mgr.as_gate_provider().is_none());
    assert!(!mgr.require_watch());

    mgr.as_health_checker()
        .unwrap()
        .check_health()
        .await
        .expect("live health check");

    mgr.create_service(&make_service("via-registry"))
        .await
        .expect("create via registry");
    assert_eq!(mgr.get_service_count().await.unwrap(), 1);

    // Omitting MongoDatabase falls back to DEFAULT_DATABASE_NAME ("speedleplus").
    let mut default_db_props = BTreeMap::new();
    default_db_props.insert(
        MONGO_URI_KEY.to_owned(),
        Value::String(lease.uri().to_owned()),
    );
    let default_mgr = builder
        .new_store(&default_db_props)
        .await
        .expect("builder default database");
    assert_eq!(default_mgr.store_type(), "mongodb");
    default_mgr.delete_services().await.expect("clean default db");

    // Clean up our unique DB.
    mgr.delete_services().await.unwrap();
    let opts = mongodb::options::ClientOptions::parse(lease.uri())
        .await
        .unwrap();
    let client = mongodb::Client::with_options(opts).unwrap();
    let _ = client.database(&db_name).drop().await;
    client.shutdown().await;
}

#[tokio::test]
async fn connect_validation_and_unreachable_errors() {
    for bad_db in [
        "",
        &"a".repeat(64),
        "bad/db",
        "bad\\db",
        "bad.db",
        "bad\"db",
        "bad$db",
        "bad db",
        "bad\0db",
    ] {
        assert_err_code(
            MongoStore::connect(DEFAULT_URI, bad_db).await.map(|_| ()),
            ErrorCode::ConfigError,
            &format!("invalid database {bad_db:?}"),
        );
    }

    for bad_uri in ["not-a-valid-uri", "mongodb://"] {
        assert_err_code(
            MongoStore::connect(bad_uri, "valid_db").await.map(|_| ()),
            ErrorCode::ConfigError,
            &format!("invalid uri {bad_uri:?}"),
        );
    }

    // Valid 63-char database name succeeds on live replica set.
    let lease = replica_set().await;
    let max_db = "a".repeat(63);
    let store = MongoStore::connect(lease.uri(), &max_db)
        .await
        .expect("63-char database name should be valid");
    store.close().await.expect("close 63-char db store");

    // Unreachable port returns StoreError (server selection timeout capped <= 5s).
    let unused = free_port();
    let unreachable_uri = format!("mongodb://127.0.0.1:{unused}/?serverSelectionTimeoutMS=200");
    assert_err_code(
        MongoStore::connect(&unreachable_uri, "speedle_unreachable")
            .await
            .map(|_| ()),
        ErrorCode::StoreError,
        "unreachable mongod",
    );
}

#[tokio::test]
async fn health_check_live_empty_populated_and_unavailable() {
    let iso = IsolatedStore::new_replica_set().await;
    let checker = iso.store().as_health_checker().expect("health checker");

    // Empty services collection must pass health check (matches Go health.go ErrNoDocuments -> nil).
    checker.check_health().await.expect("healthy when empty");

    iso.store()
        .create_service(&make_service("health-svc"))
        .await
        .unwrap();
    checker
        .check_health()
        .await
        .expect("healthy when populated");

    // After closing the client, health check must fail with StoreError.
    iso.store().close().await.expect("close store");
    let err = assert_err_code(
        checker.check_health().await,
        ErrorCode::StoreError,
        "check_health after close",
    );
    assert!(
        err.message().contains("MongoDB policy store unavailable"),
        "unexpected health error: {err}"
    );

    iso.cleanup().await;
}

#[tokio::test]
async fn write_read_policy_store_and_service_crud_scale() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    // Port of TestWriteReadPolicyStore
    let origin = s.read_policy_store().await.expect("initial read");
    assert!(origin.services.is_empty());

    let mut ps = PolicyStore::default();
    for i in 0..10 {
        ps.services.push(make_service(&format!("app{i}")));
    }
    s.write_policy_store(&ps).await.expect("write 10 services");
    let read_back = s.read_policy_store().await.expect("read 10 services");
    assert_eq!(read_back.services.len(), 10);

    // Port of TestWriteReadDeleteService (1000 role policies + 1000 policies + Create* ID overwrite)
    s.delete_services().await.expect("delete all services");
    assert_eq!(s.get_service_count().await.unwrap(), 0);

    let mut app = Service {
        name: "service1".to_owned(),
        service_type: "application".to_owned(),
        policies: Vec::with_capacity(1000),
        role_policies: Vec::with_capacity(1000),
        metadata: BTreeMap::from([("env".into(), "test".into())]),
    };
    for i in 0..1000 {
        let mut rp = make_role_policy(&format!("rp{i}"), &format!("role{i}"));
        rp.id = format!("caller-rp-{i}");
        app.role_policies.push(rp);

        let mut p = make_policy(&format!("policy{i}"));
        p.id = format!("caller-p-{i}");
        app.policies.push(p);
    }

    s.create_service(&app).await.expect("create service1");
    let got = s.get_service("service1").await.expect("get service1");
    assert_eq!(got.name, "service1");
    assert_eq!(got.service_type, "application");
    assert_eq!(got.role_policies.len(), 1000);
    assert_eq!(got.policies.len(), 1000);
    assert_eq!(got.metadata.get("env").map(String::as_str), Some("test"));
    // CreateService must overwrite caller-supplied IDs with generated SUIDs.
    assert!(!got.policies[0].id.is_empty());
    assert_ne!(got.policies[0].id, "caller-p-0");
    assert!(!got.role_policies[0].id.is_empty());
    assert_ne!(got.role_policies[0].id, "caller-rp-0");

    // Duplicate service creation -> EntityAlreadyExists
    assert_err_code(
        s.create_service(&make_service("service1")).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service",
    );

    // list_services / list_all_services / get_service_names / get_service_count
    s.create_service(&make_service("service2")).await.unwrap();
    assert_eq!(s.get_service_count().await.unwrap(), 2);
    assert_eq!(s.list_all_services().await.unwrap().len(), 2);
    assert_eq!(
        s.list_services("name eq service2")
            .await
            .unwrap()
            .into_iter()
            .map(|svc| svc.name)
            .collect::<Vec<_>>(),
        vec!["service2"]
    );
    let mut names = s.get_service_names().await.unwrap();
    names.sort();
    assert_eq!(names, vec!["service1", "service2"]);

    // Delete & missing errors
    s.delete_service("service1").await.expect("delete service1");
    assert_err_code(
        s.get_service("service1").await,
        ErrorCode::EntityNotFound,
        "get deleted service",
    );
    assert_err_code(
        s.delete_service("nonexist-service").await,
        ErrorCode::EntityNotFound,
        "delete nonexist service",
    );

    iso.cleanup().await;
}

#[tokio::test]
async fn manage_policies_and_filters() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    // Missing service behavior on PolicyManager methods
    assert_err_code(
        s.create_policy("missing", &make_policy("x")).await,
        ErrorCode::EntityNotFound,
        "create_policy missing service",
    );
    assert_err_code(
        s.get_policy("missing", "p1").await,
        ErrorCode::EntityNotFound,
        "get_policy missing service",
    );
    assert_err_code(
        s.list_all_policies("missing", "").await,
        ErrorCode::EntityNotFound,
        "list_all_policies missing service",
    );
    assert_err_code(
        s.delete_policy("missing", "p1").await,
        ErrorCode::EntityNotFound,
        "delete_policy missing service",
    );
    assert_err_code(
        s.delete_policies("missing").await,
        ErrorCode::EntityNotFound,
        "delete_policies missing service",
    );
    assert_err_code(
        s.get_policy_count("missing").await,
        ErrorCode::EntityNotFound,
        "get_policy_count missing service",
    );
    assert_eq!(s.get_policy_count("").await.unwrap(), 0);

    // Port of TestManagePolicies + caller ID overwrite
    s.create_service(&make_service("service1")).await.unwrap();
    // Listing on a service with omitted policies array returns empty vec.
    assert!(s.list_all_policies("service1", "").await.unwrap().is_empty());

    let mut p = make_policy("policy1");
    p.id = "caller-supplied-id".to_owned();
    let created = s.create_policy("service1", &p).await.unwrap();
    assert!(!created.id.is_empty());
    assert_ne!(created.id, "caller-supplied-id");

    let fetched = s.get_policy("service1", &created.id).await.unwrap();
    assert_eq!(fetched, created);
    assert_eq!(s.list_all_policies("service1", "").await.unwrap().len(), 1);

    let counts = s.get_policy_and_role_policy_counts().await.unwrap();
    assert_eq!(
        counts.get("service1"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 1,
            role_policy_count: 0,
        })
    );

    assert_err_code(
        s.get_policy("service1", "nonexistID").await,
        ErrorCode::EntityNotFound,
        "get missing policy",
    );
    assert_err_code(
        s.delete_policy("service1", "nonexistID").await,
        ErrorCode::EntityNotFound,
        "delete missing policy",
    );
    s.delete_policy("service1", &created.id).await.unwrap();
    assert_err_code(
        s.delete_policy("service1", &created.id).await,
        ErrorCode::EntityNotFound,
        "delete already deleted policy",
    );

    // Port of TestMongoStore_GetPolicyByName + TestNameFilterValuesAreLiterals
    s.delete_services().await.unwrap();
    let mut filter_svc = make_service("service1");
    for i in 0..10 {
        filter_svc.policies.push(make_policy(&format!("policy{i}")));
    }
    filter_svc.policies.push(make_policy(""));
    filter_svc.policies.push(make_policy("policy0"));
    filter_svc.policies.push(make_policy("$special"));
    s.create_service(&filter_svc).await.unwrap();

    // Note: "$special" < "''" < "policy0" in ASCII ('$'=36 < '\''=39 < 'p'=112).
    let cases = [
        ("", 13),
        ("name eq policy0", 2),
        ("name co policy0", 2),
        ("name sw policy0", 2),
        ("name gt policy0", 9),
        ("name ge policy0", 11),
        ("name lt policy0", 2),  // "" and "$special"
        ("name le policy0", 4),  // "", "$special", and 2x "policy0"
        ("name le ''", 2),       // "" and "$special"
        ("name pr", 12),         // all non-empty
        ("name eq $special", 1), // literal '$'
        ("name xx policy0", 13),
        ("id eq 1", 13),
        ("name", 13),
    ];
    for (filter, expected_len) in cases {
        let listed = s.list_all_policies("service1", filter).await.unwrap();
        assert_eq!(
            listed.len(),
            expected_len,
            "policy filter {filter:?} returned {listed:?}"
        );
    }

    s.delete_policies("service1").await.unwrap();
    assert_eq!(s.get_policy_count("service1").await.unwrap(), 0);

    iso.cleanup().await;
}

#[tokio::test]
async fn manage_role_policies_and_filters() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    // Missing service behavior on RolePolicyManager methods
    assert_err_code(
        s.create_role_policy("missing", &make_role_policy("x", "r"))
            .await,
        ErrorCode::EntityNotFound,
        "create_role_policy missing service",
    );
    assert_err_code(
        s.get_role_policy("missing", "rp1").await,
        ErrorCode::EntityNotFound,
        "get_role_policy missing service",
    );
    assert_err_code(
        s.list_all_role_policies("missing", "").await,
        ErrorCode::EntityNotFound,
        "list_all_role_policies missing service",
    );
    assert_err_code(
        s.delete_role_policy("missing", "rp1").await,
        ErrorCode::EntityNotFound,
        "delete_role_policy missing service",
    );
    assert_err_code(
        s.delete_role_policies("missing").await,
        ErrorCode::EntityNotFound,
        "delete_role_policies missing service",
    );
    assert_err_code(
        s.get_role_policy_count("missing").await,
        ErrorCode::EntityNotFound,
        "get_role_policy_count missing service",
    );
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 0);

    // Port of TestManageRolePolicies
    s.create_service(&make_service("service1")).await.unwrap();
    assert!(s
        .list_all_role_policies("service1", "")
        .await
        .unwrap()
        .is_empty());

    let mut rp = make_role_policy("rp1", "role1");
    rp.id = "caller-rp-id".to_owned();
    let created = s.create_role_policy("service1", &rp).await.unwrap();
    assert!(!created.id.is_empty());
    assert_ne!(created.id, "caller-rp-id");
    assert_eq!(
        s.get_role_policy("service1", &created.id).await.unwrap(),
        created
    );
    assert_eq!(
        s.list_all_role_policies("service1", "").await.unwrap().len(),
        1
    );

    let counts = s.get_policy_and_role_policy_counts().await.unwrap();
    assert_eq!(
        counts.get("service1"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 0,
            role_policy_count: 1,
        })
    );

    assert_err_code(
        s.get_role_policy("service1", "nonexistID").await,
        ErrorCode::EntityNotFound,
        "get missing role policy",
    );
    assert_err_code(
        s.delete_role_policy("service1", "nonexistID").await,
        ErrorCode::EntityNotFound,
        "delete missing role policy",
    );
    s.delete_role_policy("service1", &created.id).await.unwrap();

    // Port of TestMongoStore_GetRolePolicyByName
    s.delete_services().await.unwrap();
    let mut filter_svc = make_service("service1");
    let num = 100usize;
    for i in 0..num {
        filter_svc
            .role_policies
            .push(make_role_policy(&format!("rp{i}"), &format!("role{i}")));
    }
    filter_svc
        .role_policies
        .push(make_role_policy("", &format!("role{num}")));
    filter_svc
        .role_policies
        .push(make_role_policy("rp0", &format!("role{num}")));
    s.create_service(&filter_svc).await.unwrap();

    let cases = [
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
    for (filter, expected_len) in cases {
        let listed = s.list_all_role_policies("service1", filter).await.unwrap();
        assert_eq!(listed.len(), expected_len, "role policy filter {filter:?}");
    }

    s.delete_role_policies("service1").await.unwrap();
    assert_eq!(s.get_role_policy_count("service1").await.unwrap(), 0);

    iso.cleanup().await;
}

#[tokio::test]
async fn manage_functions_validation_and_filters() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    let valid_types = [
        "string",
        "numeric",
        "bool",
        "datetime",
        "string[]",
        "numeric[]",
        "bool[]",
        "datetime[]",
    ];
    let f1 = Function {
        name: "f1".into(),
        description: "desc".into(),
        func_url: "https://f/1".into(),
        local_func_url: "http://localhost/1".into(),
        ca: "ca-pem".into(),
        result_cachable: true,
        result_ttl: 5,
        params: valid_types.iter().map(|s| (*s).to_owned()).collect(),
        result: "bool".into(),
        metadata: BTreeMap::from([("k".into(), "v".into())]),
    };
    let created = s.create_function(&f1).await.expect("create f1");
    assert_eq!(created, f1);

    let mut f2 = make_function("$function", "https://f/special");
    f2.params = vec!["numeric".into(), "string[]".into()];
    f2.result = "string[]".into();
    s.create_function(&f2).await.expect("create $function");

    // Duplicate
    assert_err_code(
        s.create_function(&make_function("f1", "https://f/dup")).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate function",
    );

    // Invalid functions
    for invalid in [
        make_function("", "https://f/empty-name"),
        make_function("no-url", ""),
        Function {
            params: vec!["numeric".into(), "integer".into()],
            ..make_function("bad-param", "https://f/bad")
        },
        Function {
            result: "object".into(),
            ..make_function("bad-result", "https://f/bad")
        },
        Function {
            result: "string[][]".into(),
            ..make_function("nested-list", "https://f/bad")
        },
    ] {
        assert_err_code(
            s.create_function(&invalid).await,
            ErrorCode::InvalidRequest,
            &format!("invalid function {}", invalid.name),
        );
    }

    assert_eq!(s.get_function("f1").await.unwrap(), f1);
    assert_err_code(
        s.get_function("nope").await,
        ErrorCode::EntityNotFound,
        "missing function",
    );
    assert_eq!(s.get_function_count().await.unwrap(), 2);

    for (filter, want) in [
        ("", 2),
        ("name eq f1", 1),
        ("name co func", 1),
        ("name sw f", 1),
        ("name pr", 2),
        ("name eq $function", 1),
        ("name gt $function", 1),
        ("name lt f1", 1),
    ] {
        assert_eq!(
            s.list_all_functions(filter).await.unwrap().len(),
            want,
            "function filter {filter:?}"
        );
    }

    s.delete_function("f1").await.unwrap();
    assert_err_code(
        s.delete_function("f1").await,
        ErrorCode::EntityNotFound,
        "delete deleted function",
    );
    s.delete_functions().await.unwrap();
    assert_eq!(s.get_function_count().await.unwrap(), 0);

    iso.cleanup().await;
}

#[tokio::test]
async fn check_items_count_and_null_legacy_arrays() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    // Port of TestCheckItemsCount
    s.create_service(&make_service("service1")).await.unwrap();
    assert_eq!(s.get_service_count().await.unwrap(), 1);

    for name in ["p01", "p02", "p03"] {
        s.create_policy("service1", &make_policy(name))
            .await
            .unwrap();
    }
    assert_eq!(s.get_policy_count("service1").await.unwrap(), 3);

    for (name, role) in [("p01", "role1"), ("p02", "role2")] {
        s.create_role_policy("service1", &make_role_policy(name, role))
            .await
            .unwrap();
    }
    assert_eq!(s.get_role_policy_count("service1").await.unwrap(), 2);

    s.create_service(&make_service("service2")).await.unwrap();
    assert_eq!(s.get_service_count().await.unwrap(), 2);

    for name in ["p01", "p02", "p03"] {
        s.create_policy("service2", &make_policy(name))
            .await
            .unwrap();
    }
    assert_eq!(s.get_policy_count("service2").await.unwrap(), 3);
    assert_eq!(s.get_policy_count("").await.unwrap(), 6);

    for (name, role) in [("p01", "role1"), ("p02", "role2")] {
        s.create_role_policy("service2", &make_role_policy(name, role))
            .await
            .unwrap();
    }
    assert_eq!(s.get_role_policy_count("service2").await.unwrap(), 2);
    assert_eq!(s.get_role_policy_count("").await.unwrap(), 4);

    let counts = s.get_policy_and_role_policy_counts().await.unwrap();
    assert_eq!(
        counts.get("service1"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 3,
            role_policy_count: 2,
        })
    );
    assert_eq!(
        counts.get("service2"),
        Some(&PolicyAndRolePolicyCount {
            policy_count: 3,
            role_policy_count: 2,
        })
    );

    // Pre-migration document with explicit null arrays & null inner principals slice
    let client = iso.raw_client().await;
    let svc_coll = client.database(&iso.db_name).collection::<bson::Document>("services");
    svc_coll
        .insert_one(doc_with_null_arrays("null-arrays"))
        .await
        .unwrap();
    assert_eq!(s.get_policy_count("null-arrays").await.unwrap(), 0);
    assert_eq!(s.get_role_policy_count("null-arrays").await.unwrap(), 0);
    assert_err_code(
        s.delete_policy("null-arrays", "missing-id").await,
        ErrorCode::EntityNotFound,
        "delete_policy on null array",
    );
    s.delete_policies("null-arrays").await.unwrap();
    s.delete_role_policies("null-arrays").await.unwrap();
    let created_on_null = s
        .create_policy("null-arrays", &make_policy("after-null"))
        .await
        .unwrap();
    assert_eq!(s.get_policy_count("null-arrays").await.unwrap(), 1);
    s.delete_policy("null-arrays", &created_on_null.id)
        .await
        .unwrap();
    assert_eq!(s.get_policy_count("null-arrays").await.unwrap(), 0);

    // Policy with null inner principals slice decodes as empty vec
    svc_coll
        .insert_one(doc! {
            "_id": "nil-principals",
            "policies": [{
                "_id": "p-nil",
                "name": "nil-inner",
                "principals": [Bson::Null, ["user:alice"]],
            }]
        })
        .await
        .unwrap();
    let nil_p = s.get_policy("nil-principals", "p-nil").await.unwrap();
    assert_eq!(
        nil_p.principals,
        vec![Vec::<String>::new(), vec!["user:alice".to_owned()]]
    );

    client.shutdown().await;
    iso.cleanup().await;
}

#[tokio::test]
async fn legacy_bson_and_snapshot_compatibility() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();
    let expected = legacy_snapshot();
    let golden = legacy_bson();

    // 1. Insert exact Go v1 BSON bytes directly, then read via Rust MongoStore.
    let client = iso.raw_client().await;
    let db = client.database(&iso.db_name);
    db.collection::<RawDocumentBuf>("services")
        .insert_one(RawDocumentBuf::from_bytes(from_hex(&golden["service"])).unwrap())
        .await
        .unwrap();
    db.collection::<RawDocumentBuf>("functions")
        .insert_one(RawDocumentBuf::from_bytes(from_hex(&golden["function"])).unwrap())
        .await
        .unwrap();

    let read_from_legacy = s.read_policy_store().await.unwrap();
    assert_eq!(read_from_legacy, expected);

    // 2. Write legacy-snapshot.json via Rust MongoStore, then verify exact raw BSON bytes match legacy-bson.json!
    s.write_policy_store(&expected).await.unwrap();

    let raw_svc = db
        .collection::<RawDocumentBuf>("services")
        .find_one(doc! { "_id": "books" })
        .await
        .unwrap()
        .expect("raw books service");
    assert_eq!(
        to_hex(raw_svc.as_bytes()),
        golden["service"],
        "Rust BSON encoding for legacy service must match golden Go BSON byte-for-byte"
    );

    let raw_fn = db
        .collection::<RawDocumentBuf>("functions")
        .find_one(doc! { "_id": "allowed" })
        .await
        .unwrap()
        .expect("raw allowed function");
    assert_eq!(
        to_hex(raw_fn.as_bytes()),
        golden["function"],
        "Rust BSON encoding for legacy function must match golden Go BSON byte-for-byte"
    );

    assert_eq!(s.read_policy_store().await.unwrap(), expected);
    assert_eq!(s.get_service("books").await.unwrap(), expected.services[0]);
    assert_eq!(
        s.get_function("allowed").await.unwrap(),
        expected.functions[0]
    );

    client.shutdown().await;
    iso.cleanup().await;
}

#[tokio::test]
async fn go_and_rust_live_mongodb_interoperability() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    let snapshot = PolicyStore {
        services: vec![Service {
            name: "interop-app".into(),
            service_type: "application".into(),
            metadata: BTreeMap::from([("owner".into(), "团队".into())]),
            policies: vec![Policy {
                id: "pol-stable-1".into(),
                name: "read-books".into(),
                effect: "grant".into(),
                permissions: vec![Permission {
                    resource: "book".into(),
                    resource_expression: "book.*".into(),
                    actions: vec!["read".into(), "list".into()],
                }],
                principals: vec![
                    vec!["user:alice".into(), "role:reader".into()],
                    vec!["user:bob".into()],
                ],
                condition: "request.level > 2".into(),
                metadata: BTreeMap::from([("tier".into(), "gold".into())]),
            }],
            role_policies: vec![RolePolicy {
                id: "rp-stable-1".into(),
                name: "reader-role".into(),
                effect: "deny".into(),
                roles: vec!["reader".into()],
                principals: vec!["group:guests".into()],
                resources: vec!["book".into()],
                resource_expressions: vec!["book.*".into()],
                condition: "request.active == false".into(),
                metadata: BTreeMap::from([("source".into(), "go-rust".into())]),
            }],
        }],
        functions: vec![Function {
            name: "interop_fn".into(),
            description: "cross-runtime".into(),
            func_url: "https://fn.example.com/eval".into(),
            local_func_url: "http://127.0.0.1:8080/eval".into(),
            ca: "pem-data".into(),
            result_cachable: true,
            result_ttl: 4_294_967_296,
            params: vec!["string".into(), "numeric[]".into()],
            result: "bool".into(),
            metadata: BTreeMap::from([("lang".into(), "polyglot".into())]),
        }],
    };

    // 1. Go writes -> Rust reads
    let payload = serde_json::to_value(&snapshot).unwrap();
    let _ = run_go_interop("write", &iso.uri, &iso.db_name, &payload);
    let rust_read = s.read_policy_store().await.unwrap();
    assert_eq!(rust_read, snapshot, "Go-written -> Rust-read mismatch");

    // 2. Rust mutates & writes -> Go reads
    s.delete_services().await.unwrap();
    s.delete_functions().await.unwrap();
    s.write_policy_store(&snapshot).await.unwrap();
    let created_svc = Service {
        name: "rust-created".into(),
        service_type: "k8s-cluster".into(),
        policies: vec![make_policy("p-created")],
        role_policies: vec![make_role_policy("rp-created", "admin")],
        metadata: BTreeMap::from([("from".into(), "rust".into())]),
    };
    s.create_service(&created_svc).await.unwrap();

    let go_read_json = run_go_interop("read", &iso.uri, &iso.db_name, &json!({}));
    let go_read: PolicyStore = serde_json::from_value(go_read_json).unwrap();
    let rust_expected = s.read_policy_store().await.unwrap();

    let mut go_sorted = go_read.clone();
    go_sorted.services.sort_by(|a, b| a.name.cmp(&b.name));
    go_sorted.functions.sort_by(|a, b| a.name.cmp(&b.name));
    let mut rust_sorted = rust_expected;
    rust_sorted.services.sort_by(|a, b| a.name.cmp(&b.name));
    rust_sorted.functions.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(go_sorted, rust_sorted, "Rust-written -> Go-read mismatch");

    iso.cleanup().await;
}

#[tokio::test]
async fn snapshot_rollback_id_preservation_and_generation_isolation() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    // Port of TestSnapshotReplacementRollback
    s.create_service(&make_service("original")).await.unwrap();
    s.create_function(&make_function("original", "http://original"))
        .await
        .unwrap();
    let before = s.read_policy_store().await.unwrap();

    // Validation & serialization failures reject BEFORE touching existing data.
    for (invalid, want_code, label) in [
        (
            PolicyStore {
                services: vec![make_service("should-not-write")],
                functions: vec![make_function("missing-url", "")],
            },
            ErrorCode::InvalidRequest,
            "empty func_url in snapshot",
        ),
        (
            PolicyStore {
                services: vec![make_service("should-not-write")],
                functions: vec![Function {
                    result: "object".into(),
                    ..make_function("bad-type", "http://ok")
                }],
            },
            ErrorCode::InvalidRequest,
            "invalid type in snapshot",
        ),
        (
            PolicyStore {
                services: vec![Service {
                    metadata: BTreeMap::from([("bad\0key".into(), "val".into())]),
                    ..make_service("bad-bson")
                }],
                functions: Vec::new(),
            },
            ErrorCode::SerializationError,
            "interior nul BSON key in snapshot",
        ),
    ] {
        assert_err_code(s.write_policy_store(&invalid).await, want_code, label);
    }
    assert_eq!(s.read_policy_store().await.unwrap(), before);

    // Duplicate function key fails inside transaction after deleting old snapshot and inserting services.
    let dup_fn = PolicyStore {
        services: vec![make_service("replacement")],
        functions: vec![
            make_function("duplicate", "http://one"),
            make_function("duplicate", "http://two"),
        ],
    };
    assert_err_code(
        s.write_policy_store(&dup_fn).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate function in snapshot transaction",
    );
    assert_eq!(
        s.read_policy_store().await.unwrap(),
        before,
        "failed transaction must roll back completely"
    );

    // Duplicate service key also rolls back.
    let dup_svc = PolicyStore {
        services: vec![make_service("dup-svc"), make_service("dup-svc")],
        functions: vec![make_function("fn-ok", "http://ok")],
    };
    assert_err_code(
        s.write_policy_store(&dup_svc).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service in snapshot transaction",
    );
    assert_eq!(s.read_policy_store().await.unwrap(), before);

    // Valid replacement preserves non-empty IDs and generates SUIDs for empty IDs.
    let valid = PolicyStore {
        services: vec![Service {
            name: "replacement".into(),
            service_type: "application".into(),
            policies: vec![
                Policy {
                    id: "stable-id".into(),
                    name: "grant".into(),
                    ..Default::default()
                },
                Policy {
                    id: String::new(),
                    name: "auto-id".into(),
                    ..Default::default()
                },
            ],
            role_policies: vec![
                RolePolicy {
                    id: "stable-rp-id".into(),
                    name: "rp-keep".into(),
                    ..Default::default()
                },
                RolePolicy {
                    id: String::new(),
                    name: "rp-auto".into(),
                    ..Default::default()
                },
            ],
            metadata: BTreeMap::new(),
        }],
        functions: Vec::new(),
    };
    s.write_policy_store(&valid).await.unwrap();
    let svc = s.get_service("replacement").await.unwrap();
    assert_eq!(svc.policies[0].id, "stable-id");
    assert!(!svc.policies[1].id.is_empty());
    assert_eq!(svc.role_policies[0].id, "stable-rp-id");
    assert!(!svc.role_policies[1].id.is_empty());

    // Empty snapshot clears both collections.
    s.write_policy_store(&PolicyStore::default()).await.unwrap();
    assert!(s.get_service_names().await.unwrap().is_empty());
    assert_eq!(s.get_function_count().await.unwrap(), 0);

    // Port of TestReadPolicyStoreSeesOneGeneration
    let generation = |name: &str| PolicyStore {
        services: vec![make_service(name)],
        functions: vec![make_function(name, &format!("http://{name}"))],
    };
    s.write_policy_store(&generation("a")).await.unwrap();

    let writer_store = Arc::new(
        MongoStore::connect(&iso.uri, &iso.db_name)
            .await
            .expect("writer store"),
    );
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop.clone();
    let writer = tokio::spawn(async move {
        let mut i = 0usize;
        while !stop_flag.load(Ordering::Relaxed) {
            let gen_name = if i.is_multiple_of(2) { "a" } else { "b" };
            writer_store
                .write_policy_store(&PolicyStore {
                    services: vec![make_service(gen_name)],
                    functions: vec![make_function(gen_name, &format!("http://{gen_name}"))],
                })
                .await?;
            i += 1;
        }
        let _ = writer_store.close().await;
        Ok::<(), speedle_api::SpeedleError>(())
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let ps = s.read_policy_store().await.unwrap();
        assert_eq!(ps.services.len(), 1, "torn services: {ps:?}");
        assert_eq!(ps.functions.len(), 1, "torn functions: {ps:?}");
        assert_eq!(
            ps.services[0].name, ps.functions[0].name,
            "read mixed generation: {ps:?}"
        );
    }
    stop.store(true, Ordering::Relaxed);
    writer.await.unwrap().unwrap();

    iso.cleanup().await;
}

#[tokio::test]
async fn standalone_mongod_allows_reads_and_rejects_transactions_and_watch() {
    let standalone = start_standalone().await;
    let iso = IsolatedStore::from_uri(&standalone.uri, "standalone").await;
    let s = iso.store();

    s.create_service(&make_service("original")).await.unwrap();
    s.create_function(&make_function("original", "http://original"))
        .await
        .unwrap();

    // Standalone read_policy_store succeeds without a transaction.
    let ps = s.read_policy_store().await.expect("standalone read");
    assert_eq!(ps.services.len(), 1);
    assert_eq!(ps.functions.len(), 1);

    // Standalone write_policy_store must fail with StoreError without deleting data.
    assert_err_code(
        s.write_policy_store(&PolicyStore::default()).await,
        ErrorCode::StoreError,
        "standalone write_policy_store",
    );
    assert_eq!(s.get_service("original").await.unwrap().name, "original");
    assert_eq!(s.get_function("original").await.unwrap().name, "original");

    // Standalone watch must fail with StoreError.
    assert_err_code(
        s.watch().await.map(|_| ()),
        ErrorCode::StoreError,
        "standalone watch",
    );

    iso.cleanup().await;
    drop(standalone);
}

#[tokio::test]
async fn watch_crud_bulk_delete_txn_stop_and_drop() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();

    s.create_service(&make_service("watched")).await.unwrap();
    s.create_function(&make_function("watched", "http://function"))
        .await
        .unwrap();

    let mut changes = s.watch().await.expect("start watch");
    // Double watch() while active returns StoreError.
    assert_err_code(
        s.watch().await.map(|_| ()),
        ErrorCode::StoreError,
        "double watch",
    );

    // Bulk deletes emit individual delete events.
    s.delete_services().await.unwrap();
    s.delete_functions().await.unwrap();

    let mut saw_svc_del = false;
    let mut saw_fn_del = false;
    while !(saw_svc_del && saw_fn_del) {
        let ev = next_event(&mut changes, Duration::from_secs(10))
            .await
            .expect("bulk delete event");
        match ev.event_type {
            EventType::ServiceDelete => {
                assert_eq!(ev.content, StoreEventContent::ServiceNames(vec!["watched".into()]));
                saw_svc_del = true;
            }
            EventType::FunctionDelete => {
                assert_eq!(ev.content, StoreEventContent::FunctionNames(vec!["watched".into()]));
                saw_fn_del = true;
            }
            other => panic!("unexpected event during bulk delete: {other:?}"),
        }
    }

    // Service insert -> ServiceAdd
    s.create_service(&make_service("s-crud")).await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("service insert event");
    assert_eq!(ev.event_type, EventType::ServiceAdd);
    match ev.content {
        StoreEventContent::Service(svc) => assert_eq!(svc.name, "s-crud"),
        other => panic!("expected Service, got {other:?}"),
    }

    // Service update (create_policy) -> ServiceDelete + ServiceAdd (UpdateLookup)
    let created_p = s
        .create_policy("s-crud", &make_policy("p-watch"))
        .await
        .unwrap();
    let ev1 = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("service update delete event");
    let ev2 = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("service update add event");
    assert_eq!(ev1.event_type, EventType::ServiceDelete);
    assert_eq!(
        ev1.content,
        StoreEventContent::ServiceNames(vec!["s-crud".into()])
    );
    assert_eq!(ev2.event_type, EventType::ServiceAdd);
    match ev2.content {
        StoreEventContent::Service(svc) => {
            assert_eq!(svc.name, "s-crud");
            assert_eq!(svc.policies.len(), 1);
            assert_eq!(svc.policies[0].id, created_p.id);
        }
        other => panic!("expected updated Service, got {other:?}"),
    }

    // Service replace_one -> ServiceDelete + ServiceAdd, single delete_service -> ServiceDelete
    let client = iso.raw_client().await;
    let db = client.database(&iso.db_name);
    db.collection::<bson::Document>("services")
        .replace_one(doc! { "_id": "s-crud" }, doc! { "_id": "s-crud", "type": "k8s-cluster" })
        .await
        .unwrap();
    let ev1 = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("service replace delete event");
    let ev2 = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("service replace add event");
    assert_eq!(ev1.event_type, EventType::ServiceDelete);
    assert_eq!(ev2.event_type, EventType::ServiceAdd);
    if let StoreEventContent::Service(svc) = ev2.content {
        assert_eq!(svc.service_type, "k8s-cluster");
    } else {
        panic!("expected replaced Service");
    }
    s.delete_service("s-crud").await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("single delete_service event");
    assert_eq!(ev.event_type, EventType::ServiceDelete);
    assert_eq!(
        ev.content,
        StoreEventContent::ServiceNames(vec!["s-crud".into()])
    );

    // Function insert -> FunctionAdd, update/replace -> FunctionAdd, delete -> FunctionDelete
    s.create_function(&make_function("f-crud", "http://f1"))
        .await
        .unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("function insert event");
    assert_eq!(ev.event_type, EventType::FunctionAdd);

    db.collection::<bson::Document>("functions")
        .update_one(
            doc! { "_id": "f-crud" },
            doc! { "$set": { "funcurl": "http://f2" } },
        )
        .await
        .unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("function update event");
    assert_eq!(ev.event_type, EventType::FunctionAdd);
    match ev.content {
        StoreEventContent::Function(f) => assert_eq!(f.func_url, "http://f2"),
        other => panic!("expected Function, got {other:?}"),
    }

    s.delete_function("f-crud").await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("single delete_function event");
    assert_eq!(ev.event_type, EventType::FunctionDelete);
    assert_eq!(
        ev.content,
        StoreEventContent::FunctionNames(vec!["f-crud".into()])
    );

    // Unrelated collection changes are ignored.
    db.collection::<bson::Document>("unrelated")
        .insert_one(doc! { "_id": "ignored" })
        .await
        .unwrap();

    // Snapshot replacement transaction emits a single FullReload (deduped across txn docs).
    s.write_policy_store(&PolicyStore {
        services: vec![make_service("a"), make_service("b"), make_service("c")],
        functions: Vec::new(),
    })
    .await
    .unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("transaction FullReload");
    assert_eq!(ev.event_type, EventType::FullReload);
    assert_eq!(ev.content, StoreEventContent::FullReload(None));

    // Next non-txn write arrives immediately (rest of txn was deduplicated).
    s.create_service(&make_service("d")).await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("post-txn ServiceAdd");
    assert_eq!(ev.event_type, EventType::ServiceAdd);
    match ev.content {
        StoreEventContent::Service(svc) => assert_eq!(svc.name, "d"),
        other => panic!("expected Service d, got {other:?}"),
    }

    // stop_watch on idle stream closes channel; second stop_watch is idempotent.
    timeout(Duration::from_secs(5), s.stop_watch())
        .await
        .expect("stop_watch idle");
    assert!(next_event(&mut changes, Duration::from_secs(2)).await.is_none());
    s.stop_watch().await;

    // stop_watch unblocks even with unconsumed events in bounded channel(1).
    let mut changes2 = s.watch().await.expect("restart watch");
    s.create_service(&make_service("unconsumed-1")).await.unwrap();
    s.create_service(&make_service("unconsumed-2")).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    timeout(Duration::from_secs(5), s.stop_watch())
        .await
        .expect("stop_watch unconsumed");
    drop(changes2.next().await);

    // Dropping receiver ends the watcher task cleanly so watch() can be called again.
    let changes3 = s.watch().await.expect("watch before receiver drop");
    drop(changes3);
    s.create_service(&make_service("wake-closed-tx")).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let _changes4 = s.watch().await.expect("watch after receiver drop");

    // Dropping MongoStore while watcher is active aborts background task cleanly.
    let transient = MongoStore::connect(&iso.uri, &iso.db_name).await.unwrap();
    let _transient_ch = transient.watch().await.unwrap();
    drop(transient);

    client.shutdown().await;
    iso.cleanup().await;
}

#[tokio::test]
async fn watch_drop_rename_corrupt_and_reopen_backoff() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();
    let client = iso.raw_client().await;
    let db = client.database(&iso.db_name);

    s.create_service(&make_service("seed")).await.unwrap();
    let mut changes = s.watch().await.expect("watch");

    // 1. Rename collection -> FullReload
    client
        .database("admin")
        .run_command(doc! {
            "renameCollection": format!("{}.services", iso.db_name),
            "to": format!("{}.services_backup", iso.db_name),
        })
        .await
        .unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("rename FullReload");
    assert_eq!(ev.event_type, EventType::FullReload);

    // Restore services collection by dropping backup and creating a service.
    db.collection::<bson::Document>("services_backup")
        .drop()
        .await
        .unwrap();
    s.create_service(&make_service("reseeded")).await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("reseeded event");
    assert_eq!(ev.event_type, EventType::ServiceAdd);

    // 2. Drop collection -> FullReload
    db.collection::<bson::Document>("services").drop().await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("drop collection FullReload");
    assert_eq!(ev.event_type, EventType::FullReload);

    // 3. Drop database -> FullReload (invalidate), StoreUnavailable, backoff reopen -> FullReload -> ServiceAdd
    s.create_service(&make_service("before-drop-db")).await.unwrap();
    let _ = next_event(&mut changes, Duration::from_secs(10)).await;
    db.drop().await.unwrap();

    let mut saw_unavailable = false;
    let mut saw_reopen_reload = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && !saw_reopen_reload {
        if let Some(ev) = next_event(&mut changes, Duration::from_secs(5)).await {
            match ev.event_type {
                EventType::StoreUnavailable => saw_unavailable = true,
                EventType::FullReload if saw_unavailable => saw_reopen_reload = true,
                EventType::FullReload => {} // drop/dropDatabase/invalidate before close
                other => panic!("unexpected event during dropDatabase recovery: {other:?}"),
            }
        }
    }
    assert!(saw_unavailable, "expected StoreUnavailable after dropDatabase");
    assert!(saw_reopen_reload, "expected FullReload after reopen");

    s.create_service(&make_service("after-reopen")).await.unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("post-reopen ServiceAdd");
    assert_eq!(ev.event_type, EventType::ServiceAdd);

    // 4. Corrupt document in services triggers decode error -> StoreUnavailable -> reopen FullReload
    db.collection::<bson::Document>("services")
        .insert_one(doc! { "_id": 12345_i32 })
        .await
        .unwrap();
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("corrupt doc StoreUnavailable");
    assert_eq!(ev.event_type, EventType::StoreUnavailable);
    let ev = next_event(&mut changes, Duration::from_secs(10))
        .await
        .expect("corrupt doc reopen FullReload");
    assert_eq!(ev.event_type, EventType::FullReload);

    s.stop_watch().await;
    client.shutdown().await;
    iso.cleanup().await;

    // 5. Real mongod outage + restart on same port/dbpath tests real backoff retries and health unavailability.
    let mut proc = start_replica_set(None, None, true).await;
    let port = proc.port;
    let uri = proc.uri.clone();
    let db_name = unique_db_name("outage");
    let store = MongoStore::connect(&uri, &db_name).await.unwrap();
    let mut stream = store.watch().await.unwrap();

    store.create_service(&make_service("before-outage")).await.unwrap();
    let ev = next_event(&mut stream, Duration::from_secs(10))
        .await
        .expect("before-outage ServiceAdd");
    assert_eq!(ev.event_type, EventType::ServiceAdd);

    // Kill mongod while keeping its data directory.
    let saved_dir = proc.kill_keep_dir();

    let ev = next_event(&mut stream, Duration::from_secs(15))
        .await
        .expect("StoreUnavailable when mongod stops");
    assert_eq!(ev.event_type, EventType::StoreUnavailable);

    // Health check fails with StoreError while mongod is down.
    assert_err_code(
        store.as_health_checker().unwrap().check_health().await,
        ErrorCode::StoreError,
        "health check during outage",
    );

    // Wait briefly so watch_loop exercises exponential backoff attempts, then restart mongod.
    sleep(Duration::from_millis(350)).await;
    let restarted = start_replica_set(saved_dir, Some(port), false).await;

    let ev = next_event(&mut stream, Duration::from_secs(20))
        .await
        .expect("FullReload after mongod restart");
    assert_eq!(ev.event_type, EventType::FullReload);

    store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .expect("health recovered after restart");

    store.create_service(&make_service("after-outage")).await.unwrap();
    let ev = next_event(&mut stream, Duration::from_secs(10))
        .await
        .expect("after-outage ServiceAdd");
    assert_eq!(ev.event_type, EventType::ServiceAdd);

    store.close().await.unwrap();
    drop(restarted);
}

#[tokio::test]
async fn corrupt_bson_maps_to_serialization_error() {
    let iso = IsolatedStore::new_replica_set().await;
    let s = iso.store();
    let client = iso.raw_client().await;
    let svcs = client.database(&iso.db_name).collection::<bson::Document>("services");

    svcs.insert_one(doc! { "_id": "bad-array", "policies": "not-an-array" })
        .await
        .unwrap();
    assert_err_code(
        s.get_service("bad-array").await,
        ErrorCode::SerializationError,
        "non-array policies",
    );

    svcs.insert_one(doc! { "_id": "bad-item", "policies": [42_i32] })
        .await
        .unwrap();
    assert_err_code(
        s.get_service("bad-item").await,
        ErrorCode::SerializationError,
        "non-document policy element",
    );

    client.shutdown().await;
    iso.cleanup().await;
}
