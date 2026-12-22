use crate::common::{
    assert_err_code, make_function, make_policy, make_role_policy, make_service, run_go_interop,
    sample_rich_store, IsolatedDb,
};
use serde_json::json;
use speedle_api::{
    ads::{PolicyEvaluator, Principal, RequestContext, Subject},
    pms::{
        FunctionManager, Permission, Policy, PolicyManager, PolicyStore, PolicyStoreManager,
        PolicyStoreWatcher, RolePolicyManager, Service, ServiceManager, StoreManager, GRANT,
    },
    ErrorCode,
};
use speedle_eval::{new_from_store, new_with_store_and_options, EvaluatorOptions};
use speedle_store_mysql::{
    MysqlStoreBuilder, DSN_KEY, INIT_SCHEMA_KEY, POLL_INTERVAL_KEY, QUERY_TIMEOUT_KEY,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::{sleep, Instant};

fn user_req(service: &str, user: &str, resource: &str, action: &str) -> RequestContext {
    RequestContext {
        service_name: service.into(),
        resource: resource.into(),
        action: action.into(),
        subject: Some(Subject {
            principals: vec![Principal {
                principal_type: "user".into(),
                name: user.into(),
                idd: String::new(),
            }],
            ..Subject::default()
        }),
        ..RequestContext::default()
    }
}

async fn wait_decision(
    eval: &speedle_eval::PolicyEvalImpl,
    req: &RequestContext,
    want_allowed: bool,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let d = eval.is_allowed(req).await;
        let ok_err = d.error.is_none()
            || (!want_allowed
                && d.error
                    .as_ref()
                    .is_some_and(|e| e.code() == ErrorCode::EvalEngineError));
        if d.allowed == want_allowed && ok_err {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "ADS did not converge to allowed={want_allowed} (last decision: {d:?})"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_unavailable(eval: &speedle_eval::PolicyEvalImpl, req: &RequestContext, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let d = eval.is_allowed(req).await;
        if d.error
            .as_ref()
            .is_some_and(|e| e.code() == ErrorCode::EvalCacheError)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "ADS did not report EvalCacheError during outage (last decision: {d:?})"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn health_check_close_idempotency_and_watch_attachment() {
    let db = IsolatedDb::new("watch_life").await;
    let store = db.open_store().await;
    let pool = db.raw_pool().await;

    // Healthy initially
    store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();

    // Calling watch() and dropping the channel lets the background poller exit cleanly;
    // stop_watch() is safe to call repeatedly.
    let rx1 = store.watch().await.unwrap();
    drop(rx1);
    sleep(Duration::from_millis(1200)).await;
    store.stop_watch().await;
    store.stop_watch().await;

    // Starting watch() and dropping a store directly aborts the background task cleanly.
    let store_drop = db.open_no_ddl().await.unwrap();
    let _rx_held = store_drop.watch().await.unwrap();
    sleep(Duration::from_millis(100)).await;
    drop(store_drop);

    // Dropping speedle_store_meta causes CheckHealth to fail with StoreError
    sqlx::query("DROP TABLE speedle_store_meta")
        .execute(&pool)
        .await
        .unwrap();
    assert_err_code(
        store.as_health_checker().unwrap().check_health().await,
        ErrorCode::StoreError,
        "CheckHealth with missing meta table",
    );

    // Close is idempotent, and post-close operations fail with StoreError
    store.close().await.unwrap();
    store.close().await.unwrap();
    assert_err_code(
        store.watch().await.map(|_| ()),
        ErrorCode::StoreError,
        "watch after close",
    );
    assert_err_code(
        store.read_policy_store().await,
        ErrorCode::StoreError,
        "read after close",
    );
    assert_err_code(
        store.create_service(&make_service("after-close")).await,
        ErrorCode::StoreError,
        "write after close",
    );

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn pms_and_ads_live_reload_and_require_watch() {
    let db = IsolatedDb::new("pms_ads").await;
    let writer = db.open_store().await;
    let reader = Arc::new(db.open_no_ddl().await.unwrap());

    assert!(reader.require_watch());

    // Non-zero grace period is rejected for stores requiring watch
    let grace_err = new_with_store_and_options(
        reader.clone(),
        EvaluatorOptions::default().with_store_failure_grace_period(Duration::from_secs(1)),
    )
    .await
    .err()
    .expect("non-zero grace period must be rejected");
    assert_eq!(grace_err.code(), ErrorCode::ConfigError);

    // Create initial service + policy, then delete policy after reader reads but before watch starts
    let granting_policy = Policy {
        id: String::new(),
        name: "initial".into(),
        effect: GRANT.into(),
        principals: vec![vec!["user:alice".into()]],
        permissions: vec![Permission {
            resource: "r".into(),
            actions: vec!["read".into()],
            ..Permission::default()
        }],
        ..Policy::default()
    };
    writer
        .create_service(&Service {
            name: "app".into(),
            policies: vec![granting_policy.clone()],
            ..Service::default()
        })
        .await
        .unwrap();
    let loaded = writer.get_service("app").await.unwrap();
    let _ = reader.read_policy_store().await.unwrap();
    writer
        .delete_policy("app", &loaded.policies[0].id)
        .await
        .unwrap();

    // Evaluator must start with watch enabled automatically and see the deletion immediately
    let eval = new_from_store(reader.clone()).await.unwrap();
    let req = user_req("app", "alice", "r", "read");
    wait_decision(&eval, &req, false, Duration::from_secs(3)).await;

    // Repeated watch() while evaluator is watching exercises Subscription::attach
    let attached_rx = reader.watch().await.unwrap();
    drop(attached_rx);

    let created = writer.create_policy("app", &granting_policy).await.unwrap();
    wait_decision(&eval, &req, true, Duration::from_secs(3)).await;

    writer.delete_policy("app", &created.id).await.unwrap();
    wait_decision(&eval, &req, false, Duration::from_secs(3)).await;

    writer
        .write_policy_store(&PolicyStore {
            services: vec![Service {
                name: "app".into(),
                policies: vec![granting_policy],
                ..Service::default()
            }],
            functions: vec![],
        })
        .await
        .unwrap();
    wait_decision(&eval, &req, true, Duration::from_secs(3)).await;

    writer.delete_services().await.unwrap();
    wait_decision(&eval, &req, false, Duration::from_secs(3)).await;

    eval.close().await.unwrap();
    reader.close().await.unwrap();
    writer.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn watch_emits_store_unavailable_and_recovers_on_unchanged_and_pending_revisions() {
    let db = IsolatedDb::new("watch_outage").await;
    let writer = db.open_store().await;
    let reader = Arc::new(
        MysqlStoreBuilder::new()
            .build(&BTreeMap::from([
                (DSN_KEY.into(), json!(db.go_dsn())),
                (INIT_SCHEMA_KEY.into(), json!(false)),
                (POLL_INTERVAL_KEY.into(), json!("800ms")),
                (QUERY_TIMEOUT_KEY.into(), json!("300ms")),
            ]))
            .await
            .unwrap(),
    );

    writer.create_service(&make_service("app")).await.unwrap();
    let eval = new_from_store(reader.clone()).await.unwrap();
    let req = user_req("app", "alice", "r", "read");
    wait_decision(&eval, &req, false, Duration::from_secs(3)).await;

    // Case 1: Lock speedle_store_meta WRITE so polling times out -> STORE_UNAVAILABLE -> unlock -> recover with unchanged revision
    let pool = db.raw_pool().await;
    let mut lock_conn = pool.acquire().await.unwrap();
    sqlx::raw_sql("LOCK TABLES speedle_store_meta WRITE")
        .execute(&mut *lock_conn)
        .await
        .unwrap();

    wait_unavailable(&eval, &req, Duration::from_secs(5)).await;

    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *lock_conn)
        .await
        .unwrap();

    // Unchanged revision recovery: evaluator becomes available again without error
    wait_decision(&eval, &req, false, Duration::from_secs(5)).await;

    // Case 2: Pending revision created right before outage is NOT lost across STORE_UNAVAILABLE
    // Wait until a fresh poll tick just ran, then write + lock before the next 800ms tick.
    sleep(Duration::from_millis(850)).await;
    writer
        .create_policy(
            "app",
            &Policy {
                id: String::new(),
                name: "after-outage".into(),
                effect: GRANT.into(),
                principals: vec![vec!["user:alice".into()]],
                permissions: vec![Permission {
                    resource: "r".into(),
                    actions: vec!["read".into()],
                    ..Permission::default()
                }],
                ..Policy::default()
            },
        )
        .await
        .unwrap();

    sqlx::raw_sql("LOCK TABLES speedle_store_meta WRITE")
        .execute(&mut *lock_conn)
        .await
        .unwrap();

    wait_unavailable(&eval, &req, Duration::from_secs(5)).await;

    sqlx::raw_sql("UNLOCK TABLES")
        .execute(&mut *lock_conn)
        .await
        .unwrap();
    drop(lock_conn);

    // Recovery must deliver FULL_RELOAD containing the pending policy
    wait_decision(&eval, &req, true, Duration::from_secs(5)).await;

    eval.close().await.unwrap();
    pool.close().await;
    reader.close().await.unwrap();
    writer.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn go_and_rust_mysql_store_interop() {
    let db = IsolatedDb::new("interop").await;
    let go_dsn = db.go_dsn();

    // 1. Go initializes schema and writes a rich PolicyStore; Rust reads and verifies exact equality.
    let expected = sample_rich_store();
    let payload = serde_json::to_value(&expected).unwrap();
    run_go_interop("write", &go_dsn, true, &payload);

    let rust_store = Arc::new(db.open_no_ddl().await.expect("Rust open Go-initialized DB"));
    let rust_read = rust_store.read_policy_store().await.unwrap();
    assert_eq!(
        rust_read, expected,
        "Rust ReadPolicyStore diverged from Go WritePolicyStore"
    );
    assert_eq!(db.revision().await, 1);

    // 2. Rust mutates via CRUD; Go reads back and verifies parity.
    rust_store
        .create_service(&make_service("rust-svc"))
        .await
        .unwrap();
    let rust_pol = rust_store
        .create_policy("rust-svc", &make_policy("rust-pol"))
        .await
        .unwrap();
    let rust_rp = rust_store
        .create_role_policy("rust-svc", &make_role_policy("rust-rp", "admin"))
        .await
        .unwrap();
    rust_store
        .create_function(&make_function("rust-fn", "https://rust.example/fn"))
        .await
        .unwrap();

    let go_json = run_go_interop("read", &go_dsn, false, &json!({}));
    let go_read: PolicyStore =
        serde_json::from_value(go_json).expect("deserialize Go ReadPolicyStore");
    let rust_expected_after_mutate = rust_store.read_policy_store().await.unwrap();
    assert_eq!(go_read, rust_expected_after_mutate);

    let go_rust_svc = go_read
        .services
        .iter()
        .find(|s| s.name == "rust-svc")
        .expect("rust-svc visible to Go");
    assert_eq!(go_rust_svc.policies[0].id, rust_pol.id);
    assert_eq!(go_rust_svc.role_policies[0].id, rust_rp.id);

    // 3. Go mutates while Rust MysqlStore + speedle-eval watches; Rust detects revision change and grants access.
    let eval = new_from_store(rust_store.clone()).await.unwrap();
    let go_req = user_req("go-svc", "go-user", "doc", "read");
    wait_decision(&eval, &go_req, false, Duration::from_secs(3)).await;

    let created_by_go = run_go_interop("mutate", &go_dsn, false, &json!({}));
    let go_pol_id = created_by_go["id"].as_str().expect("Go created policy ID");
    assert_ne!(go_pol_id, "caller-supplied-ignored");

    wait_decision(&eval, &go_req, true, Duration::from_secs(4)).await;
    let rust_seen_go_pol = rust_store.get_policy("go-svc", go_pol_id).await.unwrap();
    assert_eq!(rust_seen_go_pol.name, "go-policy");

    eval.close().await.unwrap();
    rust_store.close().await.unwrap();
    db.cleanup().await;
}
