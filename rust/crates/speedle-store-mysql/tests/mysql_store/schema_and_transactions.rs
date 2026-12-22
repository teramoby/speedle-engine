use crate::common::{assert_err_code, make_function, make_service, IsolatedDb};
use serde_json::json;
use speedle_api::{
    pms::{
        FunctionManager, Policy, PolicyManager, PolicyStore, RolePolicy, Service, ServiceManager,
        StoreManager, GRANT,
    },
    ErrorCode,
};
use speedle_store_mysql::{
    MysqlStoreBuilder, DSN_KEY, INIT_SCHEMA_KEY, QUERY_TIMEOUT_KEY, SCHEMA_SQL,
};
use std::{collections::BTreeMap, sync::Arc};

#[tokio::test]
async fn schema_initialization_versions_engines_and_columns() {
    assert!(SCHEMA_SQL.contains("VALUES (1, 2, 0)"));

    // 1. Missing schema with InitSchema=false fails
    let db = IsolatedDb::new("schema").await;
    assert_err_code(
        db.open_no_ddl().await.map(|_| ()),
        ErrorCode::StoreError,
        "missing schema without DDL",
    );

    // 2. Automatic DDL succeeds, and subsequent InitSchema=false succeeds
    let s1 = db.open_store().await;
    assert_eq!(db.revision().await, 0);
    s1.close().await.unwrap();

    let s2 = db.open_no_ddl().await.expect("open prebuilt schema");
    s2.close().await.unwrap();

    // 3. Mismatched schema_version (3) is rejected with ConfigError
    let pool = db.raw_pool().await;
    sqlx::query("UPDATE speedle_store_meta SET schema_version = 3 WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    assert_err_code(
        db.open_no_ddl().await.map(|_| ()),
        ErrorCode::ConfigError,
        "unsupported schema version 3",
    );
    sqlx::query("UPDATE speedle_store_meta SET schema_version = 2 WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();

    // 4. Non-InnoDB table is rejected with ConfigError (use speedle_store_meta since TINYINT PK fits MyISAM 1000-byte key limit)
    sqlx::query("ALTER TABLE speedle_store_meta ENGINE = MyISAM")
        .execute(&pool)
        .await
        .unwrap();
    assert_err_code(
        db.open_no_ddl().await.map(|_| ()),
        ErrorCode::ConfigError,
        "non-InnoDB table rejected",
    );
    sqlx::query("ALTER TABLE speedle_store_meta ENGINE = InnoDB")
        .execute(&pool)
        .await
        .unwrap();

    // 5. Missing expected column is rejected
    sqlx::query("ALTER TABLE speedle_functions DROP COLUMN result_type")
        .execute(&pool)
        .await
        .unwrap();
    assert_err_code(
        db.open_no_ddl().await.map(|_| ()),
        ErrorCode::StoreError,
        "missing column in schema",
    );

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn prebuilt_schema_with_readonly_account() {
    let db = IsolatedDb::new("readonly").await;
    let init = db.open_store().await;
    init.create_service(&make_service("initial")).await.unwrap();
    init.close().await.unwrap();

    let admin = db.admin_pool().await;
    let ro_user = format!("speedle_ro_{}", std::process::id());
    let ro_pass = "readonly-test-only";
    sqlx::query(&format!(
        "CREATE USER IF NOT EXISTS '{ro_user}'@'%' IDENTIFIED BY '{ro_pass}'"
    ))
    .execute(&admin)
    .await
    .expect("create readonly user");
    sqlx::query(&format!(
        "GRANT SELECT ON `{}`.* TO '{ro_user}'@'%'",
        db.db_name.replace('`', "``")
    ))
    .execute(&admin)
    .await
    .expect("grant SELECT only");

    let ro_dsn = format!(
        "{ro_user}:{ro_pass}@tcp({}:{})/{}",
        db.base.host, db.base.port, db.db_name
    );

    // InitSchema=false works for read-only account, writes fail
    let ro_store = MysqlStoreBuilder::new()
        .build(&BTreeMap::from([
            (DSN_KEY.into(), json!(ro_dsn)),
            (INIT_SCHEMA_KEY.into(), json!(false)),
            (QUERY_TIMEOUT_KEY.into(), json!("5s")),
        ]))
        .await
        .expect("readonly open with InitSchema=false");

    let ps = ro_store.read_policy_store().await.expect("readonly read");
    assert_eq!(ps.services.len(), 1);
    assert_err_code(
        ro_store.create_service(&make_service("denied")).await,
        ErrorCode::StoreError,
        "readonly account write must fail",
    );
    ro_store.close().await.unwrap();

    // InitSchema=true fails for read-only account (DDL / INSERT IGNORE denied)
    let err = MysqlStoreBuilder::new()
        .build(&BTreeMap::from([
            (DSN_KEY.into(), json!(ro_dsn)),
            (INIT_SCHEMA_KEY.into(), json!(true)),
            (QUERY_TIMEOUT_KEY.into(), json!("5s")),
        ]))
        .await
        .err()
        .expect("DDL with readonly account must fail");
    assert_eq!(err.code(), ErrorCode::StoreError);
    assert!(!err.to_string().contains(ro_pass));

    let _ = sqlx::query(&format!("DROP USER IF EXISTS '{ro_user}'@'%'"))
        .execute(&admin)
        .await;
    admin.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn atomic_writes_trigger_rollback_revision_exhaustion_and_concurrent_writers() {
    let db = IsolatedDb::new("tx_atom").await;
    let s = Arc::new(db.open_store().await);
    let other = Arc::new(db.open_no_ddl().await.unwrap());
    let pool = db.raw_pool().await;

    let old = PolicyStore {
        services: vec![make_service("old")],
        functions: vec![make_function("old", "https://old")],
    };
    s.write_policy_store(&old).await.unwrap();
    let before = db.revision().await;
    assert_eq!(before, 1);

    // Duplicate service in bulk write rolls back everything including revision
    let dup = PolicyStore {
        services: vec![make_service("new"), make_service("new")],
        functions: vec![],
    };
    assert_err_code(
        s.write_policy_store(&dup).await,
        ErrorCode::EntityAlreadyExists,
        "duplicate service in batch",
    );
    let got = s.read_policy_store().await.unwrap();
    assert_eq!(got.services.len(), 1);
    assert_eq!(got.services[0].name, "old");
    assert_eq!(got.functions[0].name, "old");
    assert_eq!(db.revision().await, before);

    // Trigger failure after parent service and policy have already been inserted
    sqlx::raw_sql(
        "CREATE TRIGGER speedle_test_fail_role BEFORE INSERT ON speedle_role_policies \
         FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected failure'",
    )
    .execute(&pool)
    .await
    .unwrap();

    let partial = Service {
        name: "partial".into(),
        policies: vec![Policy {
            name: "p".into(),
            ..Policy::default()
        }],
        role_policies: vec![RolePolicy {
            name: "rp".into(),
            ..RolePolicy::default()
        }],
        ..Service::default()
    };
    assert_err_code(
        s.create_service(&partial).await,
        ErrorCode::StoreError,
        "trigger failure must abort CreateService",
    );
    assert_err_code(
        s.get_service("partial").await,
        ErrorCode::EntityNotFound,
        "parent must be rolled back",
    );
    assert_eq!(db.revision().await, before);
    sqlx::raw_sql("DROP TRIGGER speedle_test_fail_role")
        .execute(&pool)
        .await
        .unwrap();

    // 32 concurrent writers across two store instances
    s.create_service(&make_service("app")).await.unwrap();
    let rev_before_concurrent = db.revision().await;
    let mut handles = Vec::with_capacity(32);
    for i in 0..32 {
        let writer = if i % 2 == 0 {
            other.clone()
        } else {
            s.clone()
        };
        handles.push(tokio::spawn(async move {
            writer
                .create_policy(
                    "app",
                    &Policy {
                        name: i.to_string(),
                        effect: GRANT.into(),
                        ..Policy::default()
                    },
                )
                .await
        }));
    }
    for h in handles {
        h.await.unwrap().expect("concurrent CreatePolicy");
    }
    assert_eq!(s.get_policy_count("app").await.unwrap(), 32);
    assert_eq!(db.revision().await, rev_before_concurrent + 32);

    // Revision exhaustion at i64::MAX fails cleanly
    sqlx::query("UPDATE speedle_store_meta SET revision = 9223372036854775807 WHERE id = 1")
        .execute(&pool)
        .await
        .unwrap();
    assert_err_code(
        s.create_service(&make_service("exhausted")).await,
        ErrorCode::StoreError,
        "revision exhaustion",
    );
    assert_err_code(
        s.get_service("exhausted").await,
        ErrorCode::EntityNotFound,
        "rolled back exhausted write",
    );

    pool.close().await;
    other.close().await.unwrap();
    s.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn consistent_snapshots_under_concurrent_rewrites() {
    let db = IsolatedDb::new("snapshots").await;
    let reader = Arc::new(db.open_store().await);
    let writer = Arc::new(db.open_no_ddl().await.unwrap());

    let make_snapshot = |name: &str| PolicyStore {
        services: vec![make_service(name)],
        functions: vec![make_function(name, "https://example.com")],
    };
    reader
        .write_policy_store(&make_snapshot("a"))
        .await
        .unwrap();

    let writer_bg = writer.clone();
    let write_task = tokio::spawn(async move {
        for i in 0..30 {
            let name = if i % 2 == 0 { "a" } else { "b" };
            writer_bg
                .write_policy_store(&make_snapshot(name))
                .await
                .unwrap();
        }
    });

    for _ in 0..30 {
        let ps = reader.read_policy_store().await.unwrap();
        assert_eq!(ps.services.len(), 1);
        assert_eq!(ps.functions.len(), 1);
        assert_eq!(
            ps.services[0].name, ps.functions[0].name,
            "mixed snapshot observed: {ps:?}"
        );
    }
    write_task.await.unwrap();

    writer.close().await.unwrap();
    reader.close().await.unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn legacy_function_null_columns_and_corrupt_or_null_json_rejection() {
    let db = IsolatedDb::new("json_null").await;
    let s = db.open_store().await;
    let pool = db.raw_pool().await;

    // 1. Legacy speedle_functions row with NULL param_types and result_type
    sqlx::query(
        "INSERT INTO speedle_functions (name, description, func_url, local_func_url, ca, result_cachable, result_ttl, param_types, result_type, metadata) \
         VALUES ('legacy', 'desc', 'https://legacy', '', '', false, 0, NULL, NULL, 'null')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let legacy = s.get_function("legacy").await.unwrap();
    assert!(legacy.params.is_empty());
    assert!(legacy.result.is_empty());
    assert!(legacy.metadata.is_empty());

    // 2. JSON null in JSON columns decodes cleanly as empty collections (matching Go nil slice/map)
    s.create_service(&make_service("app")).await.unwrap();
    sqlx::query(
        "INSERT INTO speedle_policies (service_name, id, name, effect, permissions, principals, condition_expr, metadata) \
         VALUES ('app', 'json-null', 'p', 'grant', 'null', 'null', '', 'null')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let p_null = s.get_policy("app", "json-null").await.unwrap();
    assert!(p_null.permissions.is_empty());
    assert!(p_null.principals.is_empty());
    assert!(p_null.metadata.is_empty());

    // 3. Required JSON column containing SQL NULL or broken JSON is rejected with SerializationError
    sqlx::query("ALTER TABLE speedle_policies MODIFY COLUMN principals LONGTEXT NULL")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO speedle_policies (service_name, id, name, effect, permissions, principals, condition_expr, metadata) \
         VALUES ('app', 'sql-null', 'p', 'grant', '[]', NULL, '', 'null')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_err_code(
        s.get_policy("app", "sql-null").await,
        ErrorCode::SerializationError,
        "SQL NULL in required principals column",
    );

    sqlx::query(
        "INSERT INTO speedle_policies (service_name, id, name, effect, permissions, principals, condition_expr, metadata) \
         VALUES ('app', 'bad-json', 'p', 'grant', '[]', 'broken', '', 'null')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_err_code(
        s.get_policy("app", "bad-json").await,
        ErrorCode::SerializationError,
        "corrupt JSON in principals column",
    );

    // 4. Corrupt param_types in speedle_functions is also rejected
    sqlx::query("ALTER TABLE speedle_functions MODIFY COLUMN param_types LONGTEXT NULL")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE speedle_functions SET param_types = 'broken' WHERE name = 'legacy'")
        .execute(&pool)
        .await
        .unwrap();
    assert_err_code(
        s.get_function("legacy").await,
        ErrorCode::SerializationError,
        "corrupt JSON in function param_types",
    );

    pool.close().await;
    s.close().await.unwrap();
    db.cleanup().await;
}
