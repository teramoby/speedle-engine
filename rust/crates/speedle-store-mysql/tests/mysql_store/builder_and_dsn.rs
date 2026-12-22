use crate::common::{assert_err_code, IsolatedDb};
use serde_json::json;
use speedle_api::{
    pms::{PolicyStoreManager, Service, ServiceManager},
    ErrorCode,
};
use speedle_runtime::{
    cfg::StoreConfig,
    store_registry::{StoreBuilder, StoreRegistry},
};
use speedle_store_mysql::{
    register, MysqlStore, MysqlStoreBuilder, CONN_MAX_LIFETIME_KEY, DSN_KEY, INIT_SCHEMA_KEY,
    MAX_IDLE_CONNS_KEY, MAX_OPEN_CONNS_KEY, POLL_INTERVAL_KEY, QUERY_TIMEOUT_KEY, STORE_PARAMS,
    STORE_TYPE,
};
use std::{collections::BTreeMap, net::TcpListener};

fn unused_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

#[tokio::test]
async fn builder_params_and_registry() {
    assert_eq!(STORE_TYPE, "mysql");
    assert_eq!(STORE_PARAMS.len(), 7);
    let builder = MysqlStoreBuilder::new();
    assert_eq!(builder.get_store_params().len(), 7);
    assert!(builder
        .get_store_params()
        .iter()
        .any(|p| p.flag == "mysqlstore-dsn" && p.key == DSN_KEY));

    let mut registry = StoreRegistry::new();
    register(&mut registry).expect("register mysql builder");
    assert!(registry.store_builders().contains(&"mysql"));
    assert_err_code(
        register(&mut registry),
        ErrorCode::ConfigError,
        "duplicate mysql builder registration",
    );

    let db = IsolatedDb::new("registry").await;
    let cfg = StoreConfig {
        store_type: STORE_TYPE.into(),
        store_props: BTreeMap::from([
            (DSN_KEY.into(), json!(db.go_dsn())),
            (POLL_INTERVAL_KEY.into(), json!("50ms")),
            (QUERY_TIMEOUT_KEY.into(), json!("5s")),
        ]),
    };
    let manager = registry.new_store(&cfg).await.expect("registry new_store");
    assert_eq!(manager.store_type(), "mysql");
    assert!(manager.require_watch());
    assert!(manager.as_health_checker().is_some());
    assert!(manager.as_discover_manager().is_none());
    assert!(manager.as_gate_provider().is_none());

    // Direct StoreBuilder::new_store trait method
    let via_trait = builder
        .new_store(&cfg.store_props)
        .await
        .expect("StoreBuilder::new_store");
    assert_eq!(via_trait.store_type(), "mysql");
    db.cleanup().await;
}

#[tokio::test]
async fn invalid_configurations_and_secret_redaction() {
    let secret = "super-secret-password-99";
    let invalid_configs: Vec<BTreeMap<String, serde_json::Value>> = vec![
        BTreeMap::new(),
        BTreeMap::from([(DSN_KEY.into(), json!(12))]),
        BTreeMap::from([(DSN_KEY.into(), json!(""))]),
        BTreeMap::from([(DSN_KEY.into(), json!(format!("bad-{secret}")))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!(format!("user:{secret}@tcp(localhost:3306)/")),
        )]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!(format!("mysql://user:{secret}@localhost:3306/")),
        )]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!(format!("mysql://user:{secret}@localhost:3306/db#frag")),
        )]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (INIT_SCHEMA_KEY.into(), json!("wrong"))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (INIT_SCHEMA_KEY.into(), json!(12))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (POLL_INTERVAL_KEY.into(), json!("0s"))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (QUERY_TIMEOUT_KEY.into(), json!(false))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (CONN_MAX_LIFETIME_KEY.into(), json!("not-a-duration"))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (MAX_OPEN_CONNS_KEY.into(), json!(0))]),
        BTreeMap::from([(
            DSN_KEY.into(),
            json!("u:p@tcp(localhost)/db"),
        ), (MAX_IDLE_CONNS_KEY.into(), json!("bad"))]),
    ];

    for (idx, cfg) in invalid_configs.iter().enumerate() {
        let err = assert_err_code(
            MysqlStore::new(cfg).await.map(|_| ()),
            ErrorCode::ConfigError,
            &format!("invalid config #{idx}"),
        );
        assert!(
            !err.to_string().contains(secret),
            "secret leaked in error: {err}"
        );
    }

    // Invalid DSN syntax & query parameters
    let bad_dsns = [
        format!("u:{secret}@badproto(localhost:3306)/db"),
        format!("u:{secret}@tcp(localhost:3306/db"),
        format!("u:{secret}@tcp([::1/db"),
        format!("u:{secret}@tcp([::1]bad)/db"),
        format!("u:{secret}@tcp([not-ip])/db"),
        format!("u:{secret}@tcp(bad host:3306)/db"),
        format!("u:{secret}@tcp(localhost:notport)/db"),
        format!("u:{secret}@tcp(localhost:3306)/db%ZZ"),
        format!("u:{secret}@tcp(localhost:3306)/db?tls=maybe"),
        format!("u:{secret}@tcp(localhost:3306)/db?sslmode=bogus"),
        format!("u:{secret}@tcp(localhost:3306)/db?charset=,,,"),
        format!("u:{secret}@tcp(localhost:3306)/db?parseTime=nope"),
        format!("u:{secret}@tcp(localhost:3306)/db?timeout="),
        format!("u:{secret}@tcp(localhost:3306)/db?readTimeout=bad"),
        format!("mysql://u:{secret}@[not-ipv6]:3306/db"),
    ];
    for dsn in bad_dsns {
        let err = assert_err_code(
            MysqlStore::new(&BTreeMap::from([(DSN_KEY.into(), json!(dsn))]))
                .await
                .map(|_| ()),
            ErrorCode::ConfigError,
            "invalid DSN variant",
        );
        assert!(
            !err.to_string().contains(secret),
            "secret leaked in DSN parse error: {err}"
        );
    }
}

#[tokio::test]
async fn dsn_formats_tls_collation_and_live_connection_errors() {
    let db = IsolatedDb::new("dsn").await;

    // 1. Go-style DSN with driver parameters, binary collation, pool options, string booleans
    let go_dsn = db.go_dsn_with_query(
        "tls=preferred&charset=utf8mb4,utf8&collation=utf8mb4_0900_bin&parseTime=true&multiStatements=false&interpolateParams=1&clientFoundRows=0&allowNativePasswords=true&allowCleartextPasswords=false&rejectReadOnly=false&checkConnLiveness=true&timeout=5s&readTimeout=5s&writeTimeout=4s&customIgnored=foo",
    );
    let store = MysqlStoreBuilder::new()
        .build(&BTreeMap::from([
            (DSN_KEY.into(), json!(go_dsn)),
            (INIT_SCHEMA_KEY.into(), json!("true")),
            (MAX_OPEN_CONNS_KEY.into(), json!("8")),
            (MAX_IDLE_CONNS_KEY.into(), json!(0)),
            (CONN_MAX_LIFETIME_KEY.into(), json!("2m")),
        ]))
        .await
        .expect("connect with Go-style DSN and utf8mb4_0900_bin");
    store
        .create_service(&Service {
            name: "SvcA".into(),
            ..Service::default()
        })
        .await
        .expect("create SvcA");
    store
        .create_service(&Service {
            name: "svca".into(),
            ..Service::default()
        })
        .await
        .expect("create svca with binary collation");
    assert_eq!(store.get_service_count().await.unwrap(), 2);
    store.close().await.unwrap();

    // 2. mysql:// URL DSN with sslmode, non-binary collation, InitSchema=false
    let url_dsn = db.url_dsn_with_query("ssl-mode=disabled&collation=utf8mb4_bin&timeout=5s");
    let store2 = MysqlStoreBuilder::new()
        .build(&BTreeMap::from([
            (DSN_KEY.into(), json!(url_dsn)),
            (INIT_SCHEMA_KEY.into(), json!(false)),
            (MAX_OPEN_CONNS_KEY.into(), json!(4)),
            (MAX_IDLE_CONNS_KEY.into(), json!(2)),
        ]))
        .await
        .expect("connect with mysql:// URL DSN");
    assert_eq!(store2.get_service_count().await.unwrap(), 2);
    store2.close().await.unwrap();

    // 2b. Plain mysql:// URL DSN without query params
    let plain_url = db.url_dsn();
    let store2b = MysqlStoreBuilder::new()
        .build(&BTreeMap::from([
            (DSN_KEY.into(), json!(plain_url)),
            (INIT_SCHEMA_KEY.into(), json!(false)),
        ]))
        .await
        .expect("connect with plain mysql:// URL DSN");
    assert_eq!(store2b.get_service_count().await.unwrap(), 2);
    store2b.close().await.unwrap();

    // 3. Go-style DSN with tcp4, empty host default (127.0.0.1), and password containing special chars
    let admin = db.admin_pool().await;
    let special_user = format!("sp_special_{}", std::process::id());
    let special_pass = "p@ss:w/rd?1%20+x";
    sqlx::query(&format!(
        "CREATE USER IF NOT EXISTS '{special_user}'@'%' IDENTIFIED BY '{special_pass}'"
    ))
    .execute(&admin)
    .await
    .expect("create special-password user");
    sqlx::query(&format!(
        "GRANT ALL PRIVILEGES ON `{}`.* TO '{special_user}'@'%'",
        db.db_name.replace('`', "``")
    ))
    .execute(&admin)
    .await
    .expect("grant privileges");

    let special_dsn = format!(
        "{special_user}:{special_pass}@tcp4({host}:{port})/{db}?tls=false",
        host = db.base.host,
        port = db.base.port,
        db = db.db_name
    );
    let special_store = MysqlStore::new(&BTreeMap::from([
        (DSN_KEY.into(), json!(special_dsn)),
        (INIT_SCHEMA_KEY.into(), json!("false")),
    ]))
    .await
    .expect("connect with special chars in Go DSN password");
    assert_eq!(special_store.get_service_count().await.unwrap(), 2);
    special_store.close().await.unwrap();

    // 4. Error redaction on live connection failures (wrong password -> 1045, unknown DB -> 1049, closed port -> Io/timeout)
    let wrong_pw = "wrong-secret-password-xyz";
    let bad_auth_dsn = format!(
        "{special_user}:{wrong_pw}@tcp({}:{})/{}",
        db.base.host, db.base.port, db.db_name
    );
    let err_1045 = assert_err_code(
        MysqlStore::new(&BTreeMap::from([
            (DSN_KEY.into(), json!(bad_auth_dsn)),
            (QUERY_TIMEOUT_KEY.into(), json!("2s")),
        ]))
        .await
        .map(|_| ()),
        ErrorCode::StoreError,
        "wrong password",
    );
    assert!(!err_1045.to_string().contains(wrong_pw));
    assert!(!err_1045.to_string().contains(&special_user));

    let unknown_db_dsn = db.base.go_dsn_for("speedle_missing_db_nonexistent", "");
    let err_1049 = assert_err_code(
        MysqlStore::new(&BTreeMap::from([
            (DSN_KEY.into(), json!(unknown_db_dsn)),
            (QUERY_TIMEOUT_KEY.into(), json!("2s")),
        ]))
        .await
        .map(|_| ()),
        ErrorCode::StoreError,
        "unknown database",
    );
    assert!(!err_1049.to_string().contains(&db.base.password));

    let dead_port = unused_port();
    let dead_dsn = format!(
        "u:{wrong_pw}@tcp(127.0.0.1:{dead_port})/speedle_test?timeout=100ms"
    );
    let err_conn = assert_err_code(
        MysqlStore::new(&BTreeMap::from([
            (DSN_KEY.into(), json!(dead_dsn)),
            (INIT_SCHEMA_KEY.into(), json!(false)),
            (QUERY_TIMEOUT_KEY.into(), json!("150ms")),
        ]))
        .await
        .map(|_| ()),
        ErrorCode::StoreError,
        "unreachable port",
    );
    assert!(!err_conn.to_string().contains(wrong_pw));

    // Verify tls=true fails with StoreError without leaking credentials when server lacks verified CA
    let tls_verify_dsn = db.go_dsn_with_query("tls=true&sslca=%2Fnonexistent%2Fca.pem&timeout=500ms");
    let err_tls = assert_err_code(
        MysqlStore::new(&BTreeMap::from([
            (DSN_KEY.into(), json!(tls_verify_dsn)),
            (QUERY_TIMEOUT_KEY.into(), json!("1s")),
        ]))
        .await
        .map(|_| ()),
        ErrorCode::StoreError,
        "tls verify with invalid sslca",
    );
    assert!(!err_tls.to_string().contains(&db.base.password));

    // Cleanup special user
    let _ = sqlx::query(&format!("DROP USER IF EXISTS '{special_user}'@'%'"))
        .execute(&admin)
        .await;
    admin.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn dsn_unix_socket_and_ipv6_parsing_paths() {
    let secret = "unix-secret-77";
    // Non-existent unix socket reaches connect and fails with StoreError, never leaking secret
    for dsn in [
        format!("u:{secret}@unix(/nonexistent/speedle-mysql.sock)/db"),
        format!("u:{secret}@unix()/db"),
        format!("u:{secret}@tcp6([::1]:{})/db?timeout=100ms", unused_port()),
        format!("u:{secret}@tcp([::1])/db?timeout=50ms"),
        format!("tcp(127.0.0.1:{})/db?timeout=50ms", unused_port()),
        format!("mysql://u:{secret}@[::1]:{}/db?tls=skip-verify&sslcert=/no/cert&sslkey=/no/key&socket=/nonexistent/s.sock", unused_port()),
        format!("u:{secret}@/db%2Bname+plus?timeout=50ms"),
    ] {
        let err = assert_err_code(
            MysqlStore::new(&BTreeMap::from([
                (DSN_KEY.into(), json!(dsn)),
                (QUERY_TIMEOUT_KEY.into(), json!("150ms")),
            ]))
            .await
            .map(|_| ()),
            ErrorCode::StoreError,
            "unreachable unix/ipv6/default DSN",
        );
        assert!(!err.to_string().contains(secret));
    }

    // Verify check_health returns Ok(()) on healthy store
    let db = IsolatedDb::new("health_ok").await;
    let store = db.open_store().await;
    store
        .as_health_checker()
        .expect("health checker")
        .check_health()
        .await
        .expect("healthy store check_health");
    store.close().await.unwrap();
    db.cleanup().await;
}
