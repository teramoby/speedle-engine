use crate::common::{assert_err_code, free_port, shared_etcd, unique_prefix};
use serde_json::{json, Value};
use speedle_api::{
    pms::{PolicyStoreManager, ServiceManager, StoreManager},
    ErrorCode,
};
use speedle_runtime::{
    cfg::StoreConfig,
    store_registry::{StoreBuilder, StoreRegistry},
};
use speedle_store_etcd::{
    register, EtcdConfig, EtcdStore, EtcdStoreBuilder, DEFAULT_ENDPOINT, DEFAULT_KEY_PREFIX,
    STORE_TYPE,
};
use std::collections::BTreeMap;

#[tokio::test]
async fn builder_registry_and_params_parity() {
    assert_eq!(STORE_TYPE, "etcd");
    assert_eq!(DEFAULT_ENDPOINT, "localhost:2379");
    assert_eq!(DEFAULT_KEY_PREFIX, "/speedle_ps/");

    let builder = EtcdStoreBuilder::new();
    let _ = format!("{:?}", EtcdStoreBuilder);
    let params = builder.get_store_params();
    let flag_map: BTreeMap<&str, (&str, &str, bool)> = params
        .iter()
        .map(|p| (p.flag, (p.key, p.default, p.boolean)))
        .collect();

    assert_eq!(flag_map.len(), 11);
    assert_eq!(
        flag_map.get("etcdstore-isembedded"),
        Some(&("IsEmbeddedEtcd", "false", true))
    );
    assert_eq!(
        flag_map.get("etcdstore-embeddedDataDir"),
        Some(&("EmbeddedEtcdDataDir", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-endpoint"),
        Some(&("EtcdEndpoint", "localhost:2379", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-keyprefix"),
        Some(&("EtcdKeyPrefix", "/speedle_ps/", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-cert"),
        Some(&("EtcdTLSCertFile", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-key"),
        Some(&("EtcdTLSKeyFile", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-ca"),
        Some(&("EtcdTLSTrustedCAFile", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-allowedCN"),
        Some(&("EtcdTLSAllowedCN", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-serverName"),
        Some(&("EtcdTLSServerName", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-crlFile"),
        Some(&("EtcdTLSCRLFile", "", false))
    );
    assert_eq!(
        flag_map.get("etcdstore-tls-insecureSkipVerify"),
        Some(&("EtcdTLSInsecureSkipVerify", "false", true))
    );

    let mut registry = StoreRegistry::new();
    register(&mut registry).unwrap();
    assert_eq!(registry.store_builders(), vec!["etcd"]);
    assert_eq!(
        registry.get_all_store_params().get("etcdstore-endpoint"),
        Some(&"EtcdEndpoint")
    );
    assert_err_code(
        register(&mut registry),
        ErrorCode::ConfigError,
        "duplicate etcd store registration",
    );

    // Build through StoreRegistry against real etcd using http:// prefix and no trailing slash on key prefix.
    let lease = shared_etcd().await;
    let prefix = unique_prefix("registry").trim_end_matches('/').to_string();
    let cfg = StoreConfig {
        store_type: STORE_TYPE.into(),
        store_props: BTreeMap::from([
            ("EtcdEndpoint".into(), json!(format!("http://{}/", lease.endpoint()))),
            ("EtcdKeyPrefix".into(), json!(prefix)),
        ]),
    };
    let mgr = registry.new_store(&cfg).await.unwrap();
    assert_eq!(mgr.store_type(), "etcd");
    assert!(mgr.as_health_checker().is_some());
    assert!(mgr.as_discover_manager().is_some());
    assert_eq!(mgr.get_service_count().await.unwrap(), 0);
}

#[tokio::test]
async fn config_from_props_keys_flags_aliases_and_bools() {
    let default_cfg = EtcdConfig::default();
    assert_eq!(default_cfg.endpoint, DEFAULT_ENDPOINT);
    assert_eq!(default_cfg.key_prefix, DEFAULT_KEY_PREFIX);
    assert!(!default_cfg.is_embedded);
    assert!(!default_cfg.tls_insecure_skip_verify);

    // Flag names + boolean string variants
    for (val, expected) in [
        (json!(true), true),
        (json!("true"), true),
        (json!("True"), true),
        (json!("TRUE"), true),
        (json!("t"), true),
        (json!("T"), true),
        (json!("1"), true),
        (json!(false), false),
        (json!("false"), false),
        (json!("False"), false),
        (json!("FALSE"), false),
        (json!("f"), false),
        (json!("F"), false),
        (json!("0"), false),
    ] {
        let props = BTreeMap::from([
            ("etcdstore-isembedded".into(), val.clone()),
            ("etcdstore-tls-insecureSkipVerify".into(), val),
        ]);
        let cfg = EtcdConfig::from_props(&props).unwrap();
        assert_eq!(cfg.is_embedded, expected);
        assert_eq!(cfg.tls_insecure_skip_verify, expected);
    }

    // Alias names (stripped -tls- and embedded-datadir)
    let alias_props = BTreeMap::from([
        ("etcdstore-endpoint".into(), json!("127.0.0.1:2379")),
        ("etcdstore-keyprefix".into(), json!("/alias/")),
        ("etcdstore-embedded-datadir".into(), json!("/tmp/ed")),
        ("etcdstore-cert".into(), json!("/tmp/c.pem")),
        ("etcdstore-key".into(), json!("/tmp/k.pem")),
        ("etcdstore-ca".into(), json!("/tmp/ca.pem")),
        ("etcdstore-allowedCN".into(), json!("peer-cn")),
        ("etcdstore-serverName".into(), json!("peer-sni")),
        ("etcdstore-crlFile".into(), json!("/tmp/crl.pem")),
        ("etcdstore-insecureSkipVerify".into(), json!("true")),
    ]);
    let alias_cfg = EtcdConfig::from_props(&alias_props).unwrap();
    assert_eq!(alias_cfg.endpoint, "127.0.0.1:2379");
    assert_eq!(alias_cfg.key_prefix, "/alias/");
    assert_eq!(alias_cfg.embedded_data_dir, "/tmp/ed");
    assert_eq!(alias_cfg.tls_cert_file, "/tmp/c.pem");
    assert_eq!(alias_cfg.tls_key_file, "/tmp/k.pem");
    assert_eq!(alias_cfg.tls_trusted_ca_file, "/tmp/ca.pem");
    assert_eq!(alias_cfg.tls_allowed_cn, "peer-cn");
    assert_eq!(alias_cfg.tls_server_name, "peer-sni");
    assert_eq!(alias_cfg.tls_crl_file, "/tmp/crl.pem");
    assert!(alias_cfg.tls_insecure_skip_verify);

    // Invalid property types / boolean strings
    for bad_props in [
        BTreeMap::from([("IsEmbeddedEtcd".into(), json!("yes"))]),
        BTreeMap::from([("IsEmbeddedEtcd".into(), json!(123))]),
        BTreeMap::from([("EtcdTLSInsecureSkipVerify".into(), json!("maybe"))]),
        BTreeMap::from([("EtcdEndpoint".into(), json!(123))]),
        BTreeMap::from([("EtcdKeyPrefix".into(), json!(true))]),
        BTreeMap::from([("EtcdTLSCertFile".into(), json!([]))]),
    ] {
        assert_err_code(
            EtcdConfig::from_props(&bad_props).map(|_| ()),
            ErrorCode::ConfigError,
            "invalid property value",
        );
    }
}

#[tokio::test]
async fn endpoint_validation_and_post_close_errors() {
    let bad_endpoints = [
        "",
        "   ",
        "127.0.0.1/path",
        "127.0.0.1?q=1",
        "127.0.0.1#frag",
        "user@127.0.0.1:2379",
        "127.0.0.1:2379 extra",
        "127.0.0.1:abc",
        "127.0.0.1:0",
        "127.0.0.1:99999",
        ":2379",
        "::1",
    ];
    for ep in bad_endpoints {
        let cfg = EtcdConfig {
            endpoint: ep.to_string(),
            ..Default::default()
        };
        assert_err_code(
            EtcdStore::connect(cfg).await,
            ErrorCode::ConfigError,
            &format!("invalid endpoint {ep:?}"),
        );
    }

    // Cannot combine plaintext http:// endpoint with TLS options or https://
    assert_err_code(
        EtcdStore::connect(EtcdConfig {
            endpoint: "http://127.0.0.1:2379,https://127.0.0.1:2380".into(),
            ..Default::default()
        })
        .await,
        ErrorCode::ConfigError,
        "mixed http and https endpoints",
    );
    assert_err_code(
        EtcdStore::connect(EtcdConfig {
            endpoint: "http://127.0.0.1:2379".into(),
            tls_insecure_skip_verify: true,
            ..Default::default()
        })
        .await,
        ErrorCode::ConfigError,
        "http endpoint with tls option",
    );

    // Bare hostname and bracketed IPv6 without port default to port 2379 (valid endpoint parsing).
    for ep in ["127.0.0.1", "[::1]"] {
        let store = EtcdStore::connect(EtcdConfig {
            endpoint: ep.into(),
            ..Default::default()
        })
        .await
        .unwrap();
        store.close().await.unwrap();
    }

    // Unreachable plaintext endpoint connects lazily and fails on first RPC with StoreError
    let dead_port = free_port();
    let dead_store = EtcdStore::connect(EtcdConfig {
        endpoint: format!("127.0.0.1:{dead_port}"),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_err_code(
        dead_store.as_health_checker().unwrap().check_health().await,
        ErrorCode::StoreError,
        "unreachable plaintext endpoint health check",
    );
    dead_store.close().await.unwrap();

    // Empty key_prefix defaults to DEFAULT_KEY_PREFIX, and post-close operations fail with StoreError.
    let lease = shared_etcd().await;
    let store = EtcdStoreBuilder::new()
        .build(&BTreeMap::from([
            ("EtcdEndpoint".into(), Value::String(lease.endpoint().into())),
            ("EtcdKeyPrefix".into(), Value::String(String::new())),
        ]))
        .await
        .unwrap();
    let dbg = format!("{store:?}");
    assert!(dbg.contains("EtcdStore"));
    assert!(dbg.contains("closed: false"));

    store.close().await.unwrap();
    assert!(format!("{store:?}").contains("closed: true"));
    // Closing twice is idempotent
    store.close().await.unwrap();

    assert_err_code(
        store.read_policy_store().await,
        ErrorCode::StoreError,
        "read after close",
    );
    assert_err_code(
        store.get_service_count().await,
        ErrorCode::StoreError,
        "count after close",
    );
}
