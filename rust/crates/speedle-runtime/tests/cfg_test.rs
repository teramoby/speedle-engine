use serde_json::Value;
use speedle_api::ErrorCode;
use speedle_runtime::cfg::{
    load_config_from_file, load_store_config_from_file, parse_config_json, AsserterConfig,
    AuditConfig, Config, LogConfig, RotationConfig, ServerConfig, StoreConfig,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use tempfile::tempdir;

fn go_cfg_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../pkg/cfg")
        .join(name)
}

#[test]
fn read_go_config_fixtures() {
    let file_cfg = load_config_from_file(go_cfg_fixture("config_file.json")).unwrap();
    let store = file_cfg.store_config.as_ref().unwrap();
    assert_eq!(store.store_type, "file");
    assert_eq!(
        store.store_props.get("FileLocation"),
        Some(&Value::String("./ps.json".into()))
    );
    assert!(file_cfg.enable_watch);
    let asserter = file_cfg.asserter_webhook_config.as_ref().unwrap();
    assert_eq!(
        asserter.endpoint,
        "https://%idd%.identity.c9dev0.oc9qadev.com/.well-known/idcs-configuration"
    );
    let log = file_cfg.log_config.as_ref().unwrap();
    assert_eq!(log.level, "info");
    assert_eq!(log.formatter, "text");
    let rot = log.rotation_config.as_ref().unwrap();
    assert_eq!(rot.filename, ".speedle.log");
    assert_eq!(rot.max_size, 10);
    assert_eq!(rot.max_backups, 5);
    assert_eq!(rot.max_age, 0);
    assert!(!rot.local_time);
    assert!(!rot.compress);

    let etcd_cfg = load_config_from_file(go_cfg_fixture("config_etcd.json")).unwrap();
    let etcd_store = etcd_cfg.store_config.as_ref().unwrap();
    assert_eq!(etcd_store.store_type, "etcd");
    assert_eq!(
        etcd_store.store_props.get("EtcdEndpoint"),
        Some(&Value::String("localhost:2379".into()))
    );
    assert_eq!(
        etcd_store.store_props.get("EtcdKeyPrefix"),
        Some(&Value::String("/opss_ps/".into()))
    );
    assert_eq!(
        etcd_store.store_props.get("IsEmbeddedEtcd"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        etcd_store.store_props.get("EmbeddedEtcdDataDir"),
        Some(&Value::String("./speedle.etcd".into()))
    );
    assert!(etcd_cfg.enable_watch);
}

#[test]
fn write_and_read_config_round_trip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("myconfig.json");

    let mut props = BTreeMap::new();
    props.insert("FileLocation".into(), Value::String("./ps.json".into()));
    let cfg = Config {
        store_config: Some(StoreConfig {
            store_type: "file".into(),
            store_props: props,
        }),
        ..Default::default()
    };

    let json = serde_json::to_string_pretty(&cfg).unwrap();
    std::fs::write(&path, json).unwrap();

    let read = load_config_from_file(&path).unwrap();
    assert_eq!(read, cfg);
    assert_eq!(
        read.store_config
            .as_ref()
            .unwrap()
            .store_props
            .get("FileLocation"),
        Some(&Value::String("./ps.json".into()))
    );
}

#[test]
fn read_config_and_store_config_errors() {
    let dir = tempdir().unwrap();
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{").unwrap();
    let missing = dir.path().join("missing.json");

    for path in [&bad, &missing] {
        let err = load_config_from_file(path).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
        let err = load_store_config_from_file(path).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    let err = parse_config_json(b"{").unwrap_err();
    assert_eq!(err.code(), ErrorCode::ConfigError);
}

#[test]
fn read_store_config_and_null_props() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("store.json");
    std::fs::write(
        &path,
        r#"{"storeType":"etcd","storeProps":{"etcdEndpoint":"e:1"}}"#,
    )
    .unwrap();
    let conf = load_store_config_from_file(&path).unwrap();
    assert_eq!(conf.store_type, "etcd");
    assert_eq!(
        conf.store_props.get("etcdEndpoint"),
        Some(&Value::String("e:1".into()))
    );

    let cfg = parse_config_json(br#"{"storeConfig":{"storeType":"file","storeProps":null}}"#)
        .unwrap();
    assert!(cfg.store_config.unwrap().store_props.is_empty());
}

#[test]
fn store_config_debug_redacts_secret_values() {
    let mut props = BTreeMap::new();
    props.insert(
        "MySQLDSN".into(),
        Value::String("admin:supersecret@tcp(db:3306)/spdl".into()),
    );
    let sc = StoreConfig {
        store_type: "mysql".into(),
        store_props: props,
    };
    let dbg = format!("{sc:?}");
    assert!(dbg.contains("mysql"), "debug={dbg}");
    assert!(dbg.contains("MySQLDSN"), "debug={dbg}");
    assert!(!dbg.contains("supersecret"), "secret leaked: {dbg}");
}

#[test]
fn asserter_config_json_wire_compatibility() {
    let cases = [
        (
            AsserterConfig::default(),
            r#"{"endpoint":"","caCert":"","clientCert":"","clientKey":"","httpTimeout":0}"#,
        ),
        (
            AsserterConfig {
                endpoint: "https://assertion.example".into(),
                ca_cert: "ca.pem".into(),
                client_cert: "client.pem".into(),
                client_key: "client.key".into(),
                http_timeout: 10,
                insecure_skip_verify: false,
            },
            r#"{"endpoint":"https://assertion.example","caCert":"ca.pem","clientCert":"client.pem","clientKey":"client.key","httpTimeout":10}"#,
        ),
        (
            AsserterConfig {
                endpoint: "https://assertion.example".into(),
                insecure_skip_verify: true,
                ..Default::default()
            },
            r#"{"endpoint":"https://assertion.example","caCert":"","clientCert":"","clientKey":"","httpTimeout":0,"insecureSkipVerify":true}"#,
        ),
    ];

    for (cfg, want) in cases {
        let encoded = serde_json::to_string(&cfg).unwrap();
        assert_eq!(encoded, want);
        let decoded: AsserterConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, cfg);
    }
}

#[test]
fn rotation_and_full_config_aliases_round_trip() {
    let raw = r#"{
        "funcsvcEndpoint": "http://127.0.0.1:9000",
        "storeFailureGracePeriod": "3s",
        "dropConditionTokens": true,
        "serverConfig": {
            "endpoint": "127.0.0.1:8080",
            "insecure": "true",
            "enableAuthz": "true",
            "keyPath": "k.pem",
            "certPath": "c.pem",
            "clientCertPath": "ca.pem",
            "forceClientCert": true
        },
        "logConfig": {
            "level": "warn",
            "formatter": "json",
            "setReportCaller": true,
            "rotationConfig": {
                "Filename": "a.log",
                "MaxSize": 1,
                "MaxBackups": 3,
                "MaxAge": 2,
                "localtime": true,
                "Compress": true
            }
        },
        "auditLogConfig": {
            "level": "info",
            "formatter": "json",
            "rotationConfig": {
                "filename": "b.log",
                "maxsize": 4,
                "maxbackups": 6,
                "maxage": 5,
                "localTime": true,
                "compress": false
            }
        }
    }"#;
    let cfg = parse_config_json(raw).unwrap();
    assert_eq!(cfg.funcsvc_endpoint, "http://127.0.0.1:9000");
    assert_eq!(cfg.store_failure_grace_period, "3s");
    assert!(cfg.drop_condition_tokens);
    let srv: &ServerConfig = cfg.server_config.as_ref().unwrap();
    assert_eq!(srv.endpoint, "127.0.0.1:8080");
    assert!(srv.force_client_cert);
    let log: &LogConfig = cfg.log_config.as_ref().unwrap();
    assert!(log.set_report_caller);
    let rot: &RotationConfig = log.rotation_config.as_ref().unwrap();
    assert_eq!(rot.filename, "a.log");
    assert_eq!(rot.max_size, 1);
    assert_eq!(rot.max_backups, 3);
    assert_eq!(rot.max_age, 2);
    assert!(rot.local_time);
    assert!(rot.compress);
    let audit: &AuditConfig = cfg.audit_log_config.as_ref().unwrap();
    let arot = audit.rotation_config.as_ref().unwrap();
    assert_eq!(arot.filename, "b.log");
    assert!(arot.local_time);
    assert!(!arot.compress);
}
