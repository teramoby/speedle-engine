use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::RootCertStore;
use serde_json::Value;
use speedle_api::{
    pms::{Policy, PolicyStore, Service},
    ErrorCode,
};
use speedle_runtime::{
    cfg::{AsserterConfig, ServerConfig},
    flags::{
        build_client_config, build_server_config, command, flag_to_env, parse_flags,
        parse_flags_with_env, parse_grace_period, StoreParam, DEFAULT_ADS_ENDPOINT,
        DEFAULT_PMS_CONNECT_ENDPOINT, DEFAULT_PMS_ENDPOINT, STORE_PARAMS,
    },
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn env_from<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    move |k| map.get(k).cloned()
}

struct TestPki {
    _dir: tempfile::TempDir,
    ca_cert_path: String,
    server_cert_path: String,
    server_key_path: String,
    client_cert_path: String,
    client_key_path: String,
    ca_der: Vec<u8>,
}

fn generate_test_pki() -> TestPki {
    let dir = tempdir().unwrap();

    let mut ca_params = CertificateParams::new(vec!["speedle-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec!["speedle-client".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let write = |name: &str, data: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    };

    TestPki {
        ca_der: ca_cert.der().to_vec(),
        ca_cert_path: write("ca.pem", &ca_cert.pem()),
        server_cert_path: write("server.pem", &srv_cert.pem()),
        server_key_path: write("server-key.pem", &srv_key.serialize_pem()),
        client_cert_path: write("client.pem", &cli_cert.pem()),
        client_key_path: write("client-key.pem", &cli_key.serialize_pem()),
        _dir: dir,
    }
}

#[test]
fn constants_and_flag_to_env() {
    assert_eq!(DEFAULT_PMS_ENDPOINT, "0.0.0.0:6733");
    assert_eq!(DEFAULT_ADS_ENDPOINT, "0.0.0.0:6734");
    assert_eq!(
        DEFAULT_PMS_CONNECT_ENDPOINT,
        "http://127.0.0.1:6733/policy-mgmt/v1/"
    );
    assert_eq!(flag_to_env("auditlog-max-size"), "SPDL_AUDITLOG_MAX_SIZE");
    assert_eq!(flag_to_env("mongostore_uri"), "SPDL_MONGOSTORE_URI");
    assert_eq!(
        flag_to_env("mongostore_database"),
        "SPDL_MONGOSTORE_DATABASE"
    );
}

#[test]
fn parse_grace_period_valid_and_invalid() {
    let valid = [
        ("", Duration::ZERO),
        ("0", Duration::ZERO),
        ("+0", Duration::ZERO),
        ("50ns", Duration::from_nanos(50)),
        ("100us", Duration::from_micros(100)),
        ("100µs", Duration::from_micros(100)),
        ("100μs", Duration::from_micros(100)),
        ("250ms", Duration::from_millis(250)),
        ("2s", Duration::from_secs(2)),
        ("1.5s", Duration::from_millis(1500)),
        (".5s", Duration::from_millis(500)),
        ("1m30s", Duration::from_secs(90)),
        ("1h2m3s4ms5us6ns", Duration::new(3723, 4_005_006)),
    ];
    for (input, want) in valid {
        assert_eq!(parse_grace_period(input).unwrap(), want, "input={input}");
    }

    for invalid in [
        "-1s",
        "+",
        "10",
        "10xx",
        "forever",
        "invalid",
        "999999999999999999999h",
        "99999999999999999999ns",
    ] {
        let err = parse_grace_period(invalid).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError, "invalid={invalid}");
    }
}

#[test]
fn command_help_and_duplicate_store_flags() {
    let mut cmd = command(STORE_PARAMS).unwrap();
    let help = cmd.render_long_help().to_string();
    for want in [
        "--config-file",
        "--endpoint",
        "--grpc-endpoint",
        "--insecure",
        "--log-level",
        "--store-type",
        "--mongostore_uri",
        "--mongostore_database",
        "SPDL_<FLAG>",
    ] {
        assert!(help.contains(want), "help missing {want}");
    }

    for bad_flag in ["", "help", "version", "endpoint"] {
        let bad = [StoreParam {
            flag: bad_flag,
            key: "k",
            default: "",
            boolean: false,
        }];
        let err = command(&bad).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }
}

#[test]
fn parse_flags_defaults_and_command_line() {
    let params = parse_flags_with_env(
        [
            "speedle",
            "--insecure=true",
            "--log-level=debug",
            "--grpc-endpoint=127.0.0.1:50002",
            "--mongostore_uri=mongodb://mongo:27017",
            "--mongostore_database=customdb",
        ],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([]),
    )
    .unwrap();

    let srv = params.config.server_config.as_ref().unwrap();
    assert_eq!(srv.endpoint, DEFAULT_PMS_ENDPOINT);
    assert_eq!(srv.insecure, "true");
    assert_eq!(params.grpc_endpoint, "127.0.0.1:50002");

    let store = params.config.store_config.as_ref().unwrap();
    assert_eq!(store.store_type, "file");
    assert_eq!(
        store.store_props.get("MongoURI"),
        Some(&Value::String("mongodb://mongo:27017".into()))
    );
    assert_eq!(
        store.store_props.get("MongoDatabase"),
        Some(&Value::String("customdb".into()))
    );

    assert!(params.config.enable_watch);
    assert_eq!(params.config.log_config.as_ref().unwrap().level, "debug");
    let audit = params.config.audit_log_config.as_ref().unwrap();
    assert_eq!(audit.level, "info");
    assert_eq!(audit.formatter, "json");
    assert!(audit.rotation_config.is_none());

    // Public parse_flags wrapper using process env with defaults
    let p = parse_flags(["speedle", "--insecure"], DEFAULT_ADS_ENDPOINT).unwrap();
    assert_eq!(
        p.config.server_config.as_ref().unwrap().endpoint,
        DEFAULT_ADS_ENDPOINT
    );
    assert!(p.config.server_config.as_ref().unwrap().is_insecure().unwrap());
}

#[test]
fn help_and_version_flags_return_config_error() {
    for arg in ["--help", "-h", "--version"] {
        let err = parse_flags_with_env(["speedle", arg], DEFAULT_ADS_ENDPOINT, STORE_PARAMS, env_from([]))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError, "arg={arg}");
    }
}

#[test]
fn precedence_cli_over_env_over_config_over_default() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("mysql.json");
    std::fs::write(
        &cfg_path,
        r#"{
            "storeConfig": {
                "storeType": "mysql",
                "storeProps": {
                    "MySQLDSN": "from-file",
                    "MySQLInitSchema": false,
                    "MySQLPollInterval": "2s",
                    "MongoURI": "mongodb://from-file:27017",
                    "MongoDatabase": "filedb"
                }
            },
            "storeFailureGracePeriod": "2s",
            "dropConditionTokens": true,
            "serverConfig": {
                "endpoint": "10.0.0.1:6733",
                "insecure": "true"
            }
        }"#,
    )
    .unwrap();
    let cfg_str = cfg_path.to_string_lossy().into_owned();

    // 1. Defaults (no config file, no env, no CLI)
    let p = parse_flags_with_env(["speedle"], DEFAULT_PMS_ENDPOINT, STORE_PARAMS, env_from([]))
        .unwrap();
    let props = &p.config.store_config.as_ref().unwrap().store_props;
    assert_eq!(props.get("MySQLDSN"), Some(&Value::String("".into())));
    assert_eq!(
        props.get("MySQLInitSchema"),
        Some(&Value::String("true".into()))
    );
    assert_eq!(
        props.get("MySQLPollInterval"),
        Some(&Value::String("1s".into()))
    );
    assert_eq!(p.config.store_failure_grace_period, "0s");
    assert!(!p.config.drop_condition_tokens);
    assert!(p.config.enable_watch);

    // 2. Config file overrides defaults (note enableWatch defaults to false when config file used)
    let p = parse_flags_with_env(
        ["speedle", "-k", &cfg_str],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([]),
    )
    .unwrap();
    assert!(!p.config.enable_watch);
    assert!(p.config.drop_condition_tokens);
    assert_eq!(p.config.store_failure_grace_period, "2s");
    let props = &p.config.store_config.as_ref().unwrap().store_props;
    assert_eq!(props.get("MySQLDSN"), Some(&Value::String("from-file".into())));
    assert_eq!(
        props.get("MySQLInitSchema"),
        Some(&Value::String("false".into()))
    );
    assert_eq!(
        props.get("MySQLPollInterval"),
        Some(&Value::String("2s".into()))
    );
    assert_eq!(
        props.get("MongoURI"),
        Some(&Value::String("mongodb://from-file:27017".into()))
    );
    assert_eq!(
        props.get("MongoDatabase"),
        Some(&Value::String("filedb".into()))
    );

    // 3. SPDL_* env overrides config file
    let p = parse_flags_with_env(
        ["speedle", "--config-file", &cfg_str],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([
            ("SPDL_MYSQLSTORE_DSN", "from-env"),
            ("SPDL_MYSQLSTORE_POLL_INTERVAL", "3s"),
            ("SPDL_MONGOSTORE_URI", "mongodb://from-env:27017"),
            ("SPDL_MONGOSTORE_DATABASE", "envdb"),
            ("SPDL_STORE_FAILURE_GRACE_PERIOD", "3s"),
            ("SPDL_DROP_CONDITION_TOKENS", "false"),
            ("SPDL_ENDPOINT", "127.0.0.1:9999"),
            ("SPDL_GRPC_ENDPOINT", "127.0.0.1:50003"),
        ]),
    )
    .unwrap();
    let props = &p.config.store_config.as_ref().unwrap().store_props;
    assert_eq!(props.get("MySQLDSN"), Some(&Value::String("from-env".into())));
    assert_eq!(
        props.get("MySQLPollInterval"),
        Some(&Value::String("3s".into()))
    );
    assert_eq!(
        props.get("MongoURI"),
        Some(&Value::String("mongodb://from-env:27017".into()))
    );
    assert_eq!(
        props.get("MongoDatabase"),
        Some(&Value::String("envdb".into()))
    );
    assert_eq!(p.config.store_failure_grace_period, "3s");
    assert!(!p.config.drop_condition_tokens);
    assert_eq!(
        p.config.server_config.as_ref().unwrap().endpoint,
        "127.0.0.1:9999"
    );
    assert_eq!(p.grpc_endpoint, "127.0.0.1:50003");

    // 4. CLI overrides env and config file (including SPDL_CONFIG_FILE via env)
    let p = parse_flags_with_env(
        [
            "speedle",
            "--mysqlstore-dsn=from-flag",
            "--mysqlstore-init-schema=true",
            "--mongostore_uri=mongodb://from-cli:27017",
            "--mongostore_database=clidb",
            "--store-failure-grace-period=4s",
            "--drop-condition-tokens=true",
            "--endpoint=127.0.0.1:7777",
            "--grpc-endpoint=127.0.0.1:50004",
        ],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([
            ("SPDL_CONFIG_FILE", cfg_str.as_str()),
            ("SPDL_MYSQLSTORE_DSN", "from-env"),
            ("SPDL_MONGOSTORE_URI", "mongodb://from-env:27017"),
            ("SPDL_MONGOSTORE_DATABASE", "envdb"),
            ("SPDL_STORE_FAILURE_GRACE_PERIOD", "3s"),
            ("SPDL_DROP_CONDITION_TOKENS", "false"),
            ("SPDL_ENDPOINT", "127.0.0.1:9999"),
            ("SPDL_GRPC_ENDPOINT", "127.0.0.1:50003"),
        ]),
    )
    .unwrap();
    let props = &p.config.store_config.as_ref().unwrap().store_props;
    assert_eq!(
        props.get("MySQLDSN"),
        Some(&Value::String("from-flag".into()))
    );
    assert_eq!(
        props.get("MySQLInitSchema"),
        Some(&Value::String("true".into()))
    );
    assert_eq!(
        props.get("MongoURI"),
        Some(&Value::String("mongodb://from-cli:27017".into()))
    );
    assert_eq!(
        props.get("MongoDatabase"),
        Some(&Value::String("clidb".into()))
    );
    assert_eq!(p.config.store_failure_grace_period, "4s");
    assert!(p.config.drop_condition_tokens);
    assert_eq!(
        p.config.server_config.as_ref().unwrap().endpoint,
        "127.0.0.1:7777"
    );
    assert_eq!(p.grpc_endpoint, "127.0.0.1:50004");
}

#[test]
fn full_config_file_resolution_and_store_lists() {
    let dir = tempdir().unwrap();
    let full = dir.path().join("full.json");
    std::fs::write(
        &full,
        r#"{
            "storeConfig": {
                "storeType": "etcd",
                "storeProps": {
                    "etcdEndpoint": "e:2379",
                    "insecure": true,
                    "Services": ["books", "orders"],
                    "EmptyNull": null
                }
            },
            "enableWatch": true,
            "serverConfig": {
                "endpoint": "1.2.3.4:5",
                "insecure": "true",
                "enableAuthz": "true",
                "keyPath": "k",
                "certPath": "c",
                "clientCertPath": "cc",
                "forceClientCert": true
            },
            "logConfig": {
                "level": "warn",
                "formatter": "text",
                "setReportCaller": true,
                "rotationConfig": {"filename": "a.log", "maxsize": 1, "maxage": 2, "maxbackups": 3, "compress": true, "localtime": true}
            },
            "auditLogConfig": {
                "level": "info",
                "formatter": "json",
                "setReportCaller": true,
                "rotationConfig": {"filename": "b.log", "maxsize": 4, "maxage": 5, "maxbackups": 6, "compress": true, "localtime": true}
            },
            "asserterWebhookConfig": {
                "endpoint": "https://assert",
                "caCert": "ca",
                "clientCert": "cert",
                "clientKey": "key",
                "httpTimeout": 9,
                "insecureSkipVerify": true
            }
        }"#,
    )
    .unwrap();

    let custom_params = [
        StoreParam {
            flag: "etcd-endpoint",
            key: "etcdEndpoint",
            default: "",
            boolean: false,
        },
        StoreParam {
            flag: "etcd-insecure",
            key: "insecure",
            default: "false",
            boolean: true,
        },
        StoreParam {
            flag: "store-list",
            key: "Services",
            default: "*",
            boolean: false,
        },
        StoreParam {
            flag: "store-null",
            key: "EmptyNull",
            default: "fallback",
            boolean: false,
        },
    ];

    let p = parse_flags_with_env(
        ["speedle", "--config-file", full.to_str().unwrap()],
        DEFAULT_PMS_ENDPOINT,
        &custom_params,
        env_from([]),
    )
    .unwrap();
    let props = &p.config.store_config.as_ref().unwrap().store_props;
    assert_eq!(props.get("etcdEndpoint"), Some(&Value::String("e:2379".into())));
    assert_eq!(props.get("insecure"), Some(&Value::String("true".into())));
    assert_eq!(
        props.get("Services"),
        Some(&Value::String("books,orders".into()))
    );
    assert_eq!(
        props.get("EmptyNull"),
        Some(&Value::String("fallback".into()))
    );

    let log = p.config.log_config.as_ref().unwrap();
    let lrot = log.rotation_config.as_ref().unwrap();
    assert_eq!(lrot.filename, "a.log");
    assert_eq!(lrot.max_size, 1);
    assert_eq!(lrot.max_age, 2);
    assert_eq!(lrot.max_backups, 3);
    assert!(lrot.compress && lrot.local_time);

    let audit = p.config.audit_log_config.as_ref().unwrap();
    let arot = audit.rotation_config.as_ref().unwrap();
    assert_eq!(arot.filename, "b.log");
    assert_eq!(arot.max_backups, 6);
    assert!(arot.compress && arot.local_time && audit.set_report_caller);

    let asserter = p.config.asserter_webhook_config.as_ref().unwrap();
    assert_eq!(asserter.endpoint, "https://assert");
    assert_eq!(asserter.http_timeout, 9);
    assert!(asserter.insecure_skip_verify);

    // Unsupported/non-string storeProps values fail cleanly with ConfigError.
    let bad_list = dir.path().join("bad_list.json");
    std::fs::write(
        &bad_list,
        r#"{"storeConfig":{"storeType":"custom","storeProps":{"Bad":["books",7]}}}"#,
    )
    .unwrap();
    let err = parse_flags_with_env(
        ["speedle", "--config-file", bad_list.to_str().unwrap()],
        DEFAULT_PMS_ENDPOINT,
        &[StoreParam {
            flag: "store-bad",
            key: "Bad",
            default: "",
            boolean: false,
        }],
        env_from([]),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    let bad_type = dir.path().join("bad_type.json");
    std::fs::write(
        &bad_type,
        r#"{"storeConfig":{"storeType":"custom","storeProps":{"Num":3}}}"#,
    )
    .unwrap();
    let err = parse_flags_with_env(
        ["speedle", "--config-file", bad_type.to_str().unwrap()],
        DEFAULT_PMS_ENDPOINT,
        &[StoreParam {
            flag: "store-num",
            key: "Num",
            default: "",
            boolean: false,
        }],
        env_from([]),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ConfigError);
}

#[test]
fn invalid_flag_values_and_missing_config_file() {
    let dir = tempdir().unwrap();
    let bad_json = dir.path().join("bad.json");
    std::fs::write(&bad_json, "{").unwrap();

    let err = parse_flags_with_env(
        ["speedle", "--config-file", bad_json.to_str().unwrap()],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([]),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    let missing = dir.path().join("missing.json");
    let err = parse_flags_with_env(
        ["speedle"],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([("SPDL_CONFIG_FILE", missing.to_str().unwrap())]),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    for bad_args in [
        vec!["speedle", "--drop-condition-tokens=ture"],
        vec!["speedle", "--insecure=maybe"],
        vec!["speedle", "--enable-authz=maybe"],
        vec!["speedle", "--force-client-cert=maybe"],
        vec!["speedle", "--store-failure-grace-period=-1s"],
        vec!["speedle", "--store-failure-grace-period=forever"],
        vec!["speedle", "--log-filename=a.log", "--log-maxsize=abc"],
        vec!["speedle", "--asserter-endpoint=http://a", "--asserter-client-timeout=xyz"],
        vec!["speedle", "--etcdstore-isembedded=maybe"],
    ] {
        let err = parse_flags_with_env(bad_args, DEFAULT_PMS_ENDPOINT, STORE_PARAMS, env_from([]))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ConfigError);
    }

    // Invalid boolean via env also names option and value.
    let err = parse_flags_with_env(
        ["speedle"],
        DEFAULT_PMS_ENDPOINT,
        STORE_PARAMS,
        env_from([("SPDL_DROP_CONDITION_TOKENS", "1true")]),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ConfigError);
    assert!(err.to_string().contains("drop-condition-tokens"));
    assert!(err.to_string().contains("1true"));
}

#[test]
fn validate_flags_and_http_server_config_and_evaluator_options() {
    let valid_cases = [
        ServerConfig {
            insecure: "true".into(),
            ..Default::default()
        },
        ServerConfig {
            insecure: "FALSE".into(),
            enable_authz: "1".into(),
            cert_path: "c".into(),
            key_path: "k".into(),
            client_cert_path: "ca".into(),
            force_client_cert: true,
            ..Default::default()
        },
        ServerConfig {
            insecure: "".into(),
            cert_path: "c".into(),
            key_path: "k".into(),
            ..Default::default()
        },
    ];
    for srv in &valid_cases {
        assert!(srv.validate().is_ok());
    }

    let invalid_cases = [
        ServerConfig {
            insecure: "maybe".into(),
            ..Default::default()
        },
        ServerConfig {
            insecure: "true".into(),
            enable_authz: "maybe".into(),
            ..Default::default()
        },
        ServerConfig {
            insecure: "false".into(),
            ..Default::default()
        },
        ServerConfig {
            insecure: "false".into(),
            cert_path: "c".into(),
            key_path: "k".into(),
            force_client_cert: true,
            ..Default::default()
        },
    ];
    for srv in &invalid_cases {
        assert_eq!(srv.validate().unwrap_err().code(), ErrorCode::ConfigError);
    }

    // Parameters::validate_flags & http_server_config (insecure)
    let mut params = parse_flags_with_env(
        [
            "speedle",
            "--insecure=t",
            "--endpoint=127.0.0.1:0",
            "--asserter-endpoint=https://assert.example",
        ],
        DEFAULT_ADS_ENDPOINT,
        STORE_PARAMS,
        env_from([]),
    )
    .unwrap();
    params.validate_flags().unwrap();
    let http_cfg = params.http_server_config().unwrap();
    assert!(http_cfg.tls.is_none());
    assert_eq!(http_cfg.read_header_timeout, Duration::from_secs(10));
    assert_eq!(http_cfg.read_timeout, Duration::from_secs(30));
    assert_eq!(http_cfg.write_timeout, Duration::from_secs(60));
    assert_eq!(http_cfg.idle_timeout, Duration::from_secs(120));
    assert_eq!(http_cfg.max_header_bytes, 1 << 20);
    assert_eq!(http_cfg.allowed_origins, &["*"]);
    assert!(http_cfg.allowed_methods.contains(&"POST"));

    // Config::evaluator_options with webhook asserter
    let opts = params.config.evaluator_options().unwrap();
    assert!(opts.token_asserter.is_some());
    assert!(opts.enable_watch);

    // Missing server_config error path
    params.config.server_config = None;
    assert_eq!(
        params.validate_flags().unwrap_err().code(),
        ErrorCode::ConfigError
    );

    // Verify evaluator compiles empty policy store with resolved options
    let eval = speedle_eval::new_from_policy_store_with_options(
        PolicyStore {
            services: vec![Service {
                name: "s".into(),
                policies: vec![Policy {
                    id: "p".into(),
                    effect: "grant".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        },
        speedle_eval::EvaluatorOptions {
            enable_watch: false,
            ..opts
        },
    );
    assert!(eval.is_ok());
}

#[test]
fn tls_build_server_and_client_config_errors_and_modes() {
    let pki = generate_test_pki();
    let bad_pem = pki._dir.path().join("bad.pem");
    std::fs::write(&bad_pem, "not a certificate").unwrap();
    let bad_pem_str = bad_pem.to_string_lossy().into_owned();
    let corrupt_pem = pki._dir.path().join("corrupt.pem");
    std::fs::write(
        &corrupt_pem,
        "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let corrupt_pem_str = corrupt_pem.to_string_lossy().into_owned();
    let missing = pki._dir.path().join("missing.pem");
    let missing_str = missing.to_string_lossy().into_owned();

    // Insecure returns None
    assert!(build_server_config(&ServerConfig {
        insecure: "true".into(),
        ..Default::default()
    })
    .unwrap()
    .is_none());

    // Secure modes: no client CA, optional client CA, required client CA
    for (client_ca, force) in [
        ("", false),
        (pki.ca_cert_path.as_str(), false),
        (pki.ca_cert_path.as_str(), true),
    ] {
        let srv = build_server_config(&ServerConfig {
            insecure: "false".into(),
            cert_path: pki.server_cert_path.clone(),
            key_path: pki.server_key_path.clone(),
            client_cert_path: client_ca.into(),
            force_client_cert: force,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
        assert_eq!(srv.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    // Server error cases: invalid client CA, missing client CA, empty cert PEM, missing key, cert passed as key
    for srv_cfg in [
        ServerConfig {
            cert_path: pki.server_cert_path.clone(),
            key_path: pki.server_key_path.clone(),
            client_cert_path: bad_pem_str.clone(),
            ..Default::default()
        },
        ServerConfig {
            cert_path: pki.server_cert_path.clone(),
            key_path: pki.server_key_path.clone(),
            client_cert_path: missing_str.clone(),
            ..Default::default()
        },
        ServerConfig {
            cert_path: bad_pem_str.clone(),
            key_path: pki.server_key_path.clone(),
            ..Default::default()
        },
        ServerConfig {
            cert_path: pki.server_cert_path.clone(),
            key_path: pki.server_cert_path.clone(),
            ..Default::default()
        },
        ServerConfig {
            cert_path: pki.server_cert_path.clone(),
            key_path: missing_str.clone(),
            ..Default::default()
        },
        ServerConfig {
            cert_path: corrupt_pem_str,
            key_path: pki.server_key_path.clone(),
            ..Default::default()
        },
    ] {
        assert_eq!(
            build_server_config(&srv_cfg).unwrap_err().code(),
            ErrorCode::ConfigError
        );
    }

    // Client config validation
    assert_eq!(
        build_client_config(
            &AsserterConfig {
                insecure_skip_verify: true,
                ..Default::default()
            },
            RootCertStore::empty()
        )
        .unwrap_err()
        .code(),
        ErrorCode::ConfigError
    );

    assert_eq!(
        build_client_config(&AsserterConfig::default(), RootCertStore::empty())
            .unwrap_err()
            .code(),
        ErrorCode::ConfigError
    );

    // Mismatched client cert/key
    for cfg in [
        AsserterConfig {
            ca_cert: pki.ca_cert_path.clone(),
            client_cert: pki.client_cert_path.clone(),
            ..Default::default()
        },
        AsserterConfig {
            ca_cert: pki.ca_cert_path.clone(),
            client_key: pki.client_key_path.clone(),
            ..Default::default()
        },
        AsserterConfig {
            ca_cert: missing_str,
            ..Default::default()
        },
        AsserterConfig {
            ca_cert: pki.ca_cert_path.clone(),
            client_cert: pki.client_cert_path.clone(),
            client_key: bad_pem_str,
            ..Default::default()
        },
    ] {
        assert_eq!(
            build_client_config(&cfg, RootCertStore::empty())
                .unwrap_err()
                .code(),
            ErrorCode::ConfigError
        );
    }

    // default_roots used when ca_cert is empty
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_der.clone().into()).unwrap();
    assert!(build_client_config(&AsserterConfig::default(), roots).is_ok());
}

#[tokio::test]
async fn live_tls_and_mtls_handshake_with_rcgen_certs() {
    let pki = generate_test_pki();

    let server_tls = build_server_config(&ServerConfig {
        insecure: "false".into(),
        cert_path: pki.server_cert_path.clone(),
        key_path: pki.server_key_path.clone(),
        client_cert_path: pki.ca_cert_path.clone(),
        force_client_cert: true,
        ..Default::default()
    })
    .unwrap()
    .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        // 1. Accept mTLS client
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();

        // 2. Reject client without client certificate
        let (stream2, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream2).await.is_err());
    });

    // Client with valid mTLS cert succeeds
    let client_tls = build_client_config(
        &AsserterConfig {
            ca_cert: pki.ca_cert_path.clone(),
            client_cert: pki.client_cert_path.clone(),
            client_key: pki.client_key_path.clone(),
            ..Default::default()
        },
        RootCertStore::empty(),
    )
    .unwrap();
    let connector = TlsConnector::from(Arc::new(client_tls));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = "localhost".try_into().unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    tls.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");

    // Client without client cert is rejected by mTLS server
    let unauth_tls = build_client_config(
        &AsserterConfig {
            ca_cert: pki.ca_cert_path.clone(),
            ..Default::default()
        },
        RootCertStore::empty(),
    )
    .unwrap();
    let unauth_connector = TlsConnector::from(Arc::new(unauth_tls));
    let tcp2 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name2 = "localhost".try_into().unwrap();
    let mut tls2 = unauth_connector.connect(server_name2, tcp2).await.unwrap();
    let mut dummy = [0u8; 1];
    assert!(tls2.read(&mut dummy).await.is_err());

    srv_task.await.unwrap();
}
