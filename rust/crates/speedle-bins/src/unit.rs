use crate::{
    ads, dispatch, pms,
    spctl::{
        client::{error_message, validate_token_transport, Client},
        commands::Command,
        config::{self, Config},
        parse_args,
    },
};
use anyhow::Result;
use reqwest::{Method, StatusCode};
use std::{ffi::OsString, fs, io};

#[test]
fn server_flags_and_json_boundaries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("server.json");
    fs::write(
        &file,
        r#"{
      "serverConfig":{"endpoint":"file:1","insecure":"true","grpcEndpoint":"ignored"},
      "storeConfig":{"storeType":"mongodb","storeProps":{"MongoDatabase":"file","EtcdEndpoint":["a","b"]}},
      "funcsvcEndpoint":"https://functions"
    }"#,
    )?;
    for server in [pms::SERVER, ads::SERVER] {
        let defaults = server.parse_with_env([server.name()], |_| None)?;
        assert_eq!(
            defaults.config.server_config.unwrap().endpoint,
            server.default_endpoint()
        );
        let p = server.parse_with_env([server.name(), "-k", file.to_str().unwrap()], |_| None)?;
        assert!(p.grpc_endpoint.is_empty());
        assert_eq!(p.config.server_config.unwrap().endpoint, "file:1");
        let p = server.parse_with_env(
            [
                server.name(),
                "--endpoint=cli:2",
                "--mongostore_database=cli",
            ],
            |k| match k {
                "SPDL_CONFIG_FILE" => Some(file.to_string_lossy().into_owned()),
                "SPDL_ENDPOINT" => Some("env:1".into()),
                "SPDL_MONGOSTORE_DATABASE" => Some("env".into()),
                "SPDL_MONGOSTORE_URI" => Some("mongodb://env".into()),
                "SPDL_GRPC_ENDPOINT" => Some("grpc:3".into()),
                "SPDL_FUNCSVC_ENDPOINT" => Some("ignored".into()),
                _ => None,
            },
        )?;
        p.validate_flags()?;
        assert_eq!(p.grpc_endpoint, "grpc:3");
        assert_eq!(p.config.funcsvc_endpoint, "https://functions");
        assert_eq!(p.config.server_config.unwrap().endpoint, "cli:2");
        let store = p.config.store_config.unwrap();
        assert_eq!(store.store_type, "mongodb");
        assert_eq!(store.store_props["MongoURI"], "mongodb://env");
        assert_eq!(store.store_props["MongoDatabase"], "cli");
        assert_eq!(store.store_props["EtcdEndpoint"], "a,b");
        for invalid in ["--mongostore-uri=x", "--funcsvc-endpoint=x", "--insecure"] {
            assert!(server
                .parse_with_env([server.name(), invalid], |_| None)
                .is_err());
        }
    }
    Ok(())
}

#[test]
fn dispatcher_preserves_argv_and_reports_errors() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        dispatch::run(&[], &mut out, &mut err, |_, _| unreachable!()),
        0
    );
    assert_eq!(out, b"speedle-pms\nspeedle-ads\nspctl\n");
    assert_eq!(
        dispatch::run(&["shell".into()], &mut out, &mut err, |_, _| unreachable!()),
        2
    );
    assert!(err.starts_with(b"unknown command: shell\n"));
    for cmd in dispatch::COMMANDS {
        let args = [OsString::from(cmd), "--help".into()];
        assert_eq!(
            dispatch::run(&args, &mut out, &mut err, |path, argv| {
                assert_eq!(path, format!("/{cmd}"));
                assert_eq!(argv, args);
                Ok(())
            }),
            0
        );
        assert_eq!(
            dispatch::run(&args, &mut out, &mut err, |_, _| Err(io::Error::other(
                "failed"
            ))),
            127
        );
    }
}

#[tokio::test]
async fn settings_precedence_and_private_token() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    fs::write(home.join(".spctlconfig"), "timeout=7s\ncustom=x=y\n")?;
    let cloud = home.join(".speedle");
    fs::write(&cloud, "timeout=8s\n")?;
    let files = config::read_files(home)?;
    assert_eq!(files["timeout"], "8s");
    let cli = parse_args(["spctl", "--skipverify", "config", "--list", "--timeout=9s"])?;
    let cfg = Config::resolve(cli.flags, &files, |k| match k {
        "SPCTL_TIMEOUT" => Some("10s".into()),
        "SPCTL_TOKEN" => Some("example".into()),
        _ => None,
    });
    let mut out = Vec::new();
    assert_eq!(
        cli.command
            .unwrap()
            .execute(&cfg, home, io::empty(), &mut out)
            .await?,
        0
    );
    let text = String::from_utf8(out)?;
    assert!(text.contains("timeout = 9s\ntoken = ********"));
    assert!(!text.contains("example") && !text.contains("filestore-loc"));
    config::save(
        home,
        &[
            "timeout".into(),
            "1s".into(),
            "token".into(),
            "value==".into(),
        ],
    )?;
    let saved = fs::read_to_string(&cloud)?;
    assert_eq!(saved, "token=value==\n");
    assert_eq!(
        fs::read_to_string(home.join(".spctlconfig"))?,
        "custom=x=y\ntimeout=1s\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(cloud.metadata()?.permissions().mode() & 0o777, 0o600);
    }
    assert!(config::save(home, &["token".into(), "one\ntwo".into()]).is_err());
    assert_eq!(saved, fs::read_to_string(cloud)?);
    assert!(config::read_token_from_stdin(&vec![b'x'; 65537][..]).is_err());
    Ok(())
}

#[test]
fn token_transport_and_client_tls() -> Result<()> {
    for endpoint in [
        "http://localhost.",
        "http://127.1.2.3",
        "http://[::1]",
        "https://example.org",
    ] {
        validate_token_transport(&endpoint.parse()?, "demo")?;
    }
    for endpoint in [
        "ftp://localhost",
        "http://example.org",
        "http://localhost.example.org",
        "http://192.0.2.1",
    ] {
        assert!(validate_token_transport(&endpoint.parse()?, "demo").is_err());
    }
    let mut cfg = Config {
        pms_endpoint: "https://localhost".into(),
        token: "demo".into(),
        skipverify: true,
        ..Default::default()
    };
    assert!(Client::new(&cfg).is_err());
    cfg.skipverify = false;
    let dir = tempfile::tempdir()?;
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    cfg.cert = dir.path().join("client.pem").to_string_lossy().into_owned();
    cfg.cacert = cfg.cert.clone();
    fs::write(&cfg.cert, pair.cert.pem())?;
    assert!(Client::new(&cfg).is_err());
    cfg.key = dir.path().join("client.key").to_string_lossy().into_owned();
    fs::write(&cfg.key, pair.key_pair.serialize_pem())?;
    Client::new(&cfg)?;
    Ok(())
}

#[test]
fn request_paths_headers_and_error_guidance() -> Result<()> {
    let client = Client::new(&Config {
        token: "tok".into(),
        skipverify: true,
        ..Default::default()
    })?;
    let req = client.build_request(
        Method::POST,
        &["service", "", "a b", "role-policy"],
        &[("filter", "x y")],
        Some(b"{}".to_vec()),
    )?;
    assert_eq!(
        req.url().as_str(),
        "http://127.0.0.1:6733/policy-mgmt/v1/service/a%20b/role-policy?filter=x+y"
    );
    assert_eq!(req.headers()["authorization"], "Bearer tok");
    assert_eq!(req.headers()["content-type"], "application/json");
    let message = |status, code| {
        error_message(
            status,
            &Method::GET,
            &["service", "missing"],
            code,
            "60",
            "tok",
        )
    };
    assert_eq!(
        message(StatusCode::NOT_FOUND, ""),
        "service missing not found"
    );
    assert_eq!(
        message(StatusCode::BAD_REQUEST, "invalid tok"),
        "400 Bad Request: invalid [redacted]"
    );
    assert_eq!(
        message(StatusCode::UNAUTHORIZED, "unauthorized"),
        "authentication failed (401 Unauthorized): check the API token and endpoint"
    );
    assert!(
        message(StatusCode::TOO_MANY_REQUESTS, "daily_quota_exceeded")
            .ends_with("; Retry-After: 60")
    );
    Ok(())
}

#[tokio::test]
async fn offline_checks_accumulate_failures() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("a.spdl");
    let b = dir.path().join("b.json");
    fs::write(
        &a,
        "[service.a]\n[policy]\ngrant user alice read /book if a >\n",
    )?;
    fs::write(&b, r#"{"services":[{"name":"books"}]}"#)?;
    let cli = parse_args([
        "spctl",
        "check",
        "rolepolicy",
        "grant user alice admin",
        "-f",
        a.to_str().unwrap(),
        "-f",
        b.to_str().unwrap(),
    ])?;
    let mut out = Vec::new();
    let command = cli.command.unwrap();
    assert!(matches!(command, Command::Check { .. }));
    assert_eq!(
        command
            .execute(&Config::default(), dir.path(), io::empty(), &mut out)
            .await?,
        1
    );
    let text = String::from_utf8(out)?;
    assert!(text.starts_with("rolepolicy OK\n"));
    assert!(text.contains("a.spdl:3: Invalid condition"));
    assert!(text.contains("b.json: OK, 1 service(s), 0 policies, 0 role policies"));
    Ok(())
}

#[tokio::test]
async fn create_payloads_match_pms_wire_format() -> Result<()> {
    async fn payload(args: &[&str]) -> Result<String> {
        let cli = parse_args(["spctl", "create"].into_iter().chain(args.iter().copied()))?;
        let Some(Command::Create(create)) = cli.command else {
            panic!("expected create")
        };
        Ok(String::from_utf8(create.payload().await?.unwrap())?)
    }
    assert_eq!(
        payload(&["service", "books"]).await?,
        r#"{"name":"books","type":"application"}"#
    );
    assert_eq!(
        payload(&[
            "function",
            "foo",
            "--func-url=https://example.org",
            "--cachable=true",
            "--cache-ttl=60"
        ])
        .await?,
        r#"{"name":"foo","funcURL":"https://example.org","resultCachable":true,"resultTTL":60}"#
    );
    let role = payload(&[
        "rolepolicy",
        "r1",
        "-s",
        "books",
        "-c",
        "grant user alice reader",
    ])
    .await?;
    assert!(role.ends_with('\n'));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&role)?,
        serde_json::json!({
            "id":"","name":"r1","effect":"grant","roles":["reader"],"principals":["user:alice"]
        })
    );
    let policy = payload(&[
        "policy",
        "p1",
        "-s",
        "books",
        "-c",
        "grant role reader read /x if a > 1",
    ])
    .await?;
    assert!(policy.contains("a > 1"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&policy)?["principals"],
        serde_json::json!([["role:reader"]])
    );
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("books.spdl");
    fs::write(
        &file,
        "[service.books]\n[policy]\ngrant user alice read /book\n",
    )?;
    let service = payload(&["service", "books", "-l", file.to_str().unwrap()]).await?;
    let all = payload(&["service", "-l", file.to_str().unwrap()]).await?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&service)?["name"],
        "books"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&all)?[0]["name"],
        "books"
    );
    Ok(())
}
