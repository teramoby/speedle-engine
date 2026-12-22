use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore,
};
use speedle_api::{
    ads::{RequestContext, Subject, PRINCIPAL_TYPE_USER},
    ErrorCode,
};
use speedle_eval::TokenAsserter;
use speedle_runtime::{
    assertion::{
        AssertResponse, AsserterConfig, WebHookAsserter, ALLOWED_IDD_KEY, IDP_TYPE_KEY,
        REQUEST_HEADER_KEY, TOKEN_KEY,
    },
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::Mutex,
};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    headers: BTreeMap<String, String>,
}

#[derive(Clone)]
struct MockReply {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
    delay: Duration,
}

impl MockReply {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            body: body.into(),
            delay: Duration::ZERO,
        }
    }
    fn status(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            body: body.into(),
            delay: Duration::ZERO,
        }
    }
}

async fn handle_http_conn<S, F>(stream: S, handler: Arc<F>, recorded: Arc<Mutex<Vec<RecordedRequest>>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(&RecordedRequest) -> MockReply + Send + Sync,
{
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let rec = RecordedRequest { path, headers };
    recorded.lock().await.push(rec.clone());
    let reply = handler(&rec);
    if !reply.delay.is_zero() {
        tokio::time::sleep(reply.delay).await;
    }
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.status,
        reply.reason,
        reply.body.len()
    );
    let mut stream = reader.into_inner();
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(&reply.body).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

struct MockServer {
    addr: std::net::SocketAddr,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    async fn start_http<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> MockReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = recorded.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = handler.clone();
                let r = rec_clone.clone();
                tokio::spawn(async move {
                    handle_http_conn(stream, h, r).await;
                });
            }
        });
        Self {
            addr,
            recorded,
            _task: task,
        }
    }

    async fn start_tls<F>(tls_cfg: Arc<rustls::ServerConfig>, handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> MockReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(tls_cfg);
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = recorded.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let h = handler.clone();
                let r = rec_clone.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(stream).await {
                        handle_http_conn(tls, h, r).await;
                    }
                });
            }
        });
        Self {
            addr,
            recorded,
            _task: task,
        }
    }

    fn url(&self, scheme: &str, path: &str) -> String {
        format!("{scheme}://localhost:{}{path}", self.addr.port())
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

struct WebhookPki {
    _dir: tempfile::TempDir,
    ca_path: String,
    client_cert_path: String,
    client_key_path: String,
    server_tls: Arc<rustls::ServerConfig>,
}

fn build_webhook_pki(require_client_cert: bool) -> WebhookPki {
    let dir = tempdir().unwrap();

    let mut ca_params = CertificateParams::new(vec!["webhook-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec!["ads-client".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let write = |name: &str, data: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    };

    let ca_path = write("ca.pem", &ca_cert.pem());
    let client_cert_path = write("client.pem", &cli_cert.pem());
    let client_key_path = write("client-key.pem", &cli_key.serialize_pem());

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if require_client_cert {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca_cert.der().to_vec())).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let srv_der = CertificateDer::from(srv_cert.der().to_vec());
    let srv_key_der = PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap();
    let server_tls = Arc::new(
        builder
            .with_single_cert(vec![srv_der], srv_key_der)
            .unwrap(),
    );

    WebhookPki {
        _dir: dir,
        ca_path,
        client_cert_path,
        client_key_path,
        server_tls,
    }
}

#[test]
fn webhook_asserter_configuration_and_headers_validation() {
    assert_eq!(TOKEN_KEY, "x-token");
    assert_eq!(IDP_TYPE_KEY, "x-idp");
    assert_eq!(ALLOWED_IDD_KEY, "x-allowedIDD");
    assert_eq!(REQUEST_HEADER_KEY, "x-ecid");

    // Bad endpoints
    for endpoint in [
        "",
        "ftp://asserter",
        "http://user:pass@asserter",
        "http://a b",
    ] {
        let err = WebHookAsserter::new(&AsserterConfig {
            endpoint: endpoint.into(),
            ..Default::default()
        })
        .err()
        .unwrap();
        assert_eq!(err.code(), ErrorCode::ConfigError, "endpoint={endpoint}");
    }

    // Tenant origin injection rejected
    let err = WebHookAsserter::with_tenant(
        &AsserterConfig {
            endpoint: "http://localhost:8080".into(),
            ..Default::default()
        },
        "@evil.example",
    )
    .err()
    .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    // Missing CA or mismatched client cert/key
    let pki = build_webhook_pki(false);
    let err = WebHookAsserter::new(&AsserterConfig {
        endpoint: "https://localhost".into(),
        ca_cert: "/nonexistent/ca.pem".into(),
        ..Default::default()
    })
    .err()
    .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    let err = WebHookAsserter::new(&AsserterConfig {
        endpoint: "https://localhost".into(),
        insecure_skip_verify: true,
        client_cert: pki.client_cert_path.clone(),
        ..Default::default()
    })
    .err()
    .unwrap();
    assert_eq!(err.code(), ErrorCode::ConfigError);

    // Valid HTTP config and header validation
    let asserter = WebHookAsserter::new(&AsserterConfig {
        endpoint: "http://localhost:8080/assert".into(),
        ..Default::default()
    })
    .unwrap();

    // Reserved forwarding headers rejected
    for reserved in [
        "x-token",
        "x-idp",
        "x-allowedidd",
        "x-ecid",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
    ] {
        let extra = BTreeMap::from([(reserved.to_owned(), "v".to_owned())]);
        let err = asserter.clone().with_headers("", &extra).err().unwrap();
        assert_eq!(err.code(), ErrorCode::ConfigError, "reserved={reserved}");
    }

    // Invalid header name / value
    let bad_name = BTreeMap::from([("bad header".to_owned(), "v".to_owned())]);
    assert_eq!(
        asserter.clone().with_headers("", &bad_name).err().unwrap().code(),
        ErrorCode::ConfigError
    );
    let bad_val = BTreeMap::from([("x-custom".to_owned(), "bad\nval".to_owned())]);
    assert_eq!(
        asserter.clone().with_headers("", &bad_val).err().unwrap().code(),
        ErrorCode::ConfigError
    );
    assert_eq!(
        asserter
            .clone()
            .with_headers("bad\nidd", &BTreeMap::new())
            .err()
            .unwrap()
            .code(),
        ErrorCode::ConfigError
    );

    // Build request checks sensitive token and empty token
    assert_eq!(
        asserter.build_request("", "oidc").unwrap_err().code(),
        ErrorCode::EvalEngineError
    );
    assert_eq!(
        asserter.build_request("bad\ntok", "oidc").unwrap_err().code(),
        ErrorCode::EvalEngineError
    );
    let req = asserter.build_request("secret-tok", "oidc").unwrap();
    let tok_hdr = req.headers().get(TOKEN_KEY).unwrap();
    assert!(tok_hdr.is_sensitive());
    assert_eq!(req.headers().get(IDP_TYPE_KEY).unwrap(), "oidc");
}

#[tokio::test]
async fn http_webhook_assertion_go_parity() {
    let server = MockServer::start_http(|req| {
        if req.path == "/assert" {
            match req.headers.get("x-token").map(String::as_str) {
                None | Some("") => MockReply::status(400, "Bad Request", r#"{"errMessage":"token is empty"}"#),
                Some("test-token") => MockReply::status(400, "Bad Request", r#"{"errCode":400,"errMessage":"invalid token"}"#),
                Some(_) => MockReply::ok(r#"{"principals":[{"type":"user","name":"testUser"}],"attributes":{"dept":"eng"}}"#),
            }
        } else {
            MockReply::status(404, "Not Found", "")
        }
    })
    .await;

    let asserter = WebHookAsserter::new(&AsserterConfig {
        endpoint: server.url("http", "/assert"),
        ..Default::default()
    })
    .unwrap();

    let res = asserter.assert("testtoken", "WERCKER").await.unwrap();
    assert_eq!(res.principals.len(), 1);
    assert_eq!(res.principals[0].name, "testUser");
    assert_eq!(res.principals[0].principal_type, PRINCIPAL_TYPE_USER);
    assert_eq!(res.attributes.get("dept"), Some(&serde_json::json!("eng")));

    // Empty token
    let err = asserter.assert("", "").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);

    // Invalid token -> HTTP 400
    let err = asserter.assert("test-token", "").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);
    assert!(err.to_string().contains("400"), "{err}");
}

#[tokio::test]
async fn https_and_mtls_webhook_with_tenant_and_headers() {
    let pki = build_webhook_pki(true);
    let server = MockServer::start_tls(pki.server_tls.clone(), |_req| {
        MockReply::ok(r#"{"principals":[{"type":"user","name":"alice"}],"attributes":{"tier":2}}"#)
    })
    .await;

    let extra = BTreeMap::from([
        ("X-B".to_owned(), "2".to_owned()),
        ("X-A".to_owned(), "1".to_owned()),
    ]);
    let asserter = WebHookAsserter::with_tenant(
        &AsserterConfig {
            endpoint: server.url("https", "/assert"),
            ca_cert: pki.ca_path.clone(),
            client_cert: pki.client_cert_path.clone(),
            client_key: pki.client_key_path.clone(),
            http_timeout: 5,
            insecure_skip_verify: false,
        },
        "/tenant1",
    )
    .unwrap()
    .with_headers("corp", &extra)
    .unwrap();

    let got = asserter.assert("tok", "oidc").await.unwrap();
    assert_eq!(got.principals.len(), 1);
    assert_eq!(got.principals[0].name, "alice");

    let recs = server.recorded.lock().await;
    assert_eq!(recs.len(), 1);
    let rec = &recs[0];
    assert_eq!(rec.path, "/assert/tenant1");
    assert_eq!(rec.headers.get("x-token").map(String::as_str), Some("tok"));
    assert_eq!(rec.headers.get("x-idp").map(String::as_str), Some("oidc"));
    assert_eq!(
        rec.headers.get("x-allowedidd").map(String::as_str),
        Some("corp")
    );
    assert_eq!(rec.headers.get("x-a").map(String::as_str), Some("1"));
    assert_eq!(rec.headers.get("x-b").map(String::as_str), Some("2"));
    assert_eq!(
        rec.headers.get("x-ecid").map(String::as_str),
        Some("X-A,X-B")
    );
    drop(recs);

    // Also test insecure_skip_verify with client identity over HTTPS mTLS
    let skip_asserter = WebHookAsserter::new(&AsserterConfig {
        endpoint: server.url("https", "/assert"),
        client_cert: pki.client_cert_path.clone(),
        client_key: pki.client_key_path.clone(),
        insecure_skip_verify: true,
        ..Default::default()
    })
    .unwrap();
    let got2 = skip_asserter.assert("tok2", "jwt").await.unwrap();
    assert_eq!(got2.principals[0].name, "alice");
}

#[tokio::test]
async fn webhook_failure_modes_timeout_oversize_json_and_token_asserter_trait() {
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_srv = mode.clone();
    let server = MockServer::start_http(move |_req| match mode_srv.load(Ordering::SeqCst) {
        0 => MockReply::status(401, "Unauthorized", ""),
        1 => MockReply::ok("nope"),
        2 => MockReply::ok(r#"{"errCode":7,"errMessage":"expired"}"#),
        3 => MockReply::ok(vec![b'x'; 1024 * 1024 + 1]),
        4 => MockReply {
            status: 200,
            reason: "OK",
            body: br#"{"principals":null,"attributes":null}"#.to_vec(),
            delay: Duration::from_secs(2),
        },
        _ => MockReply::ok(r#"{"principals":[{"type":"user","name":"bob"}],"attributes":{"k":"v"}}"#),
    })
    .await;

    let asserter = WebHookAsserter::new(&AsserterConfig {
        endpoint: server.url("http", "/"),
        http_timeout: 1,
        ..Default::default()
    })
    .unwrap();

    // 0: 401 status
    mode.store(0, Ordering::SeqCst);
    let err = asserter.assert("tok", "oidc").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);
    assert!(err.to_string().contains("401"));

    // 1: invalid json
    mode.store(1, Ordering::SeqCst);
    let err = asserter.assert("tok", "oidc").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);

    // 2: errCode != 0
    mode.store(2, Ordering::SeqCst);
    let err = asserter.assert("tok", "oidc").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);
    assert!(err.to_string().contains("ErrCode: 7, ErrMsg: expired"));

    // 3: response > 1 MiB
    mode.store(3, Ordering::SeqCst);
    let err = asserter.assert("tok", "oidc").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);
    assert!(err.to_string().contains("exceeds 1 MiB"));

    // 4: timeout (1s timeout vs 2s server delay)
    mode.store(4, Ordering::SeqCst);
    let err = asserter.assert("tok", "oidc").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);

    // 5: TokenAsserter trait implementation
    mode.store(5, Ordering::SeqCst);
    let mut ctx_no_subject = RequestContext::default();
    let err = asserter.assert_token(&mut ctx_no_subject).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::EvalEngineError);

    let mut ctx = RequestContext {
        subject: Some(Subject {
            token: "tok".into(),
            token_type: "oidc".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    asserter.assert_token(&mut ctx).await.unwrap();
    let subj = ctx.subject.as_ref().unwrap();
    assert!(subj.asserted);
    assert_eq!(subj.principals.len(), 1);
    assert_eq!(subj.principals[0].name, "bob");
    assert_eq!(ctx.attributes.get("k"), Some(&serde_json::json!("v")));

    // Already asserted is a no-op (does not hit server again).
    let before_count = server.recorded.lock().await.len();
    asserter.assert_token(&mut ctx).await.unwrap();
    assert_eq!(server.recorded.lock().await.len(), before_count);

    // AssertResponse::decode accepts null principals/attributes
    let decoded = AssertResponse::decode(br#"{"principals":null,"attributes":null}"#).unwrap();
    assert!(decoded.principals.is_empty());
    assert!(decoded.attributes.is_empty());

    // Unreachable endpoint
    let unreachable = WebHookAsserter::new(&AsserterConfig {
        endpoint: "http://127.0.0.1:1".into(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        unreachable.assert("tok", "oidc").await.unwrap_err().code(),
        ErrorCode::EvalEngineError
    );
}
