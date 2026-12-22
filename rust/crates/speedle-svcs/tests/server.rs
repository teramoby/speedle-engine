//! Ports pkg/svcs/pmsrest/tls_test.sh, pkg/svcs/adsrest/ads_server_test.go and
//! the cmd/speedle-{pms,ads} start-up contracts: real TCP listeners for REST
//! and gRPC, insecure/TLS/mTLS, configuration and bind failures, logging,
//! token assertion webhooks, gates and graceful shutdown.
mod common;

use common::{params, pki, TestGate};
use serde_json::{json, Value};
use speedle_svcs::{
    ads_pb, pms_pb, start_ads_server, start_ads_server_with_options, start_pms_server,
    start_pms_server_with_options, ServerOptions,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

struct Running {
    http: SocketAddr,
    grpc: Option<SocketAddr>,
    stop: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}
impl Running {
    async fn stop(self) -> anyhow::Result<()> {
        self.stop.cancel();
        tokio::time::timeout(Duration::from_secs(20), self.task)
            .await
            .expect("server did not stop")
            .unwrap()
    }
}
async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
async fn start(ads: bool, args: Vec<String>, grpc: bool, mut opts: ServerOptions) -> Running {
    let http = listener().await;
    let http_addr = http.local_addr().unwrap();
    opts.http_listener = Some(http);
    let mut grpc_addr = None;
    if grpc {
        let l = listener().await;
        grpc_addr = Some(l.local_addr().unwrap());
        opts.grpc_listener = Some(l);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let params = params(&args);
    let stop = CancellationToken::new();
    let signal = stop.clone();
    let task = tokio::spawn(async move {
        let shutdown = signal.cancelled_owned();
        if ads {
            start_ads_server_with_options(&params, opts, shutdown).await
        } else {
            start_pms_server_with_options(&params, opts, shutdown).await
        }
    });
    Running {
        http: http_addr,
        grpc: grpc_addr,
        stop,
        task,
    }
}
fn store_args(dir: &tempfile::TempDir) -> Vec<String> {
    vec![
        "--insecure=true".into(),
        format!(
            "--filestore-loc={}",
            dir.path().join("policies.json").display()
        ),
    ]
}
async fn raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    // Peers may reset the connection after rejecting a request.
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// PMS over REST and gRPC on real sockets, with a file log.
#[tokio::test]
async fn pms_server_rest_and_grpc() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pms.log");
    let mut args = store_args(&dir);
    args.push("--log-level=info".into());
    args.push("--log-formatter=json".into());
    args.push(format!("--log-filename={}", log.display()));
    let server = start(false, args, true, ServerOptions::default()).await;
    let base = format!("http://{}/policy-mgmt/v1", server.http);
    let client = reqwest::Client::new();
    let created: Value = client
        .post(format!("{base}/service"))
        .json(&json!({"name":"svc"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["name"], "svc");

    let channel =
        tonic::transport::Channel::from_shared(format!("http://{}", server.grpc.unwrap()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut grpc = pms_pb::policy_manager_client::PolicyManagerClient::new(channel);
    let services = grpc
        .query_services(pms_pb::ServiceQueryRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(services.services[0].name, "svc");
    // HTTP/1 requests on the gRPC port are rejected (h2-only endpoint).
    let reply = raw_http(
        server.grpc.unwrap(),
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(!reply.starts_with("HTTP/1.1 200"), "{reply}");
    // Malformed requests close the connection without stopping the server.
    let reply = raw_http(server.http, "NOT HTTP\r\n\r\n").await;
    assert!(
        reply.is_empty() || reply.starts_with("HTTP/1.1 400"),
        "{reply}"
    );
    let list: Value = client
        .get(format!("{base}/service"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    drop(grpc);
    server.stop().await.unwrap();

    let line = std::fs::read_to_string(&log).unwrap();
    let record: Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
    assert_eq!(record["msg"], "Speedle listening");
    assert!(record["http"].as_str().unwrap().starts_with("127.0.0.1:"));
    assert!(record["grpc"].as_str().unwrap().starts_with("127.0.0.1:"));
}

/// The plain entry points bind from flags and stop when shutdown completes.
#[tokio::test]
async fn default_entry_points_bind_flag_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = store_args(&dir);
    args.push("--endpoint=127.0.0.1:0".into());
    args.push("--grpc-endpoint=127.0.0.1:0".into());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let p = params(&args);
    start_pms_server(&p, async {}).await.unwrap();
    start_ads_server(&p, async {}).await.unwrap();
    // Embedders may omit the log and audit sections entirely.
    let mut bare = p.clone();
    bare.config.log_config = None;
    bare.config.audit_log_config = None;
    start_ads_server(&bare, async {}).await.unwrap();
}

#[tokio::test]
async fn ads_server_rest_grpc_gate_and_audit() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("policies.json"),
        serde_json::to_vec(&common::policy_store()).unwrap(),
    )
    .unwrap();
    let audit = dir.path().join("audit.log");
    let mut args = store_args(&dir);
    args.push(format!("--auditlog-filename={}", audit.display()));
    let opts = ServerOptions {
        gate: Some(Arc::new(TestGate)),
        ..Default::default()
    };
    let server = start(true, args, true, opts).await;
    let base = format!("http://{}/authz-check/v1", server.http);
    let client = reqwest::Client::new();
    let health = client
        .get(format!("http://{}/healthz", server.http))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    // The gate routes 'demo' as unavailable.
    let response = client
        .post(format!("{base}/is-allowed"))
        .json(
            &json!({"subject":{"principals":[{"type":"user","name":"alice"}]},
            "serviceName":"demo","resource":"doc","action":"read",
            "attributes":[{"name":"level","type":"numeric","value":3}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["retry-after"], "30");
    let local: Value = client
        .post(format!("{base}/is-allowed"))
        .json(&json!({"serviceName":"local"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local["allowed"], false);
    let channel =
        tonic::transport::Channel::from_shared(format!("http://{}", server.grpc.unwrap()))
            .unwrap()
            .connect()
            .await
            .unwrap();
    let mut grpc = ads_pb::evaluator_client::EvaluatorClient::new(channel);
    let reply = grpc
        .get_all_granted_roles(ads_pb::ContextRequest {
            service_name: "forward".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        reply.metadata().get("x-speedle-decision-source").unwrap(),
        "upstream"
    );
    assert_eq!(reply.into_inner().roles, ["up-role"]);
    drop(grpc);
    server.stop().await.unwrap();
    let records = std::fs::read_to_string(&audit).unwrap();
    assert!(records.contains("[AUDIT]IsAllowed"), "{records}");
    assert!(
        records.contains("[AUDIT][gRPC]GetAllGrantedRoles"),
        "{records}"
    );
}

/// pkg/ads.Run: a webhook asserter only contributes principals.
#[tokio::test]
async fn ads_server_webhook_asserter() {
    // An asserter answering with one principal and attributes that must be dropped.
    let hook = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            axum::Json(json!({"principals":[{"type":"user","name":"alice"}],
                "attributes":{"level":0}}))
        }),
    );
    let hook_listener = listener().await;
    let hook_addr = hook_listener.local_addr().unwrap();
    let hook_task = tokio::spawn(async move { axum::serve(hook_listener, hook).await });

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("policies.json"),
        serde_json::to_vec(&common::policy_store()).unwrap(),
    )
    .unwrap();
    let mut args = store_args(&dir);
    args.push(format!("--asserter-endpoint=http://{hook_addr}/"));
    let server = start(true, args, false, ServerOptions::default()).await;
    let body = json!({"subject":{"tokenType":"bearer","token":"t"},
        "serviceName":"demo","resource":"doc","action":"read",
        "attributes":[{"name":"level","type":"numeric","value":2}]});
    let response = reqwest::Client::new()
        .post(format!("http://{}/authz-check/v1/is-allowed", server.http))
        .json(&body)
        .send()
        .await
        .unwrap();
    let headers = response.headers().clone();
    let decision: Value = response.json().await.unwrap();
    assert_eq!(decision["allowed"], true, "{decision}");
    assert_eq!(headers["speedle-principals"], "alice");
    server.stop().await.unwrap();
    hook_task.abort();
}

/// tls_test.sh and tls_test-force-client-cert.sh.
#[tokio::test]
async fn tls_and_mutual_tls() {
    let pki = pki();
    let dir = tempfile::tempdir().unwrap();
    let loc = format!("--filestore-loc={}", dir.path().join("p.json").display());
    let ca = reqwest::Certificate::from_pem(&std::fs::read(&pki.ca).unwrap()).unwrap();
    let client = |identity: Option<reqwest::Identity>, addr: SocketAddr| {
        let mut b = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(ca.clone())
            .resolve("localhost", addr);
        if let Some(id) = identity {
            b = b.identity(id);
        }
        b.build().unwrap()
    };
    // Server-side TLS only.
    let server = start(
        false,
        vec![
            loc.clone(),
            format!("--cert={}", pki.server_cert),
            format!("--key={}", pki.server_key),
        ],
        false,
        ServerOptions::default(),
    )
    .await;
    let url = format!(
        "https://localhost:{}/policy-mgmt/v1/service",
        server.http.port()
    );
    let list: Value = client(None, server.http)
        .get(&url)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list, json!([]));
    // Plain HTTP against a TLS listener fails the handshake.
    let reply = raw_http(server.http, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(!reply.contains("200 OK"));
    server.stop().await.unwrap();

    // Mutual TLS: a client certificate is required.
    let server = start(
        false,
        vec![
            loc,
            format!("--cert={}", pki.server_cert),
            format!("--key={}", pki.server_key),
            format!("--client-cert={}", pki.ca),
            "--force-client-cert=true".into(),
        ],
        false,
        ServerOptions::default(),
    )
    .await;
    let url = format!(
        "https://localhost:{}/policy-mgmt/v1/service",
        server.http.port()
    );
    assert!(client(None, server.http).get(&url).send().await.is_err());
    let mut pem = std::fs::read(&pki.client_cert).unwrap();
    pem.extend(std::fs::read(&pki.client_key).unwrap());
    let identity = reqwest::Identity::from_pem(&pem).unwrap();
    let response = client(Some(identity), server.http)
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    // A TCP client that never starts the handshake is dropped on shutdown.
    let idle = TcpStream::connect(server.http).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    server.stop().await.unwrap();
    drop(idle);
}

/// In-flight requests past the shutdown timeout are aborted.
#[tokio::test]
async fn shutdown_timeout_aborts_stuck_connections() {
    let dir = tempfile::tempdir().unwrap();
    let opts = ServerOptions {
        shutdown_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let server = start(true, store_args(&dir), false, opts).await;
    let mut stuck = TcpStream::connect(server.http).await.unwrap();
    stuck
        .write_all(
            b"POST /authz-check/v1/is-allowed HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
    // A second, completed connection lets the accept loop reap a finished task.
    let reply = raw_http(
        server.http,
        "GET /readyz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let _ = raw_http(
        server.http,
        "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    server.stop().await.unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(150), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    drop(stuck);
}

fn err_text(e: anyhow::Error) -> String {
    format!("{e:#}")
}

/// Configuration, store and bind failures are reported before serving.
#[tokio::test]
async fn startup_failures() {
    let dir = tempfile::tempdir().unwrap();
    let base = store_args(&dir);
    let p = |extra: &[&str]| {
        let mut args: Vec<&str> = base.iter().map(String::as_str).collect();
        args.extend_from_slice(extra);
        params(&args)
    };
    let never = std::future::pending::<()>;

    let zero = ServerOptions {
        shutdown_timeout: Duration::ZERO,
        ..Default::default()
    };
    let e = start_pms_server_with_options(&p(&[]), zero, never())
        .await
        .unwrap_err();
    assert!(err_text(e).contains("shutdown timeout must be positive"));

    let mut missing = p(&[]);
    missing.config.store_config = None;
    let e = start_pms_server(&missing, never()).await.unwrap_err();
    assert!(err_text(e).contains("missing store configuration"));

    let e = start_pms_server(&p(&["--store-type=nope"]), never())
        .await
        .unwrap_err();
    assert!(!err_text(e).is_empty());

    let taken = listener().await;
    let addr = taken.local_addr().unwrap().to_string();
    let e = start_pms_server(&p(&[&format!("--endpoint={addr}")]), never())
        .await
        .unwrap_err();
    assert!(
        err_text(e).contains(&format!("failed to listen on endpoint {addr}")),
        "bind failure"
    );
    let e = start_pms_server(
        &p(&["--endpoint=127.0.0.1:0", &format!("--grpc-endpoint={addr}")]),
        never(),
    )
    .await
    .unwrap_err();
    assert!(err_text(e).contains("failed to listen on endpoint"));

    let e = start_pms_server(
        &p(&[
            "--insecure=false",
            "--cert=/missing/cert.pem",
            "--key=/missing/key.pem",
        ]),
        never(),
    )
    .await
    .unwrap_err();
    assert!(!err_text(e).is_empty());

    let e = start_pms_server(&p(&["--log-level=loud"]), never())
        .await
        .unwrap_err();
    assert!(err_text(e).contains("loud"), "log level");

    // ADS-specific failures.
    let e = start_ads_server(&p(&["--auditlog-level=loud"]), never())
        .await
        .unwrap_err();
    assert!(err_text(e).contains("loud"), "audit level");
    let mut grace = p(&[]);
    grace.config.store_failure_grace_period = "soon".into();
    assert!(start_ads_server(&grace, never()).await.is_err());
    let zero = ServerOptions {
        shutdown_timeout: Duration::ZERO,
        ..Default::default()
    };
    assert!(start_ads_server_with_options(&p(&[]), zero, never())
        .await
        .is_err());

    let corrupt = tempfile::tempdir().unwrap();
    let path = corrupt.path().join("bad.json");
    std::fs::write(&path, "{not json").unwrap();
    let args = [
        "--insecure=true".to_string(),
        format!("--filestore-loc={}", path.display()),
    ];
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(start_ads_server(&params(&args), never()).await.is_err());
}

/// Run errors after the evaluator is built still close it.
#[tokio::test]
async fn ads_run_failure_after_evaluator() {
    let dir = tempfile::tempdir().unwrap();
    let taken = listener().await;
    let addr = taken.local_addr().unwrap().to_string();
    let mut args = store_args(&dir);
    args.push(format!("--endpoint={addr}"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let e = start_ads_server(&params(&args), std::future::pending())
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("failed to listen"));
}

/// A store supplied through the options is used instead of the flags.
#[tokio::test]
async fn supplied_store_overrides_flags() {
    let store: Arc<dyn speedle_api::pms::PolicyStoreManager> =
        Arc::new(common::MockStore::default());
    let mut p = params(&["--insecure=true", "--store-type=nope"]);
    p.config.store_config = None;
    let opts = ServerOptions {
        store: Some(store),
        http_listener: Some(listener().await),
        ..Default::default()
    };
    start_pms_server_with_options(&p, opts, async {})
        .await
        .unwrap();
}
