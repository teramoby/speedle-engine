//! Shared fixtures for the speedle-integrations integration tests: request
//! builders, scripted evaluators, a throwaway PKI and real in-process ADS
//! servers started through `speedle_svcs::start_ads_server_with_options`.
#![allow(dead_code)]

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use speedle_api::{
    ads::{
        Decision, Diagnose, Discover, EvaluationResult, PolicyEvaluator, Principal, Reason,
        RequestContext, Subject,
    },
    pms::Permission,
    ErrorCode, SpeedleError,
};
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

/// Policies served by the real ADS servers.
pub const LIBRARY_SPDL: &str = r#"
[service.library]
[policy]
GRANT USER alice get /books
GRANT USER alice read /tagged IF tag == 'blue'
GRANT ROLE reader read expr:^/docs/.*$
DENY USER mallory get /books
[rolepolicy]
GRANT USER alice reader
GRANT USER bob reader ON expr:^/docs/.*$
"#;

pub fn user(name: &str) -> Subject {
    Subject {
        principals: vec![Principal {
            principal_type: "user".into(),
            name: name.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

pub fn ctx(service: &str, who: &str, action: &str, resource: &str) -> RequestContext {
    RequestContext {
        subject: Some(user(who)),
        service_name: service.into(),
        resource: resource.into(),
        action: action.into(),
        ..Default::default()
    }
}

pub fn library(who: &str, action: &str, resource: &str) -> RequestContext {
    ctx("library", who, action, resource)
}

pub fn eval_from_spdl(spdl: &str) -> speedle_eval::PolicyEvalImpl {
    let store = speedle_pdl::parse_spdl_str(spdl, "test.spdl").expect("valid SPDL");
    speedle_eval::new_from_policy_store(store).expect("valid store")
}

/// A scripted evaluator returning a fixed decision, optionally with an error.
pub struct Scripted {
    pub allowed: bool,
    pub error: bool,
}

impl Scripted {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            error: false,
        }
    }
    pub fn deny() -> Self {
        Self {
            allowed: false,
            error: false,
        }
    }
    /// An evaluator error together with an allow flag. Adapters must not forward.
    pub fn failing() -> Self {
        Self {
            allowed: true,
            error: true,
        }
    }
    fn failure() -> SpeedleError {
        SpeedleError::new(ErrorCode::InvalidRequest, "scripted failure")
    }
}

#[async_trait::async_trait]
impl Discover for Scripted {
    async fn discover(&self, _: &RequestContext) -> Decision {
        Decision::discover(None)
    }
}
#[async_trait::async_trait]
impl Diagnose for Scripted {
    async fn diagnose(&self, _: &RequestContext) -> speedle_api::Result<EvaluationResult> {
        Ok(EvaluationResult::default())
    }
}
#[async_trait::async_trait]
impl PolicyEvaluator for Scripted {
    async fn is_allowed(&self, _: &RequestContext) -> Decision {
        if self.error {
            Decision::with_error(self.allowed, Reason::ErrorInEvaluation, Self::failure())
        } else if self.allowed {
            Decision::allow(Reason::GrantPolicyFound)
        } else {
            Decision::deny(Reason::NoApplicablePolicies)
        }
    }
    async fn get_all_granted_roles(&self, _: &RequestContext) -> speedle_api::Result<Vec<String>> {
        Ok(vec![])
    }
    async fn get_all_granted_permissions(
        &self,
        _: &RequestContext,
    ) -> speedle_api::Result<Vec<Permission>> {
        Ok(vec![])
    }
    async fn refresh(&self) -> speedle_api::Result<()> {
        Ok(())
    }
}

/// Records the last request context it was asked to authorize.
#[derive(Clone, Default)]
pub struct Recorder {
    pub seen: std::sync::Arc<std::sync::Mutex<Vec<RequestContext>>>,
    pub answer: bool,
}

impl Recorder {
    pub fn answering(answer: bool) -> Self {
        Self {
            answer,
            ..Default::default()
        }
    }
    pub fn last(&self) -> RequestContext {
        self.seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("authorizer was called")
    }
    pub fn calls(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl speedle_integrations::Authorizer for Recorder {
    async fn authorize(&self, context: &RequestContext) -> anyhow::Result<bool> {
        self.seen.lock().unwrap().push(context.clone());
        Ok(self.answer)
    }
}

/// CA, server and client certificates written as PEM files.
pub struct Pki {
    pub dir: TempDir,
    pub ca_pem: String,
    pub other_ca_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub ca_path: PathBuf,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
}

impl Pki {
    pub fn generate() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["test-ca".to_owned()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let other_key = KeyPair::generate().unwrap();
        let mut other_params = CertificateParams::new(vec!["other-ca".to_owned()]).unwrap();
        other_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let other = other_params.self_signed(&other_key).unwrap();

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params =
            CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv = srv_params.signed_by(&srv_key, &ca, &ca_key).unwrap();

        let cli_key = KeyPair::generate().unwrap();
        let mut cli_params = CertificateParams::new(vec!["ads-client".to_owned()]).unwrap();
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli = cli_params.signed_by(&cli_key, &ca, &ca_key).unwrap();

        let write = |name: &str, pem: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, pem).unwrap();
            path
        };
        Self {
            ca_path: write("ca.pem", &ca.pem()),
            server_cert_path: write("server.pem", &srv.pem()),
            server_key_path: write("server.key", &srv_key.serialize_pem()),
            ca_pem: ca.pem(),
            other_ca_pem: other.pem(),
            client_cert_pem: cli.pem(),
            client_key_pem: cli_key.serialize_pem(),
            dir,
        }
    }
}

/// A real Speedle ADS (REST + gRPC) listening on loopback ports.
pub struct AdsServer {
    pub http: SocketAddr,
    pub grpc: SocketAddr,
    pub https: bool,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
    _dir: TempDir,
}

impl AdsServer {
    pub async fn start(tls: Option<&Pki>) -> Self {
        Self::start_with(LIBRARY_SPDL, tls).await
    }

    pub async fn start_with(spdl: &str, tls: Option<&Pki>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = speedle_pdl::parse_spdl_str(spdl, "test.spdl").unwrap();
        let path = dir.path().join("store.json");
        std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();
        let mut args = vec![
            "speedle-ads".to_owned(),
            "--store-type=file".to_owned(),
            format!("--filestore-loc={}", path.display()),
            "--enable-watch=false".to_owned(),
        ];
        match tls {
            None => args.push("--insecure=true".into()),
            Some(pki) => args.extend([
                format!("--cert={}", pki.server_cert_path.display()),
                format!("--key={}", pki.server_key_path.display()),
                format!("--client-cert={}", pki.ca_path.display()),
                "--force-client-cert=true".into(),
            ]),
        }
        let registry = speedle_svcs::store_registry().unwrap();
        let params = speedle_runtime::flags::parse_flags_with_env(
            args,
            "127.0.0.1:0",
            &registry.params(),
            |_| None,
        )
        .unwrap();
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http = http_listener.local_addr().unwrap();
        let grpc = grpc_listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let options = speedle_svcs::ServerOptions {
                http_listener: Some(http_listener),
                grpc_listener: Some(grpc_listener),
                shutdown_timeout: Duration::from_secs(1),
                ..Default::default()
            };
            speedle_svcs::start_ads_server_with_options(&params, options, async {
                let _ = stopped.await;
            })
            .await
        });
        Self {
            http,
            grpc,
            https: tls.is_some(),
            stop: Some(stop),
            task: Some(task),
            _dir: dir,
        }
    }

    pub fn rest_url(&self) -> String {
        origin(self.http, self.https)
    }
    pub fn grpc_url(&self) -> String {
        origin(self.grpc, self.https)
    }

    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.await.unwrap().unwrap();
        }
    }
}

impl Drop for AdsServer {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub fn origin(addr: SocketAddr, https: bool) -> String {
    format!("{}://{addr}", if https { "https" } else { "http" })
}

/// A loopback port with nothing listening on it.
pub async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

/// Serve an Axum router over plaintext HTTP/1.1 on a loopback port.
pub async fn serve_axum(router: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    addr
}
