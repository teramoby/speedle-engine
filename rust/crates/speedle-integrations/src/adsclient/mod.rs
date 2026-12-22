//! Async ADS clients. Share a client across tasks to reuse its connections.
//!
//! Pass an HTTP(S) origin to [AdsRestClient::new] or [AdsGrpcClient::connect],
//! or use [AdsClientConfig] to supply PEM bytes and a timeout. REST uses public
//! roots by default. The workspace's tonic build requires an explicit CA for
//! HTTPS. Neither client accepts TLS credentials on a plaintext endpoint.
//!
//! ```no_run
//! # async fn example() -> anyhow::Result<()> {
//! use speedle_integrations::adsclient::AdsClientConfig;
//! let client = AdsClientConfig::new("https://ads.example.org:6734")
//!     .ca_pem(std::fs::read("ca.pem")?)
//!     .identity_pem(std::fs::read("client.pem")?, std::fs::read("key.pem")?)
//!     .build_rest()?;
//! # Ok(()) }
//! ```

mod grpc;
mod rest;

pub use grpc::AdsGrpcClient;
pub use rest::AdsRestClient;

use http::StatusCode;
use serde::Deserialize;
use speedle_api::ads::Reason;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum AdsClientError {
    #[error("invalid ADS configuration: {0}")]
    Config(&'static str),
    #[error("invalid ADS request: {0}")]
    Request(String),
    #[error("ADS HTTP transport: {0}")]
    Http(#[from] reqwest::Error),
    #[error("ADS returned HTTP {status}: {message}")]
    Status { status: StatusCode, message: String },
    #[error("ADS gRPC transport: {0}")]
    Transport(#[from] tonic::transport::Error),
    #[error("ADS gRPC failure: {0}")]
    Grpc(#[source] Box<tonic::Status>),
    #[error("invalid ADS JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid ADS response: {0}")]
    Protocol(String),
    #[error("ADS evaluation failed ({reason}): {message}")]
    Evaluation { reason: Reason, message: String },
}
impl From<tonic::Status> for AdsClientError {
    fn from(status: tonic::Status) -> Self {
        Self::Grpc(Box::new(status))
    }
}
pub type Result<T> = std::result::Result<T, AdsClientError>;

/// A successful call, including a policy denial. Discovery is for recording
/// requests only and must never be used as an authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsDecision {
    pub allowed: bool,
    pub reason: Reason,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDecision {
    allowed: bool,
    #[serde(default)]
    reason: Option<Reason>,
    #[serde(default)]
    error_message: String,
}
impl WireDecision {
    fn checked(self) -> Result<AdsDecision> {
        let reason = self.reason.unwrap_or(Reason::ReasonNotAvailable);
        if !self.error_message.is_empty() || reason == Reason::ErrorInEvaluation {
            return Err(AdsClientError::Evaluation {
                reason,
                message: self.error_message,
            });
        }
        Ok(AdsDecision {
            allowed: self.allowed,
            reason,
        })
    }
}

/// Connection builder. The endpoint is an origin, without an API path.
/// The default matches the Go sample. Secrets are deliberately excluded from Debug.
#[derive(Clone)]
pub struct AdsClientConfig {
    endpoint: String,
    timeout: Duration,
    ca: Option<Vec<u8>>,
    identity: Option<(Vec<u8>, Vec<u8>)>,
}
impl Default for AdsClientConfig {
    fn default() -> Self {
        Self::new("http://127.0.0.1:6734")
    }
}
impl From<&str> for AdsClientConfig {
    fn from(endpoint: &str) -> Self {
        Self::new(endpoint)
    }
}
impl From<String> for AdsClientConfig {
    fn from(endpoint: String) -> Self {
        Self::new(endpoint)
    }
}

impl AdsClientConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            timeout: Duration::from_secs(10),
            ca: None,
            identity: None,
        }
    }
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    /// Replace the default trust anchors with this CA bundle.
    pub fn ca_pem(mut self, pem: impl AsRef<[u8]>) -> Self {
        self.ca = Some(pem.as_ref().to_vec());
        self
    }
    /// Set the client certificate chain and unencrypted private key together.
    pub fn identity_pem(mut self, cert: impl AsRef<[u8]>, key: impl AsRef<[u8]>) -> Self {
        self.identity = Some((cert.as_ref().to_vec(), key.as_ref().to_vec()));
        self
    }
    pub fn build_rest(self) -> Result<AdsRestClient> {
        AdsRestClient::new(self)
    }
    pub async fn connect_grpc(self) -> Result<AdsGrpcClient> {
        AdsGrpcClient::connect(self).await
    }
    fn origin(&self) -> Result<reqwest::Url> {
        use AdsClientError::Config;
        let url = reqwest::Url::parse(&self.endpoint).map_err(|_| Config("invalid endpoint"))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Config("expected an HTTP(S) origin"));
        }
        if self.timeout.is_zero() {
            return Err(Config("timeout must be positive"));
        }
        if url.scheme() == "http" && (self.ca.is_some() || self.identity.is_some()) {
            return Err(Config("TLS credentials require https"));
        }
        if let Some((cert, key)) = &self.identity {
            if rustls_pemfile::certs(&mut cert.as_slice())
                .next()
                .transpose()
                .map_err(|_| Config("invalid client certificate PEM"))?
                .is_none()
            {
                return Err(Config("missing client certificate"));
            }
            if rustls_pemfile::private_key(&mut key.as_slice())
                .map_err(|_| Config("invalid private key PEM"))?
                .is_none()
            {
                return Err(Config("missing client private key"));
            }
        }
        if let Some(mut pem) = self.ca.as_deref() {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_pemfile::certs(&mut pem) {
                roots
                    .add(cert.map_err(|_| Config("invalid CA PEM"))?)
                    .map_err(|_| Config("invalid CA certificate"))?;
            }
            if roots.is_empty() {
                return Err(Config("empty CA bundle"));
            }
        }
        Ok(url)
    }
}
