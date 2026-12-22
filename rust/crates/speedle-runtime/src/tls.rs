//! Shared REST/gRPC TLS and webhook client credentials. Always select ring
//! explicitly so mixed rustls feature sets don't require global initialization.
use crate::{
    cfg::{AsserterConfig, ServerConfig},
    config_error,
};
use rustls::{
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore,
};
use speedle_api::{ErrorCode, Result, SpeedleError};
use std::{fs::File, io::BufReader, sync::Arc};

// The workspace explicitly selects ring. rustls 0.23.48 deprecated its only
// provider constructor because ring does not offer post-quantum key exchange.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn tls_error(e: impl std::error::Error + Send + Sync + 'static) -> SpeedleError {
    SpeedleError::wrap(e, ErrorCode::ConfigError, "TLS configuration error")
}
fn reader(path: &str) -> Result<BufReader<File>> {
    File::open(path).map(BufReader::new).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::ConfigError,
            format!("unable to open TLS file {path:?}"),
        )
    })
}
fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = rustls_pemfile::certs(&mut reader(path)?)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(tls_error)?;
    if chain.is_empty() {
        return Err(config_error(format!(
            "no certificates found in file {path}"
        )));
    }
    Ok(chain)
}
fn key(path: &str) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut reader(path)?)
        .map_err(tls_error)?
        .ok_or_else(|| config_error(format!("no private key found in file {path}")))
}
fn roots(path: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for ca in certs(path)? {
        store.add(ca).map_err(tls_error)?;
    }
    Ok(store)
}

/// Returns None only for explicitly enabled plaintext transport.
pub fn build_server_config(cfg: &ServerConfig) -> Result<Option<rustls::ServerConfig>> {
    cfg.validate()?;
    if cfg.is_insecure()? {
        return Ok(None);
    }
    let provider = provider();
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?;
    let server = if cfg.client_cert_path.is_empty() {
        server.with_no_client_auth()
    } else {
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots(&cfg.client_cert_path)?),
            provider,
        );
        let verifier = if cfg.force_client_cert {
            verifier
        } else {
            verifier.allow_unauthenticated()
        };
        server.with_client_cert_verifier(verifier.build().map_err(tls_error)?)
    };
    let mut server = server
        .with_single_cert(certs(&cfg.cert_path)?, key(&cfg.key_path)?)
        .map_err(tls_error)?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(server))
}

/// Build a verifying client. An explicit CA file replaces the supplied trust roots.
/// The opt-in skip-verification mode is confined to the webhook HTTP client.
pub fn build_client_config(
    cfg: &AsserterConfig,
    default_roots: RootCertStore,
) -> Result<rustls::ClientConfig> {
    if cfg.insecure_skip_verify {
        return Err(config_error(
            "skip verification is only supported by the webhook HTTP client",
        ));
    }
    let store = if cfg.ca_cert.is_empty() {
        default_roots
    } else {
        roots(&cfg.ca_cert)?
    };
    if store.is_empty() {
        return Err(config_error("no trusted CA certificates"));
    }
    let client = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(store);
    match (cfg.client_cert.is_empty(), cfg.client_key.is_empty()) {
        (true, true) => Ok(client.with_no_client_auth()),
        (false, false) => client
            .with_client_auth_cert(certs(&cfg.client_cert)?, key(&cfg.client_key)?)
            .map_err(tls_error),
        _ => Err(config_error(
            "client certificate and key must be provided together",
        )),
    }
}

pub(crate) fn webhook_tls(
    builder: reqwest::ClientBuilder,
    cfg: &AsserterConfig,
) -> Result<reqwest::ClientBuilder> {
    if !cfg.ca_cert.is_empty() && !cfg.insecure_skip_verify {
        return Ok(builder.use_preconfigured_tls(build_client_config(cfg, RootCertStore::empty())?));
    }
    // reqwest supplies its built-in trust anchors when no private CA is set.
    let mut builder = builder
        .use_rustls_tls()
        .danger_accept_invalid_certs(cfg.insecure_skip_verify);
    if cfg.client_cert.is_empty() != cfg.client_key.is_empty() {
        return Err(config_error(
            "client certificate and key must be provided together",
        ));
    }
    if !cfg.client_cert.is_empty() {
        let mut pem = std::fs::read(&cfg.client_cert).map_err(tls_error)?;
        pem.push(b'\n');
        pem.extend(std::fs::read(&cfg.client_key).map_err(tls_error)?);
        builder = builder.identity(reqwest::Identity::from_pem(&pem).map_err(tls_error)?);
    }
    Ok(builder)
}
