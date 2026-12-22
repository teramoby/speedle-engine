//! tonic 0.12 accepts a CA, identity and server name but cannot take a
//! ServerCertVerifier. Use native tonic TLS for those standard configurations.
//! For custom verification the rustls connection carries the actual HTTP/2
//! traffic, including on reconnect. A separate preflight would be racy.
use crate::{config_error, EtcdConfig};
use etcd_client::{Client, ConnectOptions, Identity, TlsOptions};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use speedle_api::{Result, SpeedleError};
use std::{fs, io, path::Path, sync::Arc};
use tokio::task::JoinSet;
use x509_parser::{parse_x509_certificate, parse_x509_crl};

#[path = "transport.rs"]
mod transport;

fn bad(e: impl std::fmt::Display) -> SpeedleError {
    config_error(format!("etcd TLS configuration: {e}"))
}
fn file(path: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| bad(format!("cannot read {path:?}: {e}")))
}

fn certificates(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = rustls_pemfile::certs(&mut &bytes[..])
        .collect::<io::Result<Vec<_>>>()
        .map_err(bad)?;
    if certs.is_empty() {
        return Err(bad("no PEM certificates found"));
    }
    for cert in &certs {
        if !matches!(parse_x509_certificate(cert), Ok(([], _))) {
            return Err(bad("invalid X.509 certificate"));
        }
    }
    Ok(certs)
}

fn roots(path: &str, skip: bool) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    if !path.is_empty() {
        for cert in certificates(&file(path)?)? {
            store.add(cert).map_err(bad)?;
        }
    } else if !skip {
        let system = [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| bad("set EtcdTLSTrustedCAFile, no system CA bundle"))?;
        let bytes = file(system)?;
        let certs = rustls_pemfile::certs(&mut &bytes[..])
            .collect::<io::Result<Vec<_>>>()
            .map_err(bad)?;
        store.add_parsable_certificates(certs);
        if store.is_empty() {
            return Err(bad("empty system CA bundle"));
        }
    }
    Ok(store)
}

fn crls(path: &str) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    if path.is_empty() {
        return Ok(vec![]);
    }
    let bytes = file(path)?;
    let mut lists = rustls_pemfile::crls(&mut &bytes[..])
        .collect::<io::Result<Vec<_>>>()
        .map_err(bad)?;
    if lists.is_empty() {
        lists.push(bytes.into());
    }
    for list in &lists {
        if !matches!(parse_x509_crl(list), Ok(([], _))) {
            return Err(bad("invalid X.509 CRL"));
        }
    }
    Ok(lists)
}

#[derive(Debug)]
struct Verifier {
    web: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    cn: String,
    lists: Vec<CertificateRevocationListDer<'static>>,
}
impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        if let Some(web) = &self.web {
            web.verify_server_cert(leaf, chain, name, ocsp, now)?;
        }
        let (_, cert) = parse_x509_certificate(leaf)
            .map_err(|_| Error::General("invalid etcd certificate".into()))?;
        if !self.cn.is_empty() {
            let mut names = cert.subject().iter_common_name();
            if names.next().and_then(|n| n.as_str().ok()) != Some(self.cn.as_str())
                || names.next().is_some()
            {
                return Err(Error::General("etcd peer common name mismatch".into()));
            }
        }
        // In insecure mode there is no verified path. Still enforce configured
        // issuer/serial exclusions and the TLS proof of private key possession.
        if self.web.is_none() && !self.lists.is_empty() {
            let mut matched = false;
            for list in &self.lists {
                let (_, crl) =
                    parse_x509_crl(list).map_err(|_| Error::General("invalid etcd CRL".into()))?;
                if crl.issuer() != cert.issuer() {
                    continue;
                }
                matched = true;
                if crl
                    .iter_revoked_certificates()
                    .any(|entry| entry.serial() == &cert.serial)
                {
                    return Err(Error::InvalidCertificate(rustls::CertificateError::Revoked));
                }
            }
            if !matched {
                return Err(Error::General("no CRL for etcd peer issuer".into()));
            }
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// Match speedle-runtime's selected provider, including mixed-feature builds.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    crypto::ring::default_provider()
}

pub(super) async fn connect(
    cfg: &EtcdConfig,
    endpoints: Vec<String>,
    opts: ConnectOptions,
    tasks: &mut JoinSet<()>,
) -> Result<Client> {
    let (native, custom) = settings(cfg)?;
    if let Some(config) = custom {
        return transport::connect(cfg, endpoints, opts, Arc::new(config), tasks).await;
    }
    // tonic calls ClientConfig::builder(), which panics with both crypto
    // backends enabled unless a process default has been installed.
    if CryptoProvider::get_default().is_none() {
        let _ = self::provider().install_default();
    }
    Client::connect(endpoints, Some(opts.with_tls(native)))
        .await
        .map_err(bad)
}

fn settings(cfg: &EtcdConfig) -> Result<(TlsOptions, Option<ClientConfig>)> {
    let provider = Arc::new(provider());
    let skip = cfg.tls_insecure_skip_verify;
    let roots = roots(&cfg.tls_trusted_ca_file, skip)?;
    let lists = crls(&cfg.tls_crl_file)?;
    let custom = skip || !lists.is_empty() || !cfg.tls_allowed_cn.is_empty();
    let mut native = TlsOptions::new().trust_anchors(roots.roots.clone());
    if !cfg.tls_server_name.is_empty() {
        ServerName::try_from(cfg.tls_server_name.as_str()).map_err(bad)?;
        native = native.domain_name(&cfg.tls_server_name);
    }
    let web = if skip {
        None
    } else {
        Some(
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .with_crls(lists.clone())
                .only_check_end_entity_revocation()
                .enforce_revocation_expiration()
                .build()
                .map_err(bad)?,
        )
    };
    let verifier = Verifier {
        web,
        cn: cfg.tls_allowed_cn.clone(),
        lists,
        provider: provider.clone(),
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match (cfg.tls_cert_file.is_empty(), cfg.tls_key_file.is_empty()) {
        (true, true) => builder.with_no_client_auth(),
        (false, false) => {
            let cert = file(&cfg.tls_cert_file)?;
            let key = file(&cfg.tls_key_file)?;
            let chain = certificates(&cert)?;
            let private = rustls_pemfile::private_key(&mut &key[..])
                .map_err(bad)?
                .ok_or_else(|| bad("missing PEM private key"))?;
            native = native.identity(Identity::from_pem(cert, key));
            builder.with_client_auth_cert(chain, private).map_err(bad)?
        }
        _ => {
            return Err(bad(
                "client certificate and key must be configured together",
            ))
        }
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok((native, custom.then_some(config)))
}
