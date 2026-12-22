use crate::common::{
    assert_err_code, free_port, make_discover_request, make_function, make_policy,
    make_role_policy, make_service, run_go_etcd_interop, sample_rich_store, EtcdDaemon,
    IsolatedEtcd,
};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SerialNumber,
};
#[allow(deprecated)]
use rustls::{
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig, ServerConnection,
};
use serde_json::json;
use speedle_api::{
    discover::DiscoverRequestManager,
    pms::{
        EventType, FunctionManager, PolicyManager, PolicyStore, PolicyStoreManager,
        PolicyStoreWatcher, RolePolicyManager, ServiceManager, StoreEventContent, StoreManager,
    },
    ErrorCode,
};
use speedle_store_etcd::{EtcdConfig, EtcdStore};
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tempfile::{tempdir, TempDir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_stream::StreamExt;

struct TestPki {
    _dir: TempDir,
    ca_pem: PathBuf,
    ca_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_key_der: Vec<u8>,
    client_cert_pem: PathBuf,
    client_key_pem: PathBuf,
    valid_crl_pem: PathBuf,
    valid_crl_der: PathBuf,
    revoked_crl_pem: PathBuf,
    other_ca_crl_pem: PathBuf,
    bad_pem: PathBuf,
    empty_pem: PathBuf,
}

fn generate_test_pki() -> TestPki {
    let dir = tempdir().unwrap();

    // Primary CA
    let mut ca_params = CertificateParams::new(vec!["etcd-ca".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "etcd-ca");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // Secondary CA (for issuer mismatch CRL check)
    let mut other_ca_params = CertificateParams::new(vec!["other-ca".to_string()]).unwrap();
    other_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    other_ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    other_ca_params
        .distinguished_name
        .push(DnType::CommonName, "other-ca");
    let other_ca_key = KeyPair::generate().unwrap();
    let other_ca_cert = other_ca_params.self_signed(&other_ca_key).unwrap();

    // Server cert signed by CA: CN = "etcd-peer", SANs = ["localhost", "127.0.0.1", "etcd-peer"]
    let mut srv_params = CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "etcd-peer".to_string(),
    ])
    .unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "etcd-peer");
    srv_params.serial_number = Some(SerialNumber::from(100u64));
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // Client cert signed by CA
    let mut cli_params = CertificateParams::new(vec!["etcd-client".to_string()]).unwrap();
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "etcd-client");
    cli_params.serial_number = Some(SerialNumber::from(200u64));
    cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    // CRLs (next_update well in the future to satisfy enforce_revocation_expiration)
    let valid_crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(999u64),
            revocation_time: date_time_ymd(2021, 1, 1),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca_cert, &ca_key)
    .unwrap();

    let revoked_crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(2u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(100u64),
            revocation_time: date_time_ymd(2021, 1, 1),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca_cert, &ca_key)
    .unwrap();

    let other_ca_crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&other_ca_cert, &other_ca_key)
    .unwrap();

    let ca_pem = dir.path().join("ca.pem");
    let client_cert_pem = dir.path().join("client.pem");
    let client_key_pem = dir.path().join("client-key.pem");
    let valid_crl_pem = dir.path().join("valid-crl.pem");
    let valid_crl_der = dir.path().join("valid-crl.der");
    let revoked_crl_pem = dir.path().join("revoked-crl.pem");
    let other_ca_crl_pem = dir.path().join("other-crl.pem");
    let bad_pem = dir.path().join("bad.pem");
    let empty_pem = dir.path().join("empty.pem");

    fs::write(&ca_pem, ca_cert.pem()).unwrap();
    fs::write(&client_cert_pem, cli_cert.pem()).unwrap();
    fs::write(&client_key_pem, cli_key.serialize_pem()).unwrap();
    fs::write(&valid_crl_pem, valid_crl.pem().unwrap()).unwrap();
    fs::write(&valid_crl_der, valid_crl.der().as_ref()).unwrap();
    fs::write(&revoked_crl_pem, revoked_crl.pem().unwrap()).unwrap();
    fs::write(&other_ca_crl_pem, other_ca_crl.pem().unwrap()).unwrap();
    fs::write(&bad_pem, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
    fs::write(&empty_pem, "").unwrap();

    TestPki {
        _dir: dir,
        ca_pem,
        ca_der: ca_cert.der().to_vec(),
        server_cert_der: srv_cert.der().to_vec(),
        server_key_der: srv_key.serialize_der(),
        client_cert_pem,
        client_key_pem,
        valid_crl_pem,
        valid_crl_der,
        revoked_crl_pem,
        other_ca_crl_pem,
        bad_pem,
        empty_pem,
    }
}

struct TlsProxy {
    addr: String,
    task: JoinHandle<()>,
}

impl Drop for TlsProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[allow(deprecated)]
async fn start_tls_proxy(
    upstream_addr: String,
    pki: &TestPki,
    require_client_auth: bool,
    tls12_only: bool,
    alpn_h2: bool,
) -> TlsProxy {
    let provider = Arc::new(default_provider());
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = if tls12_only {
        vec![&rustls::version::TLS12]
    } else {
        vec![&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&versions)
        .unwrap();
    let builder = if require_client_auth {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(pki.ca_der.clone()))
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut server_cfg = builder
        .with_single_cert(
            vec![CertificateDer::from(pki.server_cert_der.clone())],
            PrivateKeyDer::Pkcs8(pki.server_key_der.clone().into()),
        )
        .unwrap();
    if alpn_h2 {
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    }
    let server_cfg = Arc::new(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let cfg = server_cfg.clone();
            let upstream = upstream_addr.clone();
            tokio::spawn(async move {
                let _ = handle_tls_conn(&mut client, cfg, &upstream).await;
            });
        }
    });

    TlsProxy { addr, task }
}

async fn flush_server_tls(socket: &mut TcpStream, tls: &mut ServerConnection) -> io::Result<()> {
    let mut out = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut out)?;
    }
    if !out.is_empty() {
        socket.write_all(&out).await?;
    }
    Ok(())
}

async fn handle_tls_conn(
    client: &mut TcpStream,
    cfg: Arc<ServerConfig>,
    upstream_addr: &str,
) -> io::Result<()> {
    let mut tls = ServerConnection::new(cfg).map_err(io::Error::other)?;
    let mut initial_plain = Vec::new();

    while tls.is_handshaking() {
        let mut buf = [0u8; 16384];
        let n = client.read(&mut buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut slice = &buf[..n];
        while !slice.is_empty() {
            let consumed = tls.read_tls(&mut slice)?;
            if consumed == 0 {
                break;
            }
            let state = tls.process_new_packets().map_err(io::Error::other)?;
            if state.plaintext_bytes_to_read() > 0 {
                let mut p = vec![0u8; state.plaintext_bytes_to_read()];
                tls.reader().read_exact(&mut p)?;
                initial_plain.extend(p);
            }
        }
        flush_server_tls(client, &mut tls).await?;
    }

    let mut upstream = TcpStream::connect(upstream_addr).await?;
    upstream.set_nodelay(true)?;
    if !initial_plain.is_empty() {
        upstream.write_all(&initial_plain).await?;
    }

    let mut tls_buf = [0u8; 16384];
    let mut plain_buf = [0u8; 16384];
    loop {
        tokio::select! {
            res = client.read(&mut tls_buf) => {
                let n = res?;
                if n == 0 {
                    return Ok(());
                }
                let mut slice = &tls_buf[..n];
                while !slice.is_empty() {
                    let consumed = tls.read_tls(&mut slice)?;
                    if consumed == 0 {
                        return Ok(());
                    }
                    let state = tls.process_new_packets().map_err(io::Error::other)?;
                    if state.plaintext_bytes_to_read() > 0 {
                        let mut p = vec![0u8; state.plaintext_bytes_to_read()];
                        tls.reader().read_exact(&mut p)?;
                        upstream.write_all(&p).await?;
                    }
                }
                flush_server_tls(client, &mut tls).await?;
            }
            res = upstream.read(&mut plain_buf) => {
                let n = res?;
                if n == 0 {
                    tls.send_close_notify();
                    let _ = flush_server_tls(client, &mut tls).await;
                    return Ok(());
                }
                for chunk in plain_buf[..n].chunks(16384) {
                    tls.writer().write_all(chunk)?;
                    flush_server_tls(client, &mut tls).await?;
                }
            }
        }
    }
}

#[tokio::test]
async fn tls_config_validation_errors() {
    let pki = generate_test_pki();
    let missing = pki._dir.path().join("missing.pem");
    let ca = pki.ca_pem.to_string_lossy().into_owned();
    let cert = pki.client_cert_pem.to_string_lossy().into_owned();
    let key = pki.client_key_pem.to_string_lossy().into_owned();
    let bad = pki.bad_pem.to_string_lossy().into_owned();
    let empty = pki.empty_pem.to_string_lossy().into_owned();
    let missing_str = missing.to_string_lossy().into_owned();

    let dead = format!("https://127.0.0.1:{}", free_port());

    let cases = [
        // Missing CA / bad CA / empty CA
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: missing_str.clone(),
            ..Default::default()
        },
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: bad.clone(),
            ..Default::default()
        },
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: empty.clone(),
            ..Default::default()
        },
        // Mismatched cert & key
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: ca.clone(),
            tls_cert_file: cert.clone(),
            ..Default::default()
        },
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: ca.clone(),
            tls_key_file: key.clone(),
            ..Default::default()
        },
        // Missing private key in key file (passing cert file as key)
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: ca.clone(),
            tls_cert_file: cert.clone(),
            tls_key_file: cert.clone(),
            ..Default::default()
        },
        // Invalid CRL file
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: ca.clone(),
            tls_crl_file: bad,
            ..Default::default()
        },
        EtcdConfig {
            endpoint: dead.clone(),
            tls_trusted_ca_file: ca.clone(),
            tls_crl_file: missing_str,
            ..Default::default()
        },
        // Invalid serverName
        EtcdConfig {
            endpoint: dead,
            tls_trusted_ca_file: ca,
            tls_server_name: "bad host name with spaces".into(),
            ..Default::default()
        },
    ];

    for cfg in cases {
        assert_err_code(
            EtcdStore::connect(cfg).await,
            ErrorCode::ConfigError,
            "invalid TLS configuration",
        );
    }
}

#[tokio::test]
async fn live_tls_mtls_allowed_cn_crl_and_insecure_skip_verify() {
    let pki = generate_test_pki();
    let daemon = EtcdDaemon::start_dedicated().await;
    let mtls_proxy = start_tls_proxy(daemon.endpoint.clone(), &pki, true, false, true).await;
    let tls12_proxy = start_tls_proxy(daemon.endpoint.clone(), &pki, true, true, true).await;
    let no_h2_proxy = start_tls_proxy(daemon.endpoint.clone(), &pki, false, false, false).await;

    let ca = pki.ca_pem.to_string_lossy().into_owned();
    let cert = pki.client_cert_pem.to_string_lossy().into_owned();
    let key = pki.client_key_pem.to_string_lossy().into_owned();

    // 1. Native tonic mTLS (custom == false): CA + client cert/key + serverName
    let native_store = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", mtls_proxy.addr),
        key_prefix: "/tls_native/".into(),
        tls_trusted_ca_file: ca.clone(),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        tls_server_name: "etcd-peer".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    native_store
        .create_service(&make_service("tls_native_svc"))
        .await
        .unwrap();
    assert_eq!(
        native_store
            .get_service("tls_native_svc")
            .await
            .unwrap()
            .name,
        "tls_native_svc"
    );
    native_store.close().await.unwrap();

    // System CA bundle fallback (no CA file) fails TLS verification against self-signed server
    let sys_ca_res = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", mtls_proxy.addr),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        ..Default::default()
    })
    .await;
    if let Ok(store) = sys_ca_res {
        assert_err_code(
            store.as_health_checker().unwrap().check_health().await,
            ErrorCode::StoreError,
            "untrusted self-signed server with system CA bundle",
        );
        let _ = store.close().await;
    }

    // 2. Custom verifier + transport.rs: allowedCN matching ("etcd-peer") succeeds
    let cn_ok = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", mtls_proxy.addr),
        key_prefix: "/tls_cn_ok/".into(),
        tls_trusted_ca_file: ca.clone(),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        tls_server_name: "etcd-peer".into(),
        tls_allowed_cn: "etcd-peer".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    cn_ok
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();
    cn_ok
        .create_service(&make_service("tls_cn_svc"))
        .await
        .unwrap();
    assert_eq!(cn_ok.get_service("tls_cn_svc").await.unwrap().name, "tls_cn_svc");
    cn_ok.close().await.unwrap();

    // allowedCN mismatch ("other-peer") fails on health / connect probe
    let cn_bad_res = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", mtls_proxy.addr),
        key_prefix: "/tls_cn_bad/".into(),
        tls_trusted_ca_file: ca.clone(),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        tls_server_name: "etcd-peer".into(),
        tls_allowed_cn: "other-peer".into(),
        ..Default::default()
    })
    .await;
    if let Ok(store) = cn_bad_res {
        assert_err_code(
            store.as_health_checker().unwrap().check_health().await,
            ErrorCode::StoreError,
            "allowedCN mismatch",
        );
        let _ = store.close().await;
    }

    // 3. CRL checks (PEM CRL and DER CRL)
    for crl_path in [&pki.valid_crl_pem, &pki.valid_crl_der] {
        let crl_store = EtcdStore::connect(EtcdConfig {
            endpoint: format!("https://{}", mtls_proxy.addr),
            key_prefix: "/tls_crl_ok/".into(),
            tls_trusted_ca_file: ca.clone(),
            tls_cert_file: cert.clone(),
            tls_key_file: key.clone(),
            tls_crl_file: crl_path.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        crl_store
            .as_health_checker()
            .unwrap()
            .check_health()
            .await
            .unwrap();
        crl_store.close().await.unwrap();
    }

    // Revoked CRL fails
    let revoked_res = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", mtls_proxy.addr),
        key_prefix: "/tls_crl_revoked/".into(),
        tls_trusted_ca_file: ca.clone(),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        tls_crl_file: pki.revoked_crl_pem.to_string_lossy().into_owned(),
        ..Default::default()
    })
    .await;
    if let Ok(store) = revoked_res {
        assert_err_code(
            store.as_health_checker().unwrap().check_health().await,
            ErrorCode::StoreError,
            "revoked server cert in CRL",
        );
        let _ = store.close().await;
    }

    // 4. InsecureSkipVerify = true (no CA file) + CRL variants
    let skip_ok = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", mtls_proxy.addr),
        key_prefix: "/tls_skip/".into(),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        tls_insecure_skip_verify: true,
        tls_crl_file: pki.valid_crl_pem.to_string_lossy().into_owned(),
        ..Default::default()
    })
    .await
    .unwrap();
    skip_ok
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();
    skip_ok.close().await.unwrap();

    for bad_crl in [&pki.revoked_crl_pem, &pki.other_ca_crl_pem] {
        let res = EtcdStore::connect(EtcdConfig {
            endpoint: format!("https://{}", mtls_proxy.addr),
            key_prefix: "/tls_skip_bad_crl/".into(),
            tls_cert_file: cert.clone(),
            tls_key_file: key.clone(),
            tls_insecure_skip_verify: true,
            tls_crl_file: bad_crl.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .await;
        if let Ok(store) = res {
            assert_err_code(
                store.as_health_checker().unwrap().check_health().await,
                ErrorCode::StoreError,
                "insecureSkipVerify with revoked or mismatched CRL",
            );
            let _ = store.close().await;
        }
    }

    // 5. TLS 1.2 handshake (exercises verify_tls12_signature) + multi-endpoint failover
    let dead_https = format!("https://127.0.0.1:{}", free_port());
    let tls12_store = EtcdStore::connect(EtcdConfig {
        endpoint: format!("{dead_https},https://{}", tls12_proxy.addr),
        key_prefix: "/tls12/".into(),
        tls_trusted_ca_file: ca.clone(),
        tls_cert_file: cert.clone(),
        tls_key_file: key.clone(),
        tls_allowed_cn: "etcd-peer".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    tls12_store
        .as_health_checker()
        .unwrap()
        .check_health()
        .await
        .unwrap();
    tls12_store.close().await.unwrap();

    // 6. Server without ALPN h2 fails
    let no_h2_res = EtcdStore::connect(EtcdConfig {
        endpoint: format!("https://{}", no_h2_proxy.addr),
        key_prefix: "/tls_no_h2/".into(),
        tls_trusted_ca_file: ca,
        tls_allowed_cn: "etcd-peer".into(),
        ..Default::default()
    })
    .await;
    if let Ok(store) = no_h2_res {
        assert_err_code(
            store.as_health_checker().unwrap().check_health().await,
            ErrorCode::StoreError,
            "missing h2 ALPN",
        );
        let _ = store.close().await;
    }

    drop(no_h2_proxy);
    drop(tls12_proxy);
    drop(mtls_proxy);
    drop(daemon);
}

#[tokio::test]
async fn go_and_rust_etcd_store_interop() {
    let iso = IsolatedEtcd::new("go_interop").await;
    let endpoint = iso.endpoint().to_string();
    let prefix = iso.prefix.clone();
    let rust_store = iso.store();

    // 1. Go writes a rich PolicyStore; Rust reads and verifies exact equality.
    let expected = sample_rich_store();
    let payload = serde_json::to_value(&expected).unwrap();
    run_go_etcd_interop("write", &endpoint, &prefix, &payload);

    let rust_read = rust_store.read_policy_store().await.unwrap();
    assert_eq!(
        rust_read, expected,
        "Rust ReadPolicyStore diverged from Go WritePolicyStore"
    );

    // 2. Rust mutates via CRUD (with caller-supplied IDs preserved); Go reads back and verifies parity.
    rust_store
        .create_service(&make_service("rust-svc"))
        .await
        .unwrap();
    let mut pol = make_policy("rust-pol");
    pol.id = "rust-custom-id-1".into();
    let rust_pol = rust_store.create_policy("rust-svc", &pol).await.unwrap();
    assert_eq!(rust_pol.id, "rust-custom-id-1");

    let mut rp = make_role_policy("rust-rp", "admin");
    rp.id = "rust-rp-id-1".into();
    let rust_rp = rust_store
        .create_role_policy("rust-svc", &rp)
        .await
        .unwrap();
    assert_eq!(rust_rp.id, "rust-rp-id-1");

    rust_store
        .create_function(&make_function("rust-fn", "https://rust.example/fn"))
        .await
        .unwrap();

    let go_json = run_go_etcd_interop("read", &endpoint, &prefix, &json!({}));
    let go_read: PolicyStore =
        serde_json::from_value(go_json).expect("deserialize Go ReadPolicyStore");
    let rust_after = rust_store.read_policy_store().await.unwrap();
    assert_eq!(go_read, rust_after);

    let go_rust_svc = go_read
        .services
        .iter()
        .find(|s| s.name == "rust-svc")
        .expect("rust-svc visible to Go");
    assert_eq!(go_rust_svc.policies[0].id, "rust-custom-id-1");
    assert_eq!(go_rust_svc.role_policies[0].id, "rust-rp-id-1");

    // 3. Go mutates while Rust EtcdStore watches; Rust receives FullReload and reads Go's policy.
    let mut rx = rust_store.watch().await.unwrap();
    sleep(Duration::from_millis(150)).await;

    let created_by_go = run_go_etcd_interop("mutate", &endpoint, &prefix, &json!({}));
    assert_eq!(created_by_go["id"].as_str(), Some("go-custom-id-1"));

    let reloaded = loop {
        let ev = timeout(Duration::from_secs(5), rx.next())
            .await
            .expect("watch timeout waiting for Go mutation")
            .expect("watch stream ended");
        if let StoreEventContent::FullReload(Some(ps)) = ev.content {
            if ps.services.iter().any(|s| s.name == "go-svc" && !s.policies.is_empty()) {
                assert_eq!(ev.event_type, EventType::FullReload);
                break ps;
            }
        }
    };
    let go_svc = reloaded
        .services
        .iter()
        .find(|s| s.name == "go-svc")
        .unwrap();
    assert_eq!(go_svc.policies[0].id, "go-custom-id-1");
    let direct_go_pol = rust_store
        .get_policy("go-svc", "go-custom-id-1")
        .await
        .unwrap();
    assert_eq!(direct_go_pol.name, "go-policy");
    rust_store.stop_watch().await;

    // 4. Discover interop: Go saves request -> Rust reads; Rust saves request -> Go reads both!
    let go_disc = make_discover_request("disc-interop", "/from-go", "read", "alice");
    run_go_etcd_interop(
        "save_discover",
        &endpoint,
        &prefix,
        &serde_json::to_value(&go_disc).unwrap(),
    );
    let (rust_disc, _) = rust_store
        .get_discover_requests("disc-interop")
        .await
        .unwrap();
    assert_eq!(rust_disc.len(), 1);
    assert_eq!(rust_disc[0].resource, "/from-go");

    let rust_disc_req = make_discover_request("disc-interop", "/from-rust", "write", "bob");
    rust_store
        .save_discover_request(&rust_disc_req)
        .await
        .unwrap();

    let go_disc_out = run_go_etcd_interop("get_discover", &endpoint, &prefix, &json!({}));
    let go_reqs = go_disc_out["requests"].as_array().unwrap();
    assert_eq!(go_reqs.len(), 2);
    assert_eq!(go_reqs[0]["resource"].as_str(), Some("/from-go"));
    assert_eq!(go_reqs[1]["resource"].as_str(), Some("/from-rust"));

    rust_store.reset_discover_requests("").await.unwrap();
    iso.cleanup().await;
}
