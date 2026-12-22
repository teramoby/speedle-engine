//! AdsClientConfig validation, shared by the REST and gRPC clients, plus the
//! public error type's conversions and messages.

mod common;

use common::Pki;
use speedle_api::ads::Reason;
use speedle_integrations::adsclient::{
    AdsClientConfig, AdsClientError, AdsDecision, AdsGrpcClient, AdsRestClient,
};
use std::time::Duration;

const BAD_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
const BAD_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n";
// Valid PEM framing and base64, but the DER payload is not a certificate.
const NOT_A_CERT_PEM: &str =
    "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----\n";

fn config_error(config: AdsClientConfig) -> &'static str {
    match AdsRestClient::new(config.clone()) {
        Err(AdsClientError::Config(msg)) => msg,
        Err(other) => panic!("expected a configuration error, got {other}"),
        Ok(_) => panic!("expected the configuration to be rejected"),
    }
}

async fn grpc_config_error(config: AdsClientConfig) -> &'static str {
    match AdsGrpcClient::connect(config).await {
        Err(AdsClientError::Config(msg)) => msg,
        Err(other) => panic!("expected a configuration error, got {other}"),
        Ok(_) => panic!("expected the gRPC configuration to be rejected"),
    }
}

#[test]
fn rejects_endpoints_that_are_not_http_origins() {
    let cases = [
        ("not a url", "invalid endpoint"),
        ("", "invalid endpoint"),
        ("ftp://ads.example.org", "expected an HTTP(S) origin"),
        ("unix:/var/run/ads.sock", "expected an HTTP(S) origin"),
        ("http://ads.example.org/authz", "expected an HTTP(S) origin"),
        ("http://ads.example.org/?q=1", "expected an HTTP(S) origin"),
        ("http://ads.example.org/#frag", "expected an HTTP(S) origin"),
        ("http://user@ads.example.org", "expected an HTTP(S) origin"),
        (
            "http://user:pw@ads.example.org",
            "expected an HTTP(S) origin",
        ),
        ("http://:pw@ads.example.org", "expected an HTTP(S) origin"),
    ];
    for (endpoint, expected) in cases {
        assert_eq!(
            config_error(AdsClientConfig::new(endpoint)),
            expected,
            "endpoint {endpoint:?}"
        );
    }
}

#[test]
fn accepts_http_and_https_origins() {
    for endpoint in [
        "http://127.0.0.1:6734",
        "http://127.0.0.1:6734/",
        "https://ads.example.org",
        "http://[::1]:6734",
    ] {
        AdsRestClient::new(endpoint).unwrap_or_else(|e| panic!("{endpoint}: {e}"));
    }
    // Every conversion into the builder ends up with the same validation.
    AdsRestClient::new(String::from("http://localhost:1")).unwrap();
    AdsRestClient::new(AdsClientConfig::default()).unwrap();
    AdsClientConfig::from("http://localhost:2")
        .build_rest()
        .unwrap();
    AdsClientConfig::from(String::from("https://localhost:3"))
        .timeout(Duration::from_millis(5))
        .build_rest()
        .unwrap();
}

#[test]
fn rejects_zero_timeout() {
    assert_eq!(
        config_error(AdsClientConfig::new("http://127.0.0.1:1").timeout(Duration::ZERO)),
        "timeout must be positive"
    );
}

#[test]
fn rejects_tls_material_on_plaintext_endpoints() {
    let pki = Pki::generate();
    assert_eq!(
        config_error(AdsClientConfig::new("http://127.0.0.1:1").ca_pem(&pki.ca_pem)),
        "TLS credentials require https"
    );
    assert_eq!(
        config_error(
            AdsClientConfig::new("http://127.0.0.1:1")
                .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        ),
        "TLS credentials require https"
    );
}

#[test]
fn validates_client_identity_pem() {
    let pki = Pki::generate();
    let https = || AdsClientConfig::new("https://127.0.0.1:1");
    assert_eq!(
        config_error(https().identity_pem("", &pki.client_key_pem)),
        "missing client certificate"
    );
    assert_eq!(
        config_error(https().identity_pem(BAD_CERT_PEM, &pki.client_key_pem)),
        "invalid client certificate PEM"
    );
    assert_eq!(
        config_error(https().identity_pem(&pki.client_cert_pem, "")),
        "missing client private key"
    );
    assert_eq!(
        config_error(https().identity_pem(&pki.client_cert_pem, BAD_KEY_PEM)),
        "invalid private key PEM"
    );
    // A matching pair with an explicit CA is accepted.
    https()
        .ca_pem(&pki.ca_pem)
        .identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
        .build_rest()
        .unwrap();
}

#[test]
fn validates_ca_bundle() {
    let https = || AdsClientConfig::new("https://127.0.0.1:1");
    assert_eq!(config_error(https().ca_pem("")), "empty CA bundle");
    assert_eq!(
        config_error(https().ca_pem("no PEM blocks here")),
        "empty CA bundle"
    );
    assert_eq!(config_error(https().ca_pem(BAD_CERT_PEM)), "invalid CA PEM");
    assert_eq!(
        config_error(https().ca_pem(NOT_A_CERT_PEM)),
        "invalid CA certificate"
    );
    let pki = Pki::generate();
    let bundle = format!("{}{}", pki.ca_pem, pki.other_ca_pem);
    https().ca_pem(bundle).build_rest().unwrap();
}

#[tokio::test]
async fn grpc_shares_validation_and_requires_ca_for_https() {
    assert_eq!(
        grpc_config_error(AdsClientConfig::new("ftp://x")).await,
        "expected an HTTP(S) origin"
    );
    assert_eq!(
        grpc_config_error(AdsClientConfig::new("https://127.0.0.1:1")).await,
        "gRPC TLS requires a CA bundle"
    );
    assert_eq!(
        grpc_config_error(AdsClientConfig::new("http://127.0.0.1:1").timeout(Duration::ZERO)).await,
        "timeout must be positive"
    );
    assert!(matches!(
        AdsClientConfig::new("ftp://x").connect_grpc().await,
        Err(AdsClientError::Config(_))
    ));
}

#[test]
fn error_messages_and_conversions() {
    let status: AdsClientError = tonic::Status::permission_denied("nope").into();
    assert!(
        matches!(&status, AdsClientError::Grpc(s) if s.code() == tonic::Code::PermissionDenied)
    );
    assert!(status.to_string().starts_with("ADS gRPC failure: "));
    assert!(std::error::Error::source(&status).is_some());

    let json: AdsClientError = serde_json::from_str::<u8>("x").unwrap_err().into();
    assert!(json.to_string().starts_with("invalid ADS JSON: "));

    let cases = [
        (
            AdsClientError::Config("bad"),
            "invalid ADS configuration: bad",
        ),
        (
            AdsClientError::Request("attr".into()),
            "invalid ADS request: attr",
        ),
        (
            AdsClientError::Status {
                status: http::StatusCode::BAD_GATEWAY,
                message: "upstream".into(),
            },
            "ADS returned HTTP 502 Bad Gateway: upstream",
        ),
        (
            AdsClientError::Protocol("shape".into()),
            "invalid ADS response: shape",
        ),
        (
            AdsClientError::Evaluation {
                reason: Reason::ErrorInEvaluation,
                message: "boom".into(),
            },
            "ADS evaluation failed (ERROR_IN_EVALUATION): boom",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
    }

    let decision = AdsDecision {
        allowed: true,
        reason: Reason::GrantPolicyFound,
    };
    let copy = decision;
    assert_eq!(copy, decision);
    assert!(format!("{decision:?}").contains("GrantPolicyFound"));
}
