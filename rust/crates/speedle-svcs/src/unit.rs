use super::*;
use axum::{
    body::{to_bytes, Body},
    Router,
};
use http::{HeaderMap, Request, StatusCode};
use serde_json::{json, Value};
use speedle_api::{
    ads::Reason,
    gate::{Route, RouteKind},
    pms::PolicyStore,
};
use speedle_runtime::flags::{parse_flags_with_env, DEFAULT_PMS_ENDPOINT};
use speedle_store_file::FileStore;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn http_call(
    router: &Router,
    method: &str,
    path: &str,
    body: impl Into<Body>,
) -> (StatusCode, HeaderMap, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Speedle-Principals", "creator")
        .body(body.into())
        .unwrap();
    let (parts, body) = router.clone().oneshot(request).await.unwrap().into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (parts.status, parts.headers, value)
}

#[tokio::test]
async fn management_and_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open(dir.path().join("test.json")).unwrap());
    let router = pms_rest_router(store.clone());
    let path = "/policy-mgmt/v1/service";
    let (_, headers, empty) = http_call(&router, "GET", path, "").await;
    assert_eq!(headers["content-type"], "application/json; charset=UTF-8");
    assert_eq!(empty, json!([]));
    let (status, headers, _) = http_call(&router, "OPTIONS", path, "").await;
    assert_eq!(status, 200);
    assert_eq!(
        headers["access-control-allow-methods"],
        "GET,HEAD,POST,DELETE,OPTIONS"
    );
    let request = Request::post(path).body(Body::empty()).unwrap();
    assert_eq!(router.clone().oneshot(request).await.unwrap().status(), 415);
    let svc=json!({"name":"svc","policies":[{"name":"abc","effect":"grant"}],"rolePolicies":[{"name":"b","effect":"grant"}]}).to_string();
    let (status, _, body) = http_call(&router, "POST", path, svc.clone()).await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["metadata"]["createby"], "creator");
    assert_eq!(body["policies"][0]["metadata"], body["metadata"]);
    assert_eq!(body["rolePolicies"][0]["metadata"], body["metadata"]);
    assert_eq!(http_call(&router, "POST", path, svc).await.0, 400);
    for (filter, expected) in [
        ("eq+abc", 1),
        ("co+b", 1),
        ("sw+b", 0),
        ("pr", 1),
        ("gt+abc", 0),
        ("ge+abc", 1),
        ("lt+abc", 0),
        ("le+abc", 1),
    ] {
        let (status, _, body) = http_call(
            &router,
            "GET",
            &format!("{path}/svc/policy?filter=name+{filter}"),
            "",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body.as_array().unwrap().len(), expected);
    }
    let eval = speedle_eval::new_from_store(store).await.unwrap();
    let ads = ads_rest_router(eval);
    let (status, _, body) = http_call(
        &ads,
        "POST",
        "/authz-check/v1/discover",
        r#"{"serviceName":"svc","action":"read"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    for tail in ["", "/svc"] {
        let path = format!("/policy-mgmt/v1/discover-request{tail}");
        let (status, _, body) = http_call(
            &router,
            "GET",
            &format!("{path}?last=true&revision=bad"),
            "",
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["requests"][0]["action"], "read");
        assert_eq!(
            http_call(&router, "GET", &format!("{path}?revision=bad"), "")
                .await
                .0,
            400
        );
    }
    assert_eq!(http_call(&router, "DELETE", path, "").await.0, 204);
}

struct TestGate;
#[async_trait::async_trait]
impl Gate for TestGate {
    fn route(&self, name: &str) -> Route {
        let kind = match name {
            "panic" => panic!("test panic"),
            "forward" | "error" => RouteKind::Fallback,
            _ => RouteKind::Unavailable,
        };
        Route {
            kind,
            reason: "offline".into(),
        }
    }
    async fn forward(
        &self,
        _: Operation,
        ctx: &RequestContext,
    ) -> Result<Option<gate::Response>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Some(gate::Response {
            allowed: true,
            error_message: if ctx.service_name == "error" {
                "failed".into()
            } else {
                String::new()
            },
            metadata: [
                ("X-Test".into(), vec!["ok".into()]),
                ("Set-Cookie".into(), vec!["bad".into()]),
            ]
            .into(),
            ..Default::default()
        }))
    }
}
#[tokio::test]
async fn ads_wire_contracts() {
    use ads_pb::evaluator_server::Evaluator;
    let eval = speedle_eval::new_from_policy_store(PolicyStore::default()).unwrap();
    let router = ads_rest_router(eval.clone());
    let path = "/authz-check/v1/is-allowed";
    let (status, h, body) = http_call(
        &router,
        "POST",
        path,
        r#"{"subject":{"principals":[{"type":"group","name":"g"},{"type":"user","name":"u"}]}}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(h["speedle-principals"], "u");
    assert_eq!(body["reason"], Reason::ServiceNotFound.code());
    assert_eq!(body["allowed"], false);
    let (status, _, body) = http_call(&router, "POST", path, " ".repeat((1 << 20) + 1)).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "SPDL-0004 request body is too large");
    let input = |name: &str| {
        tonic::Request::new(ads_pb::ContextRequest {
            service_name: name.into(),
            ..Default::default()
        })
    };
    let svc = AdsService::from(eval);
    assert_eq!(
        svc.is_allowed(input("missing")).await.unwrap_err().code(),
        tonic::Code::Unknown
    );
    let svc = svc.with_gate(Some(Arc::new(TestGate)));
    let router = ads_rest_router(svc.clone());
    let (status, h, body) = http_call(&router, "POST", path, "{}").await;
    assert_eq!(status, 503);
    assert_eq!(h["retry-after"], "30");
    assert_eq!(body["reason"], "offline");
    let (_, h, body) = http_call(&router, "POST", path, r#"{"serviceName":"forward"}"#).await;
    assert_eq!(h["x-speedle-decision-source"], "upstream");
    assert_eq!(h["x-test"], "ok");
    assert!(!h.contains_key("set-cookie"));
    assert_eq!(body["allowed"], true);
    for (name, code) in [
        ("missing", tonic::Code::Unavailable),
        ("error", tonic::Code::Internal),
        ("panic", tonic::Code::Internal),
    ] {
        assert_eq!(svc.is_allowed(input(name)).await.unwrap_err().code(), code);
    }
    assert_eq!(
        svc.is_allowed(input("forward"))
            .await
            .unwrap()
            .metadata()
            .get("x-test")
            .unwrap(),
        "ok"
    );
}

#[test]
fn protobuf_audit() {
    use audit::AuditValue;
    use speedle_runtime::logging::Format;
    let message = ads_pb::EvaluationDebugResponse {
        request_context: Some(ads_pb::ContextRequest {
            attributes: [("z".into(), "x".into()), ("a".into(), "é".into())].into(),
            ..Default::default()
        }),
        policies: vec![ads_pb::EvaluatedPolicy {
            id: "q".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        message.value(Format::Json)["policies"][0],
        json!({"ID":"q"})
    );
    assert_eq!(
        message.value(Format::Text),
        r#"requestContext:<attributes:<key:"a" value:"\303\251" > attributes:<key:"z" value:"x" > > policies:<ID:"q" > "#
    );
}

#[tokio::test]
async fn grpc_transport_and_reflection() -> anyhow::Result<()> {
    use pms_pb::policy_manager_client::PolicyManagerClient;
    use tonic_reflection::pb::v1::{
        server_reflection_client::ServerReflectionClient,
        server_reflection_request::MessageRequest, server_reflection_response::MessageResponse,
        ServerReflectionRequest,
    };
    let dir = tempfile::tempdir()?;
    let params = parse_flags_with_env(
        [
            "test",
            "--insecure=true",
            &format!(
                "--filestore-loc={}",
                dir.path().join("policies.json").display()
            ),
        ],
        DEFAULT_PMS_ENDPOINT,
        &store_registry()?.params(),
        |_| None,
    )?;
    let store = new_store(params.config.store_config.as_ref().unwrap()).await?;
    let rest = pms_rest_router(store.clone());
    let endpoint =
        server::Endpoint::new(pms_grpc_router(store)?, &params.http_server_config()?, true);
    let (client, server) = tokio::io::duplex(65536);
    let stop = CancellationToken::new();
    let signal = stop.clone();
    let task = tokio::spawn(async move { endpoint.accept(server, signal).await });
    let channel = channel(client).await?;
    let mut client = PolicyManagerClient::new(channel.clone());
    client
        .create_service(pms_pb::ServiceRequest {
            name: "demo".into(),
            ..Default::default()
        })
        .await?;
    let (_, _, list) = http_call(&rest, "GET", "/policy-mgmt/v1/service", "").await;
    assert_eq!(list[0]["name"], "demo");
    assert_eq!(
        client
            .query_policies(pms_pb::PolicyQueryRequest {
                service_name: "demo".into(),
                policy_id: "missing".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unknown
    );
    let mut reflection = ServerReflectionClient::new(channel);
    let request = ServerReflectionRequest {
        host: String::new(),
        message_request: Some(MessageRequest::ListServices(String::new())),
    };
    let reply = reflection
        .server_reflection_info(futures::stream::iter([request]))
        .await?
        .into_inner()
        .message()
        .await?
        .unwrap();
    assert!(
        matches!(reply.message_response,Some(MessageResponse::ListServicesResponse(list)) if list.service.iter().any(|s|s.name=="pb.PolicyManager"))
    );
    stop.cancel();
    check_shutdown(task.await?)?;
    Ok(())
}

async fn channel<I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    io: I,
) -> anyhow::Result<tonic::transport::Channel> {
    let mut client = Some(io);
    let connector = tower::service_fn(move |_| {
        let io = client
            .take()
            .map(hyper_util::rt::TokioIo::new)
            .ok_or(std::io::Error::from(std::io::ErrorKind::NotConnected));
        std::future::ready(io)
    });
    Ok(tonic::transport::Endpoint::from_static("http://localhost")
        .connect_with_connector(connector)
        .await?)
}

// The client may close its side on GOAWAY before Hyper flushes its last frame.
fn check_shutdown(result: anyhow::Result<()>) -> anyhow::Result<()> {
    result.or_else(|e| {
        if e.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
        }) {
            Ok(())
        } else {
            Err(e)
        }
    })
}

#[tokio::test]
async fn ads_mutual_tls() -> anyhow::Result<()> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use speedle_runtime::cfg::AsserterConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate()?;
    let ca = ca_params.self_signed(&ca_key)?;
    let write = |name: &str, pem: String| -> std::io::Result<String> {
        let path = dir.path().join(name);
        std::fs::write(&path, pem)?;
        Ok(path.to_string_lossy().into_owned())
    };
    let root = write("ca.pem", ca.pem())?;
    let issue = |name: &str| -> anyhow::Result<(String, String)> {
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec![name.into()])?.signed_by(&key, &ca, &ca_key)?;
        Ok((
            write(&format!("{name}.pem"), cert.pem())?,
            write(&format!("{name}.key"), key.serialize_pem())?,
        ))
    };
    let (cert, key) = issue("localhost")?;
    let (client_cert, client_key) = issue("client")?;
    let params = parse_flags_with_env(
        [
            "test",
            &format!("--cert={cert}"),
            &format!("--key={key}"),
            &format!("--client-cert={root}"),
            "--force-client-cert=true",
        ],
        DEFAULT_PMS_ENDPOINT,
        &store_registry()?.params(),
        |_| None,
    )?;
    let server_cfg = params.http_server_config()?;
    let eval = speedle_eval::new_from_policy_store(PolicyStore::default())?;
    for grpc in [false, true] {
        for authenticate in [false, true] {
            let router = if grpc {
                ads_grpc_router(eval.clone())?
            } else {
                ads_rest_router(eval.clone())
            };
            let endpoint = server::Endpoint::new(router, &server_cfg, grpc);
            let (client, server) = tokio::io::duplex(65536);
            let stop = CancellationToken::new();
            let signal = stop.clone();
            let task = tokio::spawn(async move { endpoint.accept(server, signal).await });
            let mut identity = AsserterConfig {
                ca_cert: root.clone(),
                ..Default::default()
            };
            if authenticate {
                identity.client_cert = client_cert.clone();
                identity.client_key = client_key.clone();
            }
            let mut config = speedle_runtime::tls::build_client_config(
                &identity,
                rustls::RootCertStore::empty(),
            )?;
            if grpc {
                config.alpn_protocols = vec![b"h2".to_vec()];
            }
            let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect("localhost".try_into()?, client)
                .await;
            if !authenticate {
                assert!(task.await?.is_err());
                continue;
            }
            let mut tls = tls?;
            if grpc {
                let mut client =
                    ads_pb::evaluator_client::EvaluatorClient::new(channel(tls).await?);
                let status = client
                    .is_allowed(ads_pb::ContextRequest::default())
                    .await
                    .unwrap_err();
                assert_eq!(status.code(), tonic::Code::Unknown);
                stop.cancel();
                check_shutdown(task.await?)?;
            } else {
                tls.write_all(
                    b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await?;
                let mut out = String::new();
                tls.read_to_string(&mut out).await?;
                assert!(out.starts_with("HTTP/1.1 200"));
                assert!(out.contains("\"ready\":true"));
                task.await??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn assertion_and_diagnostics() -> anyhow::Result<()> {
    use ads_pb::evaluator_server::Evaluator;
    use speedle_api::{ads::Principal, ErrorCode, SpeedleError};
    let store = serde_json::from_value(json!({"services":[{
        "name":"demo",
        "policies":[{"effect":"grant","principals":[["user:alice"],["user:bob"]],"permissions":[{"resource":"doc","actions":["read"]}]}],
        "rolePolicies":[{"effect":"grant","roles":["reader"],"principals":["user:alice"],"resourceExpressions":["^doc$"]}]
    }]}))?;
    let eval = speedle_eval::new_from_policy_store(store)?;
    eval.set_asserter_func(|ctx| {
        let subject = ctx.subject.as_mut().unwrap();
        if subject.token != "valid" {
            return Err(SpeedleError::new(ErrorCode::InvalidRequest, "bad token"));
        }
        subject.principals.push(Principal {
            principal_type: "user".into(),
            name: "alice".into(),
            ..Default::default()
        });
        Ok(())
    });
    let service = AdsService::from(eval);
    let rest = ads_rest_router(service.clone());
    let mut input = json!({"subject":{"asserted":true,"tokenType":"test","token":"valid"},"serviceName":"demo","resource":"doc","action":"read",
        "attributes":[{"name":"when","type":"datetime","value":"1970-01-01T00:00:01Z"}]});
    let (status, h, body) = http_call(
        &rest,
        "POST",
        "/authz-check/v1/is-allowed",
        input.to_string(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["allowed"], true, "{body}");
    assert_eq!(h["speedle-principals"], "alice");
    let (_, _, debug) =
        http_call(&rest, "POST", "/authz-check/v1/diagnose", input.to_string()).await;
    assert_eq!(
        debug["rolePolicies"][0]["resourceExpressions"][0], "^doc$",
        "{debug}"
    );
    assert_eq!(
        debug["policies"][0]["principals"].as_array().unwrap().len(),
        2
    );
    assert_eq!(debug["attributes"]["when"], 1);
    assert_eq!(debug["reason"], "GRANT_POLICY_FOUND");
    let mut req = ads_pb::ContextRequest {
        service_name: "demo".into(),
        resource: "doc".into(),
        action: "read".into(),
        subject: Some(ads_pb::Subject {
            token: "valid".into(),
            token_type: "test".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let d = service
        .diagnose(tonic::Request::new(req.clone()))
        .await?
        .into_inner();
    assert_eq!(d.policies[0].principals, ["user:alice"]);
    assert_eq!(d.request_context.as_ref(), Some(&req));
    input["subject"]["token"] = "invalid".into();
    let (status, _, body) =
        http_call(&rest, "POST", "/authz-check/v1/discover", input.to_string()).await;
    assert_eq!(status, 200);
    assert_eq!(body["reason"], Reason::DiscoverMode.code());
    req.subject.as_mut().unwrap().token = "invalid".into();
    let failure = service
        .discover(tonic::Request::new(req))
        .await
        .unwrap_err();
    assert_eq!(failure.code(), tonic::Code::Unknown);
    assert!(failure.message().contains("bad token"));
    Ok(())
}
