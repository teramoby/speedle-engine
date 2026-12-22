#![cfg(feature = "http-funcs")]

mod common;

use chrono::{FixedOffset, TimeZone};
use common::*;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{json, Value};
use speedle_api::{
    ads::{Diagnose, EvaluationResult, PolicyEvaluator, Reason},
    ext::CustomerFunctionRequest,
    pms::{EventType, Function, PolicyStore, StoreChangeEvent, StoreEventContent},
    ErrorCode, SpeedleError,
};
use speedle_eval::{
    custom_function::{get_key, MAX_FUNC_RESULT_CACHE_ENTRIES},
    custom_function_error::{is_custom_function_error, CustomFunctionError},
    custom_function_http::{
        call_customer_function, call_customer_function_via_delegator, MAX_RESPONSE_BYTES,
    },
    custom_function_types::{
        check_custom_function_arguments, check_custom_function_result,
        custom_function_value_matches, match_declared_arguments,
    },
    new_from_policy_store_with_options, new_with_store_and_options, EvaluatorOptions,
    FuncResultCache, HostFunctionCaller,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener as TokioTcpListener,
    sync::oneshot,
};

struct MockHttpServer {
    url: String,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end + content_len.min(buf.len() - header_end)].to_vec();
    Some((headers, body))
}

async fn start_http_server<F>(handler: F) -> MockHttpServer
where
    F: Fn(String, Vec<u8>) -> (u16, Vec<Vec<u8>>, Duration) + Send + Sync + 'static,
{
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let h = handler.clone();
                    tokio::spawn(async move {
                        let Some((headers, body)) = read_http_request(&mut stream).await else { return; };
                        let (status, chunks, delay) = h(headers, body);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let total_len: usize = chunks.iter().map(|c| c.len()).sum();
                        let head = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                        );
                        if stream.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        for chunk in chunks {
                            if stream.write_all(&chunk).await.is_err() {
                                return;
                            }
                        }
                        let _ = stream.flush().await;
                    });
                }
            }
        }
    });
    MockHttpServer {
        url: format!("http://{addr}/fn"),
        shutdown: Some(tx),
    }
}

fn fixed_http_server_body(status: u16, body: &'static str) -> impl Fn(String, Vec<u8>) -> (u16, Vec<Vec<u8>>, Duration) + Send + Sync + 'static {
    move |_, _| (status, vec![body.as_bytes().to_vec()], Duration::ZERO)
}

struct MockHttpsServer {
    url: String,
    ca_pem: String,
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
}

impl Drop for MockHttpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.addr);
    }
}

fn start_https_server(response_body: &'static str) -> MockHttpsServer {
    let certified = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .expect("generate self-signed cert");
    let ca_pem = certified.cert.pem();
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Ok(tcp) = incoming else { continue };
            let cfg = config.clone();
            thread::spawn(move || {
                let Ok(conn) = ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, tcp);
                let mut req_buf = [0u8; 4096];
                let mut acc = Vec::new();
                loop {
                    match tls.read(&mut req_buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            acc.extend_from_slice(&req_buf[..n]);
                            if acc.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            });
        }
    });

    MockHttpsServer {
        url: format!("https://127.0.0.1:{}/fn", addr.port()),
        ca_pem,
        stop,
        addr,
    }
}

#[tokio::test]
async fn http_custom_function_errors_and_response_limits() {
    let bad_status = start_http_server(fixed_http_server_body(502, "{}")).await;
    let err = call_customer_function(
        &Function {
            name: "status".into(),
            func_url: bad_status.url.clone(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap_err();
    assert!(is_custom_function_error(&err));
    assert!(err.to_string().contains("502"));

    let bad_json = start_http_server(fixed_http_server_body(200, "nope")).await;
    assert!(is_custom_function_error(
        &call_customer_function(
            &Function {
                name: "badjson".into(),
                func_url: bad_json.url.clone(),
                ..Function::default()
            },
            &CustomerFunctionRequest::default(),
        )
        .await
        .unwrap_err()
    ));

    let fn_err = start_http_server(fixed_http_server_body(200, r#"{"error":"no data"}"#)).await;
    let err = call_customer_function(
        &Function {
            name: "fnerr".into(),
            func_url: fn_err.url.clone(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap_err();
    assert!(is_custom_function_error(&err));
    assert!(err.to_string().contains("no data"));

    // Unreachable, unsupported scheme, invalid URL
    for url in ["ftp://x", "http://a b/", "http://127.0.0.1:1/closed"] {
        let e = call_customer_function(
            &Function {
                name: "badurl".into(),
                func_url: url.into(),
                ..Function::default()
            },
            &CustomerFunctionRequest::default(),
        )
        .await
        .unwrap_err();
        assert!(is_custom_function_error(&e), "url={url}");
    }

    // Exact 1 MiB body succeeds; >1 MiB (chunked) fails
    let exact_server = start_http_server(|_, _| {
        let prefix = br#"{"result":""#;
        let suffix = br#""}"#;
        let fill = vec![b'a'; MAX_RESPONSE_BYTES - prefix.len() - suffix.len()];
        let mut body = Vec::with_capacity(MAX_RESPONSE_BYTES);
        body.extend_from_slice(prefix);
        body.extend_from_slice(&fill);
        body.extend_from_slice(suffix);
        assert_eq!(body.len(), MAX_RESPONSE_BYTES);
        (200, vec![body], Duration::ZERO)
    })
    .await;
    let val = call_customer_function(
        &Function {
            name: "exact".into(),
            func_url: exact_server.url.clone(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap();
    assert!(val.is_string());

    let over_server = start_http_server(|_, _| {
        let part1 = vec![b'x'; MAX_RESPONSE_BYTES / 2];
        let part2 = vec![b'y'; MAX_RESPONSE_BYTES / 2 + 16];
        (200, vec![part1, part2], Duration::ZERO)
    })
    .await;
    let over_err = call_customer_function(
        &Function {
            name: "big".into(),
            func_url: over_server.url.clone(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap_err();
    assert!(is_custom_function_error(&over_err));
    assert!(over_err.to_string().contains("exceeds"));
}

#[tokio::test]
async fn https_custom_function_ca_trust_and_delegator() {
    let https = start_https_server(r#"{"result":1}"#);

    // Valid CA PEM succeeds
    let got = call_customer_function(
        &Function {
            name: "own-ca".into(),
            func_url: https.url.clone(),
            ca: https.ca_pem.clone(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(got, json!(1));

    // Without CA PEM, self-signed server is rejected
    assert!(is_custom_function_error(
        &call_customer_function(
            &Function {
                name: "untrusted".into(),
                func_url: https.url.clone(),
                ..Function::default()
            },
            &CustomerFunctionRequest::default(),
        )
        .await
        .unwrap_err()
    ));

    // Non-empty CA field with no PEM certificates -> empty CA certificate bundle error
    let empty_ca_err = call_customer_function(
        &Function {
            name: "bad-ca".into(),
            func_url: https.url.clone(),
            ca: "not a valid pem".into(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap_err();
    assert!(is_custom_function_error(&empty_ca_err));
    assert!(empty_ca_err.to_string().contains("empty CA certificate bundle"));

    // HTTPS evaluated through full PolicyEvalImpl on current_thread runtime
    let eval = eval_from_json(&format!(
        r#"{{
            "functions":[{{"name":"testsum1","funcURL":{url:?},"ca":{ca:?}}}],
            "services":[{{"name":"crm","policies":[{{"id":"p1","effect":"grant","permissions":[{{"resource":"/node1","actions":["get"]}}],"condition":"testsum1(1,2) == 1"}}]}}]
        }}"#,
        url = https.url,
        ca = https.ca_pem
    ));
    assert!(eval.is_allowed(&req_ctx("crm", None, "/node1", "get")).await.allowed);

    // Delegator test: verifies Delegated payload {"function":...,"request":...}
    let captured = Arc::new(parking_lot::Mutex::new(None::<Value>));
    let captured_bg = captured.clone();
    let delegator = start_http_server(move |_, body| {
        let v: Value = serde_json::from_slice(&body).unwrap();
        *captured_bg.lock() = Some(v);
        (
            200,
            vec![br#"{"result":"via delegator"}"#.to_vec()],
            Duration::ZERO,
        )
    })
    .await;

    let cf = Function {
        name: "f".into(),
        func_url: "https://customer/f".into(),
        ..Function::default()
    };
    let res = call_customer_function_via_delegator(
        &delegator.url,
        &cf,
        &CustomerFunctionRequest {
            params: vec![json!(1.0)],
        },
    )
    .await
    .unwrap();
    assert_eq!(res, json!("via delegator"));
    let req_json = captured.lock().clone().unwrap();
    assert_eq!(req_json["function"]["funcURL"], json!("https://customer/f"));
    assert_eq!(req_json["request"]["params"], json!([1.0]));

    // Invalid delegator URL fails
    assert!(is_custom_function_error(
        &call_customer_function_via_delegator(
            "http://a b/",
            &cf,
            &CustomerFunctionRequest::default(),
        )
        .await
        .unwrap_err()
    ));

    // Evaluator configured with funcsvc_endpoint delegates calls
    let eval_del = eval_from_json_with_options(
        r#"{
            "functions":[{"name":"f","funcURL":"https://customer/f"}],
            "services":[{"name":"app","policies":[{"id":"1","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r","actions":["read"]}],"condition":"f() == 'via delegator'"}]}]
        }"#,
        EvaluatorOptions::default().with_funcsvc_endpoint(delegator.url.clone()),
    );
    assert!(eval_del.is_allowed(&alice_ctx("app", "r", "read")).await.allowed);
}

#[tokio::test]
async fn http_custom_function_timeout_fails_closed() {
    // Client timeout is 5s; delay 5.4s so reqwest times out cleanly.
    let slow = start_http_server(|_, _| {
        (
            200,
            vec![br#"{"result":true}"#.to_vec()],
            Duration::from_millis(5400),
        )
    })
    .await;
    let err = call_customer_function(
        &Function {
            name: "slow".into(),
            func_url: slow.url.clone(),
            ..Function::default()
        },
        &CustomerFunctionRequest::default(),
    )
    .await
    .unwrap_err();
    assert!(is_custom_function_error(&err));
}

#[tokio::test]
async fn custom_function_failure_fails_closed_across_all_apis() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let failing = start_http_server(move |_, _| {
        calls_bg.fetch_add(1, Ordering::SeqCst);
        (
            200,
            vec![br#"{"error":"function unavailable"}"#.to_vec()],
            Duration::ZERO,
        )
    })
    .await;

    // 1. Failing grant policy (cachable=true must STILL not cache errors!)
    let eval_grant = eval_from_json(&format!(
        r#"{{
            "functions":[{{"name":"boom","funcURL":{url:?},"resultCachable":true,"resultTTL":60}}],
            "services":[{{"name":"app","policies":[{{"id":"grant","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}],"condition":"boom() == 1"}}]}}]
        }}"#,
        url = failing.url
    ));
    for _ in 0..2 {
        let d = eval_grant.is_allowed(&alice_ctx("app", "r", "read")).await;
        assert!(!d.allowed);
        assert_eq!(d.reason, Reason::ErrorInEvaluation);
        let err = d.error.unwrap();
        assert!(is_custom_function_error(&err));
        assert_eq!(err.code(), ErrorCode::CustomerFuncError);
        assert!(err.to_string().contains("boom"));
        assert!(err.to_string().contains("function unavailable"));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(eval_grant.runtime_policy_store().function_result_cache.is_empty());

    // Diagnose & internal_is_allowed fail closed
    let diag_err = eval_grant
        .diagnose(&alice_ctx("app", "r", "read"))
        .await
        .unwrap_err();
    assert!(is_custom_function_error(&diag_err));
    let mut er = EvaluationResult::default();
    let d_int = eval_grant
        .internal_is_allowed(&alice_ctx("app", "r", "read"), Some(&mut er))
        .await;
    assert!(!d_int.allowed);
    assert_eq!(d_int.reason, Reason::ErrorInEvaluation);
    assert!(!er.allowed);
    assert_eq!(er.reason, Reason::ErrorInEvaluation);
    assert!(er.policies.is_empty());

    // GetAllGrantedPermissions fails closed
    let perms_err = eval_grant
        .get_all_granted_permissions(&alice_ctx("app", "r", "read"))
        .await
        .unwrap_err();
    assert!(is_custom_function_error(&perms_err));

    // 2. Failing deny policy cannot be bypassed by unconditional grant
    let eval_deny = eval_from_json(&format!(
        r#"{{
            "functions":[{{"name":"boom","funcURL":{url:?}}}],
            "services":[{{"name":"app","policies":[
                {{"id":"grant","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}]}},
                {{"id":"deny","effect":"deny","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}],"condition":"boom() == 1"}}
            ]}}]
        }}"#,
        url = failing.url
    ));
    let d_deny = eval_deny.is_allowed(&alice_ctx("app", "r", "read")).await;
    assert!(!d_deny.allowed);
    assert!(is_custom_function_error(&d_deny.error.unwrap()));

    // 3. Failing role policy fails GetAllGrantedRoles, GetAllGrantedPermissions, IsAllowed
    let eval_role = eval_from_json(&format!(
        r#"{{
            "functions":[{{"name":"boom","funcURL":{url:?}}}],
            "services":[{{"name":"app",
                "rolePolicies":[{{"id":"rp","effect":"grant","roles":["admin"],"principals":["user:alice"],"condition":"boom() == 1"}}],
                "policies":[{{"id":"grant","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}]}}]
            }}]
        }}"#,
        url = failing.url
    ));
    let ctx = alice_ctx("app", "r", "read");
    assert!(is_custom_function_error(
        &eval_role.get_all_granted_roles(&ctx).await.unwrap_err()
    ));
    assert!(is_custom_function_error(
        &eval_role.get_all_granted_permissions(&ctx).await.unwrap_err()
    ));
    assert!(is_custom_function_error(
        &eval_role.is_allowed(&ctx).await.error.unwrap()
    ));

    // CustomFunctionError utility check
    let non_cf = SpeedleError::new(ErrorCode::StoreError, "db down");
    assert!(!is_custom_function_error(&non_cf));
    let cf_err = SpeedleError::from(CustomFunctionError {
        function: "f".into(),
        source: non_cf,
    });
    assert!(is_custom_function_error(&cf_err));
}

#[tokio::test]
async fn function_result_cache_ttl_eviction_and_bounds() {
    let now_ts = Arc::new(AtomicI64::new(1_700_000_000));
    let now_ts_bg = now_ts.clone();
    let clock: speedle_eval::Clock = Arc::new(move || {
        let secs = now_ts_bg.load(Ordering::SeqCst);
        FixedOffset::east_opt(0)
            .unwrap()
            .timestamp_opt(secs, 0)
            .unwrap()
    });

    let cache = FuncResultCache::new(clock.clone());
    assert!(cache.is_empty());

    let expiring = Function {
        name: "f".into(),
        result_cachable: true,
        result_ttl: 60,
        ..Function::default()
    };
    let forever = Function {
        name: "g".into(),
        result_cachable: true,
        result_ttl: 0,
        ..Function::default()
    };
    let uncached = Function {
        name: "h".into(),
        result_cachable: false,
        ..Function::default()
    };

    cache.add_to_cache("f([1])".into(), &expiring, json!("fresh"));
    cache.add_to_cache("g([1])".into(), &forever, json!("forever"));
    cache.add_to_cache("h([1])".into(), &uncached, json!("not_cached"));
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.read_from_cache("f([1])", &expiring), Some(json!("fresh")));
    assert_eq!(cache.read_from_cache("h([1])", &uncached), None);

    // Advance past TTL (60s) -> expired on read
    now_ts.store(1_700_000_061, Ordering::SeqCst);
    assert_eq!(cache.read_from_cache("f([1])", &expiring), None);
    assert_eq!(cache.len(), 1);

    // Advance past next_sweep (1800s) to trigger periodic sweep on add/read
    cache.add_to_cache("f([2])".into(), &expiring, json!("stale"));
    now_ts.store(1_700_002_000, Ordering::SeqCst);
    cache.clean_expired_result();
    assert_eq!(cache.len(), 1); // g([1]) remains, f([2]) cleaned
    assert_eq!(cache.read_from_cache("g([1])", &forever), Some(json!("forever")));

    cache.delete_from_cache("g");
    assert!(cache.is_empty());

    // Bounded to MAX_FUNC_RESULT_CACHE_ENTRIES and existing key updates when full
    for i in 0..(MAX_FUNC_RESULT_CACHE_ENTRIES + 10) {
        cache.add_to_cache(format!("f([{i}])"), &forever, json!(i));
    }
    assert_eq!(cache.len(), MAX_FUNC_RESULT_CACHE_ENTRIES);
    cache.add_to_cache("f([0])".into(), &forever, json!("updated"));
    assert_eq!(
        cache.read_from_cache("f([0])", &forever),
        Some(json!("updated"))
    );

    // Clean expired via PolicyEvalImpl + FunctionAdd/FunctionDelete runtime updates
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let srv = start_http_server(move |_, body| {
        calls_bg.fetch_add(1, Ordering::SeqCst);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let arg = v["params"].as_array().and_then(|a| a.first()).cloned();
        let res = match arg {
            Some(Value::Number(_)) => json!(true),
            _ => json!(false),
        };
        (
            200,
            vec![serde_json::to_vec(&json!({"result": res})).unwrap()],
            Duration::ZERO,
        )
    })
    .await;

    let store = MockStore::new(PolicyStore {
        functions: vec![],
        services: vec![speedle_api::pms::Service {
            name: "app".into(),
            policies: vec![speedle_api::pms::Policy {
                id: "1".into(),
                effect: "grant".into(),
                principals: vec![vec!["user:alice".into()]],
                permissions: vec![speedle_api::pms::Permission {
                    resource: "r".into(),
                    actions: vec!["read".into()],
                    ..Default::default()
                }],
                condition: "isOpen(x)".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    });
    let eval = new_with_store_and_options(
        store,
        EvaluatorOptions::default().with_clock(clock.clone()),
    )
    .await
    .unwrap();

    let mut ctx_num = alice_ctx("app", "r", "read");
    ctx_num.attributes.insert("x".into(), json!(1));
    assert!(!eval.is_allowed(&ctx_num).await.allowed);

    eval.apply_store_change(StoreChangeEvent::new(
        EventType::FunctionAdd,
        1,
        StoreEventContent::Function(Box::new(Function {
            name: "isOpen".into(),
            func_url: srv.url.clone(),
            result_cachable: true,
            result_ttl: 30,
            ..Function::default()
        })),
    ))
    .await
    .unwrap();

    // Cached hit on repeated numeric call, distinct key for string "1"
    assert!(eval.is_allowed(&ctx_num).await.allowed);
    assert!(eval.is_allowed(&ctx_num).await.allowed);
    let mut ctx_str = alice_ctx("app", "r", "read");
    ctx_str.attributes.insert("x".into(), json!("1"));
    assert!(!eval.is_allowed(&ctx_str).await.allowed);
    assert!(!eval.is_allowed(&ctx_str).await.allowed);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    now_ts.fetch_add(40, Ordering::SeqCst);
    eval.clean_expired_function_result();
    assert!(eval.runtime_policy_store().function_result_cache.is_empty());

    // FunctionDelete clears cache & removes function
    assert!(eval.is_allowed(&ctx_num).await.allowed);
    eval.apply_store_change(StoreChangeEvent::new(
        EventType::FunctionDelete,
        2,
        StoreEventContent::FunctionNames(vec!["isOpen".into()]),
    ))
    .await
    .unwrap();
    assert!(!eval
        .runtime_policy_store()
        .functions
        .contains_key("isOpen"));
    assert!(!eval.is_allowed(&ctx_num).await.allowed);

    // Key uniqueness & non-finite argument rejection
    let key_inputs = [
        vec![json!(1.0)],
        vec![json!("1")],
        vec![json!(true)],
        vec![json!("true")],
        vec![Value::Null],
        vec![json!("<nil>")],
        vec![json!("a b")],
        vec![json!("a"), json!("b")],
        vec![json!(["a", "b"])],
        vec![json!("[a b]")],
    ];
    let mut seen = std::collections::HashSet::new();
    for args in &key_inputs {
        let k = get_key("f", args).unwrap();
        assert!(seen.insert(k));
    }
}

#[tokio::test]
async fn custom_function_type_validation_and_caching() {
    // Direct unit checks on custom_function_types
    assert!(custom_function_value_matches("string", &json!("ok")));
    assert!(custom_function_value_matches("numeric", &json!(3.5)));
    assert!(custom_function_value_matches("bool", &json!(true)));
    assert!(custom_function_value_matches("datetime", &json!(1577934245)));
    assert!(custom_function_value_matches(
        "datetime",
        &json!("2020-01-02T03:04:05Z")
    ));
    assert!(!custom_function_value_matches("datetime", &json!("not-a-date")));
    assert!(!custom_function_value_matches("unknown", &json!(1)));
    assert!(custom_function_value_matches("numeric[]", &json!([1, 2, 3])));
    assert!(!custom_function_value_matches("numeric[]", &json!([1, "a"])));

    // 20,000-element list parameter matching (linear DP)
    let large_nums: Vec<Value> = (0..20_000).map(|i| json!(i as f64)).collect();
    assert!(match_declared_arguments(
        &["numeric[]".into(), "numeric[]".into()],
        &large_nums
    ));
    let mut surrounded = vec![json!(1.0)];
    surrounded.extend(large_nums.clone());
    surrounded.push(json!(2.0));
    assert!(match_declared_arguments(
        &["numeric[]".into(), "numeric".into(), "numeric[]".into()],
        &surrounded
    ));
    let mut mixed = vec![json!("split")];
    mixed.extend(large_nums.clone());
    assert!(match_declared_arguments(
        &["string".into(), "numeric[]".into(), "numeric[]".into()],
        &mixed
    ));
    let mut bad_trail = large_nums;
    bad_trail.push(json!("x"));
    assert!(!match_declared_arguments(
        &["string".into(), "numeric[]".into(), "bool".into()],
        &bad_trail
    ));

    let fn_multi = Function {
        name: "f".into(),
        params: vec!["numeric".into(), "string[]".into(), "bool".into()],
        result: "bool".into(),
        ..Function::default()
    };
    assert!(check_custom_function_arguments(&fn_multi, &[json!(1), json!("a"), json!(true)]).is_ok());
    assert!(check_custom_function_arguments(&fn_multi, &[json!(1), json!(2), json!(true)]).is_err());
    assert!(check_custom_function_result(&fn_multi, &json!(true)).is_ok());
    assert!(check_custom_function_result(&fn_multi, &json!("bad")).is_err());

    // End-to-end HTTP tests for zero-arg {"params":[]}, matching types, mismatches, cached result recheck
    let last_body = Arc::new(parking_lot::Mutex::new(String::new()));
    let last_body_bg = last_body.clone();
    let srv_true = start_http_server(move |_, body| {
        *last_body_bg.lock() = String::from_utf8_lossy(&body).into_owned();
        (200, vec![br#"{"result":true}"#.to_vec()], Duration::ZERO)
    })
    .await;

    let eval_zero = eval_from_json(&format!(
        r#"{{
            "functions":[{{"name":"f","funcURL":{url:?},"result":"bool"}}],
            "services":[{{"name":"app","policies":[{{"id":"g","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}],"condition":"f()"}}]}}]
        }}"#,
        url = srv_true.url
    ));
    assert!(eval_zero.is_allowed(&alice_ctx("app", "r", "read")).await.allowed);
    assert_eq!(last_body.lock().as_str(), r#"{"params":[]}"#);

    // Matching scalar, list, empty list, datetime, object/nested arg
    for (params_json, cond, attrs, resp_body) in [
        (r#"["numeric","string"]"#, "f(1, 'a') == 7", json!({}), r#"{"result":7}"#),
        (r#"["numeric[]"]"#, "f((1, 2, 3))", json!({}), r#"{"result":true}"#),
        (r#"["numeric[]"]"#, "f(1)", json!({}), r#"{"result":true}"#),
        (r#"["string[]"]"#, "f(groups)", json!({"groups": []}), r#"{"result":true}"#),
        (r#"["string[]"]"#, "f(groups)", json!({"groups": ["a", "b"]}), r#"{"result":true}"#),
        (r#"["datetime"]"#, "f('2020-01-02T03:04:05Z')", json!({}), r#"{"result":true}"#),
        (r#"["datetime"]"#, "f(attr_time)", json!({"attr_time": 1577934245.0}), r#"{"result":true}"#),
    ] {
        let srv = start_http_server(fixed_http_server_body(200, resp_body)).await;
        let eval = eval_from_json(&format!(
            r#"{{
                "functions":[{{"name":"f","funcURL":{url:?},"params":{params_json}}}],
                "services":[{{"name":"app","policies":[{{"id":"g","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}],"condition":{cond:?}}}]}}]
            }}"#,
            url = srv.url
        ));
        let mut ctx = alice_ctx("app", "r", "read");
        ctx.attributes = serde_json::from_value(attrs).unwrap();
        assert!(eval.is_allowed(&ctx).await.allowed, "cond={cond}");
    }

    // Mismatches fail closed without exposing argument values
    let srv_str = start_http_server(fixed_http_server_body(200, r#"{"result":"not-a-number"}"#)).await;
    for (extra, cond, want_msg) in [
        (r#","params":["numeric","string"]"#, "f(1) == 1", "expects 2 parameters, got 1"),
        (r#","params":["numeric"]"#, "f('secret-value') == 1", "parameter 1 has wrong type, want numeric"),
        (r#","params":["numeric[]"]"#, "f(true) == 1", "parameter 1 has wrong type, want numeric[]"),
        (r#","params":["numeric[]"]"#, "f(('a', 'b')) == 1", "parameter 1 has wrong type, want numeric[]"),
        (r#","result":"numeric""#, "f() == 1", "result has wrong type, want numeric"),
    ] {
        let eval = eval_from_json(&format!(
            r#"{{
                "functions":[{{"name":"f","funcURL":{url:?}{extra}}}],
                "services":[{{"name":"app","policies":[{{"id":"g","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}],"condition":{cond:?}}}]}}]
            }}"#,
            url = srv_str.url
        ));
        let d = eval.is_allowed(&alice_ctx("app", "r", "read")).await;
        assert!(!d.allowed);
        assert_eq!(d.reason, Reason::ErrorInEvaluation);
        let err = d.error.unwrap();
        assert!(is_custom_function_error(&err));
        assert!(err.to_string().contains(want_msg), "err={err}");
        assert!(!err.to_string().contains("secret-value"));
    }

    // Cached result rechecked against declared result type; type mismatch is not cached
    let count = Arc::new(AtomicUsize::new(0));
    let count_bg = count.clone();
    let srv_text = start_http_server(move |_, _| {
        count_bg.fetch_add(1, Ordering::SeqCst);
        (200, vec![br#"{"result":"text"}"#.to_vec()], Duration::ZERO)
    })
    .await;
    let eval_cached = eval_from_json(&format!(
        r#"{{
            "functions":[{{"name":"f","funcURL":{url:?},"resultCachable":true,"resultTTL":60,"result":"numeric"}}],
            "services":[{{"name":"app","policies":[{{"id":"g","effect":"grant","principals":[["user:alice"]],"permissions":[{{"resource":"r","actions":["read"]}}],"condition":"f() == 1"}}]}}]
        }}"#,
        url = srv_text.url
    ));
    let key = get_key("f", &[]).unwrap();
    eval_cached
        .runtime_policy_store()
        .function_result_cache
        .add_to_cache(
            key,
            &Function {
                name: "f".into(),
                result_cachable: true,
                ..Function::default()
            },
            json!("text"),
        );
    let d_cached = eval_cached.is_allowed(&alice_ctx("app", "r", "read")).await;
    assert!(is_custom_function_error(&d_cached.error.unwrap()));
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // Clear cache, call twice -> server hit twice (rejected result not cached)
    eval_cached
        .runtime_policy_store()
        .function_result_cache
        .delete_from_cache("f");
    for _ in 0..2 {
        let d = eval_cached.is_allowed(&alice_ctx("app", "r", "read")).await;
        assert!(is_custom_function_error(&d.error.unwrap()));
    }
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn host_function_caller_wasm_contract() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let seen_empty = Arc::new(AtomicBool::new(false));
    let seen_empty_bg = seen_empty.clone();

    let caller: Arc<dyn HostFunctionCaller> = Arc::new(
        move |f: &Function, req: &CustomerFunctionRequest| -> speedle_api::Result<Value> {
            calls_bg.fetch_add(1, Ordering::SeqCst);
            if f.name == "empty" {
                if req.params.is_empty() {
                    seen_empty_bg.store(true, Ordering::SeqCst);
                }
                return Ok(json!(true));
            }
            if f.name == "boom" {
                return Err(SpeedleError::new(
                    ErrorCode::CustomerFuncError,
                    "host function failed",
                ));
            }
            if f.name == "badret" {
                return Ok(json!("yes"));
            }
            let level = req.params[0].as_f64().unwrap_or(0.0);
            Ok(json!(level > 0.0))
        },
    );

    let ps: PolicyStore = serde_json::from_str(
        r#"{
        "functions":[
            {"name":"remote","funcURL":"https://example.invalid","params":["numeric"],"result":"bool"},
            {"name":"empty","funcURL":"https://example.invalid","result":"bool"},
            {"name":"boom","funcURL":"https://example.invalid","result":"bool"},
            {"name":"badret","funcURL":"https://example.invalid","result":"bool"}
        ],
        "services":[{
            "name":"app",
            "policies":[
                {"id":"p1","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r1","actions":["read"]}],"condition":"remote(level)"},
                {"id":"p2","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r2","actions":["read"]}],"condition":"empty()"},
                {"id":"p3","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r3","actions":["read"]}],"condition":"boom()"},
                {"id":"p4","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r4","actions":["read"]}],"condition":"remote('high')"},
                {"id":"p5","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r5","actions":["read"]}],"condition":"badret() == true"}
            ]
        }]
    }"#,
    )
    .unwrap();

    let eval = new_from_policy_store_with_options(
        ps,
        EvaluatorOptions::default().with_host_function_caller(caller),
    )
    .unwrap();

    let mut ctx1 = alice_ctx("app", "r1", "read");
    ctx1.attributes.insert("level".into(), json!(1.0));
    assert!(eval.is_allowed(&ctx1).await.allowed);
    ctx1.attributes.insert("level".into(), json!(0.0));
    assert!(!eval.is_allowed(&ctx1).await.allowed);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    assert!(eval.is_allowed(&alice_ctx("app", "r2", "read")).await.allowed);
    assert!(seen_empty.load(Ordering::SeqCst));

    for res in ["r3", "r4", "r5"] {
        let d = eval.is_allowed(&alice_ctx("app", res, "read")).await;
        assert!(!d.allowed, "res={res}");
        assert_eq!(d.reason, Reason::ErrorInEvaluation, "res={res}");
        assert!(is_custom_function_error(&d.error.unwrap()), "res={res}");
        let diag_err = eval
            .diagnose(&alice_ctx("app", res, "read"))
            .await
            .unwrap_err();
        assert!(is_custom_function_error(&diag_err));
    }

    // Non-finite numeric argument (NaN via 0.0/0.0 in condition) rejected cleanly
    let eval_nan = new_from_policy_store_with_options(
        serde_json::from_str(
            r#"{
            "functions":[{"name":"remote","funcURL":"https://example.invalid"}],
            "services":[{"name":"app","policies":[{"id":"p","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r","actions":["read"]}],"condition":"remote(0/0)"}]}]
        }"#,
        )
        .unwrap(),
        EvaluatorOptions::default().with_host_function_caller(Arc::new(
            |_: &Function, _: &CustomerFunctionRequest| Ok(json!(true)),
        )),
    )
    .unwrap();
    let d_nan = eval_nan.is_allowed(&alice_ctx("app", "r", "read")).await;
    assert!(!d_nan.allowed);
    assert!(is_custom_function_error(&d_nan.error.unwrap()));

    // Nested object/array attributes passed to host caller (top-level array flattens one level)
    let eval_nested = new_from_policy_store_with_options(
        serde_json::from_str(
            r#"{
            "functions":[{"name":"echo","funcURL":"https://example.invalid"}],
            "services":[{"name":"app","policies":[{"id":"p","effect":"grant","principals":[["user:alice"]],"permissions":[{"resource":"r","actions":["read"]}],"condition":"echo(arr, obj)"}]}]
        }"#,
        )
        .unwrap(),
        EvaluatorOptions::default().with_host_function_caller(Arc::new(
            |_: &Function, req: &CustomerFunctionRequest| {
                Ok(json!(
                    req.params.len() == 2 && req.params[0].is_array() && req.params[1].is_object()
                ))
            },
        )),
    )
    .unwrap();
    let mut ctx_nested = alice_ctx("app", "r", "read");
    ctx_nested.attributes = BTreeMap::from([
        ("arr".into(), json!([[1, 2]])),
        ("obj".into(), json!({"k": 1.0})),
    ]);
    assert!(eval_nested.is_allowed(&ctx_nested).await.allowed);
}
