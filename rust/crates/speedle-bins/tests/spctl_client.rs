//! PMS REST client: URL building, token transport rules, TLS setup, status
//! handling, redirects and error guidance.
mod common;

use common::{reply, serve, Reply};
use reqwest::{Method, StatusCode};
use speedle_bins::spctl::{
    client::{error_message, get_url, redact, validate_token_transport, Client},
    config::Config,
};
use std::fs;

fn cfg(endpoint: &str, token: &str) -> Config {
    Config {
        pms_endpoint: endpoint.into(),
        token: token.into(),
        ..Default::default()
    }
}

fn msg(status: u16, method: Method, code: &str, retry: &str) -> String {
    error_message(
        StatusCode::from_u16(status).unwrap(),
        &method,
        &["service", "books"],
        code,
        retry,
        "secret",
    )
}

#[test]
fn url_segments_are_joined_and_normalised() {
    let base = "http://h/policy-mgmt/v1/";
    assert_eq!(get_url(base, &[]).unwrap().as_str(), base);
    assert_eq!(get_url(base, &["", ""]).unwrap().as_str(), base);
    assert_eq!(
        get_url(base, &["service", "a/b", ".", "", "c"])
            .unwrap()
            .as_str(),
        "http://h/policy-mgmt/v1/service/a/b/c"
    );
    assert_eq!(
        get_url(base, &["service", "..", "function"])
            .unwrap()
            .as_str(),
        "http://h/policy-mgmt/v1/function"
    );
    assert_eq!(
        get_url("http://h/x", &["y z"]).unwrap().as_str(),
        "http://h/x/y%20z"
    );
    assert!(get_url("not a url", &["a"]).is_err());
    let e = get_url("mailto:someone@example.org", &["a"]).unwrap_err();
    assert_eq!(e.to_string(), "invalid PMS endpoint");
}

#[test]
fn token_transport_rules() {
    let ok = |u: &str, t: &str| validate_token_transport(&u.parse().unwrap(), t);
    // No token: any scheme and host
    ok("ftp://example.org", "").unwrap();
    ok("http://example.org", "").unwrap();
    ok("https://example.org", "t").unwrap();
    ok("http://LOCALHOST", "t").unwrap();
    ok("http://[::ffff:127.0.0.1]", "t").unwrap();
    let e = ok("ftp://localhost", "t").unwrap_err().to_string();
    assert!(e.contains("require an https:// endpoint"), "{e}");
    let e = ok("http://10.0.0.1", "t").unwrap_err().to_string();
    assert!(e.contains("non-loopback host \"10.0.0.1\""), "{e}");
    assert!(ok("http://[2001:db8::1]", "t").is_err());
    assert!(ok("http://[::ffff:10.0.0.1]", "t").is_err());
}

#[test]
fn redaction() {
    assert_eq!(redact("a secret b", ""), "a secret b");
    assert_eq!(
        redact("a secret b secret", "secret"),
        "a [redacted] b [redacted]"
    );
}

#[test]
fn error_messages_for_every_status_family() {
    let cases = [
        (401, "invalid_token", "authentication failed (401 Unauthorized): check the API token and endpoint"),
        (403, "insufficient_scope", "authorization failed (403 Forbidden): the API token needs pms:read for reads or pms:write for writes"),
        (404, "not_found", "requested resource not found (404 Not Found)"),
        (404, "service_not_found", "requested resource not found (404 Not Found)"),
        (404, "policy_not_found", "requested resource not found (404 Not Found)"),
        (409, "service_exists", "service already exists (409 Conflict)"),
        (409, "policy_exists", "policy already exists (409 Conflict)"),
        (409, "", "409 Conflict"),
        (429, "daily_quota_exceeded", "daily quota exceeded (429 Too Many Requests): retry after the quota resets"),
        (429, "", "request rate limited (429 Too Many Requests): retry later with bounded backoff"),
        (429, "slow_down", "request rate limited (429 Too Many Requests): retry later with bounded backoff"),
        (429, "quota_unavailable", "quota exceeded (429 Too Many Requests): reduce policy usage before retrying"),
        (503, "quota_unavailable", "quota service unavailable (503 Service Unavailable): retry later with bounded backoff"),
        (403, "policy_quota_exceeded", "quota exceeded (403 Forbidden): reduce policy usage before retrying"),
        (404, "", "service books not found"),
        (401, "", "401 Unauthorized"),
        (403, "other", "403 Forbidden"),
        (400, "bad secret", "400 Bad Request: bad [redacted]"),
        (400, "", "400 Bad Request"),
        (500, "boom", "500 Internal Server Error"),
    ];
    for (status, code, want) in cases {
        assert_eq!(msg(status, Method::GET, code, ""), want, "{status} {code}");
    }
    // 404 on a non-GET request does not name the resource
    assert_eq!(msg(404, Method::DELETE, "", ""), "404 Not Found");
    // Retry-After is appended only for 429 and is redacted
    assert_eq!(
        msg(429, Method::GET, "", "secret"),
        "request rate limited (429 Too Many Requests): retry later with bounded backoff; Retry-After: [redacted]"
    );
    assert_eq!(msg(503, Method::GET, "", "5"), "503 Service Unavailable");
}

#[test]
fn request_building() {
    let client = Client::new(&cfg("http://127.0.0.1:1/base/?b=2&a=1&z=9", "")).unwrap();
    let req = client
        .build_request(Method::GET, &["service"], &[("z", "new"), ("c", "3")], None)
        .unwrap();
    assert_eq!(
        req.url().as_str(),
        "http://127.0.0.1:1/base/service?a=1&b=2&c=3&z=new"
    );
    assert!(req.headers().get("authorization").is_none());
    assert!(req.headers().get("content-type").is_none());
    // Without parameters the existing query is untouched
    let req = client
        .build_request(Method::DELETE, &[], &[], None)
        .unwrap();
    assert_eq!(req.url().as_str(), "http://127.0.0.1:1/base/?b=2&a=1&z=9");
}

#[test]
fn client_construction_errors() {
    let e = Client::new(&cfg("::bad::", "")).err().unwrap().to_string();
    assert_eq!(e, "Fail to parse URL");
    assert!(Client::new(&cfg("http://example.org/", "tok")).is_err());
    // Nonpositive timeouts disable the timeout
    let mut c = cfg("http://localhost/", "tok");
    c.timeout = 0;
    Client::new(&c).unwrap();
    c.timeout = -1;
    Client::new(&c).unwrap();
}

#[test]
fn tls_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = |n: &str| dir.path().join(n).to_string_lossy().into_owned();
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(path("ca.pem"), pair.cert.pem()).unwrap();
    fs::write(path("key.pem"), pair.key_pair.serialize_pem()).unwrap();
    fs::write(path("empty.pem"), "").unwrap();
    let base = cfg("https://localhost/", "");

    // skipverify without a token is allowed
    Client::new(&Config {
        skipverify: true,
        ..base.clone()
    })
    .unwrap();
    // skipverify with a token is refused
    let e = Client::new(&Config {
        skipverify: true,
        token: "t".into(),
        ..base.clone()
    })
    .err()
    .unwrap();
    assert!(e.to_string().contains("--skipverify"));
    // CA bundle: missing, empty, valid
    let e = Client::new(&Config {
        cacert: path("missing.pem"),
        ..base.clone()
    })
    .err()
    .unwrap();
    assert!(e.to_string().starts_with("open "), "{e}");
    let e = Client::new(&Config {
        cacert: path("empty.pem"),
        ..base.clone()
    })
    .err()
    .unwrap();
    assert!(e.to_string().contains("no CA certificates found"), "{e}");
    Client::new(&Config {
        cacert: path("ca.pem"),
        token: "t".into(),
        ..base.clone()
    })
    .unwrap();
    // Client identity: missing key setting, missing files, valid pair
    let e = Client::new(&Config {
        cert: path("ca.pem"),
        ..base.clone()
    })
    .err()
    .unwrap();
    assert_eq!(e.to_string(), "TLS KeyFile is not specified");
    let e = Client::new(&Config {
        cert: path("nocert.pem"),
        key: path("key.pem"),
        ..base.clone()
    })
    .err()
    .unwrap();
    assert!(e.to_string().contains("nocert.pem"));
    let e = Client::new(&Config {
        cert: path("ca.pem"),
        key: path("nokey.pem"),
        ..base.clone()
    })
    .err()
    .unwrap();
    assert!(e.to_string().contains("nokey.pem"));
    Client::new(&Config {
        cert: path("ca.pem"),
        key: path("key.pem"),
        ..base
    })
    .unwrap();
}

#[tokio::test]
async fn successful_methods_and_status_codes() {
    let mock = serve(|r| match (r.method.as_str(), r.target.as_str()) {
        ("GET", _) => reply(200, r#"{"name":"x"}"#),
        ("POST", t) if t.ends_with("/created") => reply(201, "made"),
        ("POST", _) => reply(200, "ok"),
        ("DELETE", t) if t.ends_with("/gone") => reply(204, ""),
        _ => reply(200, ""),
    })
    .await;
    let client = Client::new(&cfg(&mock.url, "tok")).unwrap();
    assert_eq!(
        client.get(&["service", "x"], &[("q", "1")]).await.unwrap(),
        br#"{"name":"x"}"#
    );
    assert_eq!(
        client.post(&["created"], b"{}".to_vec()).await.unwrap(),
        "made"
    );
    assert_eq!(client.post(&["other"], b"{}".to_vec()).await.unwrap(), "ok");
    client.delete(&["gone"]).await.unwrap();
    // DELETE must return 204; a 200 is reported as an error
    let e = client.delete(&["kept"]).await.unwrap_err();
    assert_eq!(e.to_string(), "200 OK");
    let reqs = mock.requests();
    assert_eq!(reqs[0].target, "/policy-mgmt/v1/service/x?q=1");
    assert_eq!(reqs[0].header("authorization"), Some("Bearer tok"));
    assert_eq!(reqs[1].header("content-type"), Some("application/json"));
    assert_eq!(reqs[1].body, b"{}");
}

#[tokio::test]
async fn error_bodies_and_headers() {
    let mock = serve(|r| {
        if r.target.ends_with("/quota") {
            Reply {
                status: 429,
                headers: vec![("Retry-After".into(), "30".into())],
                body: r#"{"error":"daily_quota_exceeded"}"#.into(),
            }
        } else if r.target.ends_with("/big") {
            reply(400, &"x".repeat((1 << 20) + 4096))
        } else {
            reply(404, "not json")
        }
    })
    .await;
    let client = Client::new(&cfg(&mock.url, "")).unwrap();
    let e = client.get(&["quota"], &[]).await.unwrap_err().to_string();
    assert!(e.starts_with("daily quota exceeded"), "{e}");
    assert!(e.ends_with("; Retry-After: 30"), "{e}");
    let e = client.get(&["service", "nope"], &[]).await.unwrap_err();
    assert_eq!(e.to_string(), "service nope not found");
    let e = client.get(&["big"], &[]).await.unwrap_err();
    assert_eq!(e.to_string(), "400 Bad Request");
    let e = client.post(&["service"], vec![]).await.unwrap_err();
    assert_eq!(e.to_string(), "404 Not Found");
}

#[tokio::test]
async fn redirects_never_carry_tokens() {
    let mock = serve(|r| {
        let location = match r.target.rsplit('/').next().unwrap() {
            "local" => Some("/elsewhere"),
            "remote" => Some("http://example.org/secret-path"),
            "follow" => Some("/policy-mgmt/v1/landing"),
            _ => None,
        };
        if r.target.ends_with("/landing") {
            return reply(200, "landed");
        }
        Reply {
            status: 302,
            headers: location
                .map(|l| vec![("Location".to_string(), l.to_string())])
                .unwrap_or_default(),
            body: String::new(),
        }
    })
    .await;
    let with_token = Client::new(&cfg(&mock.url, "secret-path")).unwrap();
    let e = with_token
        .get(&["local"], &[])
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        e,
        "refusing to send an API token across a redirect (302 Found)"
    );
    let e = with_token
        .get(&["remote"], &[])
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("non-loopback host"), "{e}");
    let e = with_token
        .get(&["none"], &[])
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("across a redirect"), "{e}");
    // Without a token the redirect is followed
    let anonymous = Client::new(&cfg(&mock.url, "")).unwrap();
    assert_eq!(anonymous.get(&["follow"], &[]).await.unwrap(), b"landed");
    // A 3xx that is not followed falls through to the generic error
    let e = anonymous.get(&["none"], &[]).await.unwrap_err();
    assert_eq!(e.to_string(), "302 Found");
}

#[tokio::test]
async fn connection_errors_hide_the_url() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let client = Client::new(&cfg(&format!("http://127.0.0.1:{port}/p/"), "")).unwrap();
    let e = format!("{:#}", client.get(&["service"], &[]).await.unwrap_err());
    assert!(!e.contains(&port.to_string()), "{e}");
}
