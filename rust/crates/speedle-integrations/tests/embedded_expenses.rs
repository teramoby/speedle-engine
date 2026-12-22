//! Tower/Axum authorization middleware: identity extraction (header, Basic,
//! custom), request context mapping, SPDL construction and fail-closed paths.

mod common;

use axum::{body::Body, extract::Request, routing::any, Router};
use common::{eval_from_spdl, Recorder, Scripted};
use http::{header::AUTHORIZATION, HeaderName, StatusCode};
use serde_json::json;
use speedle_api::ads::{Principal, Subject};
use speedle_integrations::embedded_expenses::{Identity, SpeedleAuthzConfig, SpeedleAuthzLayer};
use std::{
    convert::Infallible,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tower::{Layer, Service, ServiceExt};

const EXPENSES: &str = include_str!("../../../../samples/embedded/expenses/expenses.spdl");

fn app(layer: SpeedleAuthzLayer) -> Router {
    Router::new()
        .route("/reports", any(|| async { "Expense reports" }))
        .route("/reports/{id}", any(|| async { "One report" }))
        .layer(layer)
}

async fn send(app: &Router, request: Request) -> (StatusCode, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn get(uri: &str) -> http::request::Builder {
    Request::get(uri)
}

fn basic(credentials: &str) -> String {
    // A tiny standard base64 encoder so the test does not need a dependency.
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = credentials.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    format!("Basic {out}")
}

#[tokio::test]
async fn expenses_sample_with_default_header() {
    let layer =
        SpeedleAuthzLayer::from_spdl(EXPENSES, SpeedleAuthzConfig::new("expenses")).unwrap();
    let app = app(layer);
    let ok = get("/reports")
        .header("x-user", "alice")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&app, ok).await,
        (StatusCode::OK, "Expense reports".into())
    );
    let post = Request::post("/reports")
        .header("x-user", " alice ")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, post).await.0, StatusCode::OK);
    let put = Request::put("/reports")
        .header("x-user", "alice")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&app, put).await,
        (StatusCode::FORBIDDEN, "forbidden.\n".into())
    );
    let bob = get("/reports")
        .header("x-user", "bob")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, bob).await.0, StatusCode::FORBIDDEN);
    let anonymous = get("/reports").body(Body::empty()).unwrap();
    assert_eq!(
        send(&app, anonymous).await,
        (StatusCode::UNAUTHORIZED, "unauthorized.\n".into())
    );
}

#[tokio::test]
async fn ambiguous_or_invalid_identities_are_unauthorized() {
    let recorder = Recorder::answering(true);
    let app = app(SpeedleAuthzLayer::new(
        recorder.clone(),
        SpeedleAuthzConfig::new("svc"),
    ));
    let requests = [
        get("/reports").header("x-user", "a").header("x-user", "b"),
        get("/reports").header("x-user", "alice,bob"),
        get("/reports").header("x-user", "   "),
        get("/reports").header("x-user", "al\tice"),
        get("/reports").header("x-user", &b"\xff\xfe"[..]),
        get("/reports").header("x-other", "alice"),
    ];
    for request in requests {
        let (status, _) = send(&app, request.body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(recorder.calls(), 0);
}

#[tokio::test]
async fn custom_header_and_query_resource() {
    let recorder = Recorder::answering(true);
    let mut config =
        SpeedleAuthzConfig::new("svc").user_header(HeaderName::from_static("x-remote-user"));
    config.include_query = true;
    let app = app(SpeedleAuthzLayer::new(recorder.clone(), config));

    let request = Request::delete("/reports/7?force=true&x=1")
        .header("x-remote-user", "carol")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&app, request).await,
        (StatusCode::OK, "One report".into())
    );
    let ctx = recorder.last();
    assert_eq!(ctx.service_name, "svc");
    assert_eq!(ctx.action, "delete");
    assert_eq!(ctx.resource, "/reports/7?force=true&x=1");
    assert_eq!(ctx.subject.unwrap().principals[0].name, "carol");
    assert!(ctx.attributes.is_empty());

    // Without a query the path is used as is.
    let request = get("/reports")
        .header("x-remote-user", "carol")
        .body(Body::empty())
        .unwrap();
    send(&app, request).await;
    assert_eq!(recorder.last().resource, "/reports");

    // The default header is no longer consulted.
    let request = get("/reports")
        .header("x-user", "carol")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn path_only_resource_by_default() {
    let recorder = Recorder::answering(true);
    let app = app(SpeedleAuthzLayer::new(
        recorder.clone(),
        SpeedleAuthzConfig::new("svc"),
    ));
    let request = Request::patch("/reports/1?secret=x")
        .header("x-user", "dave")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::OK);
    let ctx = recorder.last();
    assert_eq!(ctx.resource, "/reports/1");
    assert_eq!(ctx.action, "patch");
}

#[tokio::test]
async fn basic_authentication_username() {
    let mut config = SpeedleAuthzConfig::new("expenses").basic();
    config.include_query = true;
    let layer = SpeedleAuthzLayer::from_spdl(EXPENSES, config).unwrap();
    let app = app(layer);
    let with = |value: &str| {
        get("/reports")
            .header(AUTHORIZATION, value)
            .body(Body::empty())
            .unwrap()
    };
    // Username only; the password is not verified by this layer.
    for credentials in ["alice:secret", "alice:", "alice:with:colons"] {
        assert_eq!(
            send(&app, with(&basic(credentials))).await.0,
            StatusCode::OK,
            "{credentials}"
        );
    }
    assert_eq!(
        send(&app, with(&basic("alice:pw").replace("Basic", "bAsIc")))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, with(&basic("bob:pw"))).await.0,
        StatusCode::FORBIDDEN
    );
    // The query is part of the resource here, so it no longer matches /reports.
    let query = get("/reports?a=1")
        .header(AUTHORIZATION, basic("alice:pw"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, query).await.0, StatusCode::FORBIDDEN);

    let unauthorized = [
        "Bearer abc".to_owned(),
        "Basic".to_owned(),
        basic("alice"),                     // no colon
        basic(":pw"),                       // empty username
        "Basic YWxpY2U6cHc".to_owned(),     // missing padding
        "Basic YWxpY2U6cHc====".to_owned(), // too much padding
        "Basic ====".to_owned(),            // padding only
        "Basic YW*pY2U6cHc=".to_owned(),    // invalid alphabet
        "Basic YWxpY2U6cHd=".to_owned(),    // nonzero unused bits
        "Basic /w==".to_owned(),            // a single 0xff byte, no colon
        "Basic /zpw".to_owned(),            // 0xff ":p": invalid UTF-8 username
    ];
    for value in unauthorized {
        assert_eq!(
            send(&app, with(&value)).await.0,
            StatusCode::UNAUTHORIZED,
            "{value}"
        );
    }
    let twice = get("/reports")
        .header(AUTHORIZATION, basic("alice:pw"))
        .header(AUTHORIZATION, basic("alice:pw"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, twice).await.0, StatusCode::UNAUTHORIZED);
    // Base64 with '+' and '/' digits decodes as well (">>>:" and "???:").
    let digits = SpeedleAuthzConfig::new("svc").basic();
    for (encoded, user) in [("Pj4+Og==", ">>>"), ("Pz8/Og==", "???")] {
        let request = get("/reports")
            .header(AUTHORIZATION, format!("Basic {encoded}"))
            .body(Body::empty())
            .unwrap();
        let ctx = digits.request_context(&request).unwrap();
        assert_eq!(ctx.subject.unwrap().principals[0].name, user);
    }
}

#[tokio::test]
async fn custom_extractor_with_attributes() {
    let recorder = Recorder::answering(true);
    let config = SpeedleAuthzConfig::new("svc").with_extractor(|req: &Request| {
        let mut identity = Identity::user(req.headers().get("x-id")?.to_str().ok()?);
        identity.subject.principals.push(Principal {
            principal_type: "group".into(),
            name: "staff".into(),
            ..Default::default()
        });
        identity.attributes.insert("dept".into(), json!("eng"));
        Some(identity)
    });
    let app = app(SpeedleAuthzLayer::new(recorder.clone(), config));
    let request = get("/reports")
        .header("x-id", "erin")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::OK);
    let ctx = recorder.last();
    assert_eq!(ctx.attributes["dept"], json!("eng"));
    assert_eq!(ctx.subject.unwrap().principals.len(), 2);
}

#[test]
fn request_context_rejects_bad_principals() {
    let principal = |kind: &str, name: &str| Principal {
        principal_type: kind.into(),
        name: name.into(),
        ..Default::default()
    };
    let with = |principals: Vec<Principal>| {
        SpeedleAuthzConfig::new("svc").with_extractor(move |_| {
            Some(Identity {
                subject: Subject {
                    principals: principals.clone(),
                    ..Default::default()
                },
                ..Default::default()
            })
        })
    };
    let request = Request::get("/x").body(Body::empty()).unwrap();
    assert!(with(vec![]).request_context(&request).is_none());
    assert!(with(vec![principal("role", "admin")])
        .request_context(&request)
        .is_none());
    assert!(with(vec![principal("user", "")])
        .request_context(&request)
        .is_none());
    assert!(
        with(vec![principal("user", "a"), principal("group", "x\n")])
            .request_context(&request)
            .is_none()
    );
    for kind in ["user", "group", "entity"] {
        let ctx = with(vec![principal(kind, "ok")])
            .request_context(&request)
            .unwrap_or_else(|| panic!("{kind} is accepted"));
        assert_eq!(ctx.action, "get");
        assert_eq!(ctx.resource, "/x");
    }
    let missing = SpeedleAuthzConfig::new("svc").with_extractor(|_| None);
    assert!(missing.request_context(&request).is_none());
}

#[tokio::test]
async fn evaluator_errors_and_denials_are_forbidden() {
    let request = || {
        get("/reports")
            .header("x-user", "alice")
            .body(Body::empty())
            .unwrap()
    };
    let failing = app(SpeedleAuthzLayer::new(
        Arc::new(Scripted::failing()),
        SpeedleAuthzConfig::new("svc"),
    ));
    assert_eq!(send(&failing, request()).await.0, StatusCode::FORBIDDEN);
    let denying = app(SpeedleAuthzLayer::new(
        Arc::new(Scripted::deny()),
        SpeedleAuthzConfig::new("svc"),
    ));
    assert_eq!(send(&denying, request()).await.0, StatusCode::FORBIDDEN);
    let allowing = app(SpeedleAuthzLayer::new(
        Arc::new(Scripted::allow()),
        SpeedleAuthzConfig::new("svc"),
    ));
    assert_eq!(send(&allowing, request()).await.0, StatusCode::OK);
    // A PolicyEvalImpl for a different service reports an evaluation error.
    let other = app(SpeedleAuthzLayer::new(
        eval_from_spdl(EXPENSES),
        SpeedleAuthzConfig::new("unknown"),
    ));
    assert_eq!(send(&other, request()).await.0, StatusCode::FORBIDDEN);
}

#[test]
fn from_spdl_reports_parse_errors() {
    assert!(SpeedleAuthzLayer::from_spdl(
        "[service.x]\n[policy]\nGRANT nonsense",
        SpeedleAuthzConfig::new("x")
    )
    .is_err());
    assert!(SpeedleAuthzLayer::from_spdl("[nope", SpeedleAuthzConfig::new("x")).is_err());
}

/// A bare tower service that counts readiness polls and calls, to show the
/// middleware forwards to the instance that was polled ready.
#[derive(Clone, Default)]
struct Counting {
    ready: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

impl Service<Request> for Counting {
    type Response = axum::response::Response;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.ready.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(axum::response::Response::new(Body::from("inner"))))
    }
}

#[tokio::test]
async fn tower_service_contract() {
    let inner = Counting::default();
    let layer = SpeedleAuthzLayer::new(Arc::new(Scripted::allow()), SpeedleAuthzConfig::new("svc"));
    let mut service = layer.layer(inner.clone());
    let request = get("/any")
        .header("x-user", "alice")
        .body(Body::empty())
        .unwrap();
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(inner.ready.load(Ordering::SeqCst), 1);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);

    // Rejected requests never reach the inner service.
    let mut cloned = service.clone();
    let anonymous = get("/any").body(Body::empty()).unwrap();
    let response = cloned.ready().await.unwrap().call(anonymous).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);

    let config = SpeedleAuthzConfig::new("svc");
    let cloned_config = config.clone();
    assert_eq!(cloned_config.service_name, "svc");
    assert!(!cloned_config.include_query);
    let identity = Identity::user("zed");
    assert!(format!("{:?}", identity.clone()).contains("zed"));
}
