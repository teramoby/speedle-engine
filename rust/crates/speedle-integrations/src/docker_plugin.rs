//! Docker AuthZ plugin protocol. Expose this router only to a trusted daemon
//! (typically via a restricted Unix socket). Like the Go sample, an empty
//! daemon user maps to root and only the exact /_ping bypasses evaluation.

use crate::{user_subject, Authorizer};
use axum::{
    body::Bytes,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use http::{header::CONTENT_TYPE, Method, StatusCode, Uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use speedle_api::ads::RequestContext;
use std::{collections::BTreeMap, sync::Arc};

/// Bodies and PEM peer certificates retain their base64 JSON representation.
/// Docker spells the field RequestUri, although the Go struct uses RequestURI.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct AuthZReq {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(rename = "UserAuthNMethod", skip_serializing_if = "String::is_empty")]
    pub user_auth_n_method: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request_method: String,
    #[serde(alias = "RequestURI", skip_serializing_if = "String::is_empty")]
    pub request_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_peer_certificates: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_status_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthZRes {
    pub allow: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub err: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PluginActivateRes {
    pub implements: Vec<String>,
}

impl AuthZReq {
    /// Preserve method case and escaped path. Decode query parameters once,
    /// retaining repeated values in wire order. Never let a query override
    /// Speedle's built-in identity, resource, action or time attributes.
    pub fn to_request_context(&self, service: &str) -> Result<RequestContext, &'static str> {
        let user = if self.user.is_empty() {
            "root"
        } else {
            &self.user
        };
        let uri: Uri = self.request_uri.parse().map_err(|_| "invalid Docker URI")?;
        if !self.request_uri.starts_with('/')
            || self.request_uri.contains('#')
            || invalid_escapes(self.request_uri.as_bytes())
        {
            return Err("invalid Docker request target");
        }
        let method = Method::from_bytes(self.request_method.as_bytes())
            .map_err(|_| "invalid Docker method")?;
        let Query(pairs) = Query::<Vec<(String, String)>>::try_from_uri(&uri)
            .map_err(|_| "invalid Docker query")?;
        let mut grouped = BTreeMap::<String, Vec<String>>::new();
        for (key, value) in pairs {
            if key.starts_with("request_") {
                return Err("reserved Docker query attribute");
            }
            grouped.entry(key).or_default().push(value);
        }
        let attributes = grouped
            .into_iter()
            .map(|(key, mut values)| {
                let value = if values.len() == 1 {
                    Value::String(values.remove(0))
                } else {
                    Value::from(values)
                };
                (key, value)
            })
            .collect();
        Ok(RequestContext {
            subject: Some(user_subject(user)),
            service_name: service.to_owned(),
            resource: uri.path().into(),
            action: method.to_string(),
            attributes,
        })
    }
}

fn invalid_escapes(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(i, &b)| {
        b == b'%'
            && !bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    })
}

#[derive(Clone)]
struct Plugin {
    service: String,
    evaluator: Arc<dyn Authorizer>,
}

fn reply(status: StatusCode, body: impl Serialize) -> Response {
    (
        status,
        [(CONTENT_TYPE, "application/vnd.docker.plugins.v1.1+json")],
        Json(body),
    )
        .into_response()
}

async fn authorize(State(plugin): State<Plugin>, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<AuthZReq>(&body) else {
        return failure(
            StatusCode::BAD_REQUEST,
            "invalid Docker authorization request",
        );
    };
    let allow = if req.request_uri == "/_ping" {
        true
    } else {
        let ctx = match req.to_request_context(&plugin.service) {
            Ok(ctx) => ctx,
            Err(msg) => return failure(StatusCode::BAD_REQUEST, msg),
        };
        match plugin.evaluator.authorize(&ctx).await {
            Ok(allow) => allow,
            Err(_) => {
                return failure(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Speedle evaluation failed",
                )
            }
        }
    };
    reply(
        StatusCode::OK,
        AuthZRes {
            allow,
            ..Default::default()
        },
    )
}

fn failure(status: StatusCode, message: &str) -> Response {
    reply(
        status,
        AuthZRes {
            err: message.into(),
            ..Default::default()
        },
    )
}

/// Evaluate both request and response phases against the same Speedle service.
pub fn docker_authz_router(evaluator: impl Authorizer, service: impl Into<String>) -> Router {
    Router::new()
        .route(
            "/Plugin.Activate",
            post(|| async {
                reply(
                    StatusCode::OK,
                    PluginActivateRes {
                        implements: vec!["authz".into()],
                    },
                )
            }),
        )
        .route("/AuthZPlugin.AuthZReq", post(authorize))
        .route("/AuthZPlugin.AuthZRes", post(authorize))
        .with_state(Plugin {
            service: service.into(),
            evaluator: Arc::new(evaluator),
        })
}
