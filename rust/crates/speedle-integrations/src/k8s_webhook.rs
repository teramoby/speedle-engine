//! Kubernetes SubjectAccessReview webhook. Authenticate the API server with
//! mTLS at the listener. The caller supplies the cluster's Speedle service name.
//! Resource paths follow the sample, including the trailing slash on named
//! resources without a subresource. Namespace and API group are **attributes**,
//! so include them in policies that distinguish otherwise identical paths.

use crate::{user_subject, Authorizer};
use axum::{body::Bytes, extract::State, routing::post, Json, Router};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use speedle_api::ads::{Principal, RequestContext};
use std::{collections::BTreeMap, sync::Arc};

pub const V1: &str = "authorization.k8s.io/v1";
pub const V1BETA1: &str = "authorization.k8s.io/v1beta1";

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectAccessReview {
    pub api_version: String,
    pub kind: String,
    pub spec: SubjectAccessReviewSpec,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SubjectAccessReviewSpec {
    pub user: String,
    pub groups: Vec<String>,
    pub uid: String,
    pub extra: BTreeMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_attributes: Option<ResourceAttributes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_resource_attributes: Option<NonResourceAttributes>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ResourceAttributes {
    pub namespace: String,
    pub verb: String,
    pub group: String,
    pub version: String,
    pub resource: String,
    pub subresource: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct NonResourceAttributes {
    pub path: String,
    pub verb: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectAccessReviewResponse {
    pub api_version: String,
    pub kind: String,
    pub status: SubjectAccessReviewStatus,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SubjectAccessReviewStatus {
    pub allowed: bool,
    pub denied: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub evaluation_error: String,
}

impl SubjectAccessReview {
    /// Map users and groups to principals. Preserve uid and each extra entry
    /// as `uid` and `extra_<key>` attributes. Extra values stay lists even
    /// when there is just one entry. Do not trust extras as object metadata.
    pub fn to_request_context(&self, cluster: &str) -> Result<RequestContext, &'static str> {
        if !matches!(self.api_version.as_str(), V1 | V1BETA1) || self.kind != "SubjectAccessReview"
        {
            return Err("unsupported SubjectAccessReview kind or API version");
        }
        let spec = &self.spec;
        if spec.user.trim().is_empty() || spec.groups.iter().any(|s| s.trim().is_empty()) {
            return Err("missing Kubernetes identity");
        }
        let mut subject = user_subject(&spec.user);
        subject
            .principals
            .extend(spec.groups.iter().map(|name| Principal {
                principal_type: "group".into(),
                name: name.clone(),
                ..Default::default()
            }));
        let mut attributes = BTreeMap::new();
        if !spec.uid.is_empty() {
            attributes.insert("uid".into(), spec.uid.clone().into());
        }
        for (key, values) in &spec.extra {
            attributes.insert(format!("extra_{key}"), values.clone().into());
        }
        let (resource, action) = match (&spec.resource_attributes, &spec.non_resource_attributes) {
            (Some(r), None) => {
                if r.resource.trim().is_empty()
                    || [&r.resource, &r.name, &r.subresource]
                        .iter()
                        .any(|part| part.contains('/'))
                {
                    return Err("invalid Kubernetes resource");
                }
                let mut path = format!("/{}/", r.resource);
                if !r.name.is_empty() {
                    path.push_str(&r.name);
                    path.push('/');
                }
                path.push_str(&r.subresource);
                for (key, value) in [
                    ("namespace", &r.namespace),
                    ("name", &r.name),
                    ("group", &r.group),
                    ("version", &r.version),
                    ("resource", &r.resource),
                    ("subresource", &r.subresource),
                ] {
                    attributes.insert(key.into(), value.clone().into());
                }
                (path, &r.verb)
            }
            (None, Some(n)) if n.path.starts_with('/') => (format!("non-res:{}", n.path), &n.verb),
            _ => {
                return Err(
                    "expected exactly one valid resourceAttributes or nonResourceAttributes",
                )
            }
        };
        if action.trim().is_empty() {
            return Err("missing Kubernetes verb");
        }
        Ok(RequestContext {
            subject: Some(subject),
            service_name: cluster.into(),
            resource,
            action: action.clone(),
            attributes,
        })
    }
}

#[derive(Clone)]
struct Webhook {
    evaluator: Arc<dyn Authorizer>,
    cluster: String,
}

async fn review(
    State(webhook): State<Webhook>,
    body: Bytes,
) -> Result<Json<SubjectAccessReviewResponse>, (StatusCode, &'static str)> {
    let input: SubjectAccessReview = serde_json::from_slice(&body)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid SubjectAccessReview"))?;
    let ctx = input
        .to_request_context(&webhook.cluster)
        .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
    let status = match webhook.evaluator.authorize(&ctx).await {
        Ok(allowed) => SubjectAccessReviewStatus {
            allowed,
            denied: !allowed,
            ..Default::default()
        },
        Err(_) => SubjectAccessReviewStatus {
            denied: true,
            evaluation_error: "Speedle evaluation failed".into(),
            ..Default::default()
        },
    };
    Ok(Json(SubjectAccessReviewResponse {
        kind: input.kind,
        api_version: input.api_version,
        status,
    }))
}

/// POST / as in webhook.yaml. A denial is explicit, so a subsequent
/// authorizer cannot override a failed Speedle decision.
pub fn k8s_webhook_router(evaluator: impl Authorizer, cluster: impl Into<String>) -> Router {
    Router::new().route("/", post(review)).with_state(Webhook {
        evaluator: Arc::new(evaluator),
        cluster: cluster.into(),
    })
}
