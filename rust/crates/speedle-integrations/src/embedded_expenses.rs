//! Tower middleware for Axum applications. Put authentication **before**
//! this layer. Strip untrusted identity headers at the proxy. The Go sample's
//! Basic mode extracts a username only and does not verify the password.
//!
//! The default uses X-User and the request path. Select [SpeedleAuthzConfig::basic]
//! and enable `include_query` for the sample's Basic + RequestURI behavior.

use crate::{user_subject, Authorizer};
use axum::{
    extract::Request,
    response::{IntoResponse, Response},
};
use http::{
    header::{HeaderName, AUTHORIZATION},
    StatusCode,
};
use serde_json::Value;
use speedle_api::ads::{RequestContext, Subject};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tower::{Layer, Service};

/// Trusted identity and request-specific policy attributes. A custom extractor
/// can obtain this from request extensions populated by an authentication layer.
#[derive(Clone, Default, Debug)]
pub struct Identity {
    pub subject: Subject,
    pub attributes: BTreeMap<String, Value>,
}
impl Identity {
    pub fn user(name: &str) -> Self {
        Self {
            subject: user_subject(name),
            ..Default::default()
        }
    }
}

pub type IdentityExtractor = Arc<dyn Fn(&Request) -> Option<Identity> + Send + Sync>;

#[derive(Clone)]
pub struct SpeedleAuthzConfig {
    pub service_name: String,
    pub include_query: bool,
    pub extractor: IdentityExtractor,
}
impl SpeedleAuthzConfig {
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            include_query: false,
            extractor: header_extractor(HeaderName::from_static("x-user")),
        }
    }
    pub fn user_header(mut self, name: HeaderName) -> Self {
        self.extractor = header_extractor(name);
        self
    }
    /// Use only behind an authenticator which verified these credentials.
    pub fn basic(self) -> Self {
        self.with_extractor(|req| {
            let (scheme, encoded) = single_header(req, &AUTHORIZATION)?.split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decoded = decode_basic(encoded)?;
            let end = decoded.iter().position(|b| *b == b':')?;
            Some(Identity::user(std::str::from_utf8(&decoded[..end]).ok()?))
        })
    }
    pub fn with_extractor(
        mut self,
        extract: impl Fn(&Request) -> Option<Identity> + Send + Sync + 'static,
    ) -> Self {
        self.extractor = Arc::new(extract);
        self
    }
    /// Reject missing, ambiguous or empty identities before consulting policies.
    pub fn request_context(&self, req: &Request) -> Option<RequestContext> {
        let identity = (self.extractor)(req)?;
        let principals = &identity.subject.principals;
        if principals.is_empty()
            || principals.iter().any(|p| {
                p.name.trim().is_empty()
                    || p.name.chars().any(char::is_control)
                    || !matches!(p.principal_type.as_str(), "user" | "entity" | "group")
            })
        {
            return None;
        }
        let uri = req.uri();
        let resource = if self.include_query {
            uri.path_and_query().map_or(uri.path(), |pq| pq.as_str())
        } else {
            uri.path()
        };
        Some(RequestContext {
            subject: Some(identity.subject),
            attributes: identity.attributes,
            service_name: self.service_name.clone(),
            action: req.method().as_str().to_ascii_lowercase(),
            resource: resource.to_owned(),
        })
    }
}

fn single_header<'a>(req: &'a Request, name: &HeaderName) -> Option<&'a str> {
    let mut values = req.headers().get_all(name).iter();
    let text = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(text)
}
fn header_extractor(name: HeaderName) -> IdentityExtractor {
    Arc::new(move |req| {
        let value = single_header(req, &name)?;
        (!value.contains(',')).then(|| Identity::user(value.trim()))
    })
}

// Standard padded Base64 used by HTTP Basic. Reject noncanonical padding,
// invalid alphabet characters and nonzero unused bits.
fn decode_basic(text: &str) -> Option<Vec<u8>> {
    let data = text.trim_end_matches('=');
    if text.len() & 3 != 0 || text.len() - data.len() > 2 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u16, 0);
    for b in data.bytes() {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u16::from(digit);
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    (bits == 0).then_some(bytes)
}

#[derive(Clone)]
pub struct SpeedleAuthzLayer {
    evaluator: Arc<dyn Authorizer>,
    config: Arc<SpeedleAuthzConfig>,
}
impl SpeedleAuthzLayer {
    pub fn new(evaluator: impl Authorizer, config: SpeedleAuthzConfig) -> Self {
        Self {
            evaluator: Arc::new(evaluator),
            config: Arc::new(config),
        }
    }
    /// Parse and index a complete SPDL store once when constructing the layer.
    pub fn from_spdl(spdl: &str, config: SpeedleAuthzConfig) -> speedle_api::Result<Self> {
        let store = speedle_pdl::parse_spdl_str(spdl, "embedded.spdl")?;
        Ok(Self::new(
            speedle_eval::new_from_policy_store(store)?,
            config,
        ))
    }
}
impl<S> Layer<S> for SpeedleAuthzLayer {
    type Service = SpeedleAuthzService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        SpeedleAuthzService {
            inner,
            layer: self.clone(),
        }
    }
}

#[derive(Clone)]
pub struct SpeedleAuthzService<S> {
    inner: S,
    layer: SpeedleAuthzLayer,
}
impl<S> Service<Request> for SpeedleAuthzService<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }
    fn call(&mut self, req: Request) -> Self::Future {
        // Forward on the exact service instance polled ready by Tower.
        let replacement = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, replacement);
        let layer = self.layer.clone();
        Box::pin(async move {
            let Some(ctx) = layer.config.request_context(&req) else {
                return Ok((StatusCode::UNAUTHORIZED, "unauthorized.\n").into_response());
            };
            if matches!(layer.evaluator.authorize(&ctx).await, Ok(true)) {
                inner.call(req).await
            } else {
                Ok((StatusCode::FORBIDDEN, "forbidden.\n").into_response())
            }
        })
    }
}
