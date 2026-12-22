//! Webhook identity assertion. Request metadata is supplied by the trusted
//! transport, never inferred from caller-controlled authorization attributes.
pub use crate::cfg::AsserterConfig;
use crate::config_error;
use async_trait::async_trait;
use reqwest::{
    header::{HeaderMap, HeaderValue},
    Client, StatusCode, Url,
};
use serde::Deserialize;
use speedle_api::{
    ads::{Principal, RequestContext},
    ErrorCode, Result, SpeedleError,
};
use speedle_eval::TokenAsserter;
use std::{collections::BTreeMap, time::Duration};

pub const TOKEN_KEY: &str = "x-token";
pub const IDP_TYPE_KEY: &str = "x-idp";
pub const ALLOWED_IDD_KEY: &str = "x-allowedIDD";
pub const REQUEST_HEADER_KEY: &str = "x-ecid";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertResponse {
    #[serde(default, deserialize_with = "crate::cfg::null_default")]
    pub principals: Vec<Principal>,
    #[serde(default, deserialize_with = "crate::cfg::null_default")]
    pub attributes: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub err_code: i64,
    #[serde(default)]
    pub err_message: String,
}

#[derive(Clone)]
pub struct WebHookAsserter {
    client: Client,
    url: Url,
    headers: HeaderMap,
}

fn failure(message: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::EvalEngineError, message)
}
fn transport(e: reqwest::Error) -> SpeedleError {
    SpeedleError::wrap(
        e.without_url(),
        ErrorCode::EvalEngineError,
        "assertion request failed",
    )
}

impl WebHookAsserter {
    pub fn new(config: &AsserterConfig) -> Result<Self> {
        Self::with_tenant(config, "")
    }
    pub fn with_tenant(config: &AsserterConfig, tenant: &str) -> Result<Self> {
        let endpoint = config.endpoint.to_ascii_lowercase();
        let base = Url::parse(&endpoint).map_err(|_| config_error("invalid asserter endpoint"))?;
        let url = Url::parse(&format!("{endpoint}{tenant}"))
            .map_err(|_| config_error("invalid asserter endpoint"))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.origin() != base.origin()
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(config_error(
                "expected an HTTP or HTTPS asserter endpoint without credentials",
            ));
        }
        let timeout = if config.http_timeout > 0 {
            config.http_timeout as u64
        } else {
            10
        };
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(timeout))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(1000)
            .redirect(reqwest::redirect::Policy::none());
        if url.scheme() == "https" {
            builder = crate::tls::webhook_tls(builder, config)?;
        }
        let client = builder.build().map_err(|e| {
            SpeedleError::wrap(
                e,
                ErrorCode::ConfigError,
                "failed to create asserter client",
            )
        })?;
        Ok(Self {
            client,
            url,
            headers: HeaderMap::new(),
        })
    }

    /// Set the allowed identity domain and extra request headers. x-ecid carries
    /// their original names in deterministic order, as a comma-separated list.
    pub fn with_headers(
        mut self,
        allowed_idd: &str,
        extra: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let mut headers = HeaderMap::new();
        if !allowed_idd.is_empty() {
            headers.insert(
                "x-allowedidd",
                HeaderValue::from_str(allowed_idd)
                    .map_err(|_| config_error("invalid allowed IDD"))?,
            );
        }
        for (name, value) in extra {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| config_error("invalid forwarding header"))?;
            if matches!(
                name.as_str(),
                "x-token"
                    | "x-idp"
                    | "x-allowedidd"
                    | "x-ecid"
                    | "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
            ) || headers.contains_key(&name)
            {
                return Err(config_error("reserved or duplicate forwarding header"));
            }
            headers.insert(
                name,
                HeaderValue::from_str(value)
                    .map_err(|_| config_error("invalid forwarding header value"))?,
            );
        }
        if !extra.is_empty() {
            let keys = extra
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(",");
            headers.insert(
                REQUEST_HEADER_KEY,
                HeaderValue::from_str(&keys).map_err(|_| config_error("invalid header list"))?,
            );
        }
        self.headers = headers;
        Ok(self)
    }

    /// Construct a request without sending it. The token header is sensitive.
    pub fn build_request(&self, token: &str, idp: &str) -> Result<reqwest::Request> {
        if token.is_empty() {
            return Err(failure("token is empty"));
        }
        let mut token =
            HeaderValue::from_str(token).map_err(|_| failure("invalid token header"))?;
        token.set_sensitive(true);
        self.client
            .get(self.url.clone())
            .headers(self.headers.clone())
            .header(TOKEN_KEY, token)
            .header(IDP_TYPE_KEY, idp)
            .build()
            .map_err(transport)
    }

    pub async fn assert(&self, token: &str, idp: &str) -> Result<AssertResponse> {
        let mut response = self
            .client
            .execute(self.build_request(token, idp)?)
            .await
            .map_err(transport)?;
        if response.status() != StatusCode::OK {
            return Err(failure(format!(
                "asserter error, status code: {}",
                response.status().as_u16()
            )));
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if data.len() + chunk.len() > 1024 * 1024 {
                return Err(failure("asserter response exceeds 1 MiB"));
            }
            data.extend_from_slice(&chunk);
        }
        AssertResponse::decode(&data)
    }
}

impl AssertResponse {
    /// An HTTP 200 can still carry an identity-provider error.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let result: Self = serde_json::from_slice(data).map_err(|e| {
            SpeedleError::wrap(e, ErrorCode::EvalEngineError, "invalid asserter response")
        })?;
        if result.err_code != 0 {
            return Err(failure(format!(
                "ErrCode: {}, ErrMsg: {}",
                result.err_code, result.err_message
            )));
        }
        Ok(result)
    }
}

#[async_trait]
impl TokenAsserter for WebHookAsserter {
    async fn assert_token(&self, ctx: &mut RequestContext) -> Result<()> {
        let subject = ctx
            .subject
            .as_mut()
            .ok_or_else(|| failure("missing subject"))?;
        if subject.asserted {
            return Ok(());
        }
        let result = self.assert(&subject.token, &subject.token_type).await?;
        subject.principals.extend(result.principals);
        ctx.attributes.extend(result.attributes);
        subject.asserted = true;
        Ok(())
    }
}
