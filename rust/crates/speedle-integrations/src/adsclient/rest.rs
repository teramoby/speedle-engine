use super::{AdsClientConfig, AdsClientError, AdsDecision, Result, WireDecision};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use speedle_api::{
    ads::{EvaluationResult, RequestContext},
    pms::Permission,
};
use speedle_runtime::httputils::POLICY_ATZ_PATH;

/// REST client for the five ADS operations under /authz-check/v1/.
#[derive(Clone)]
pub struct AdsRestClient {
    client: reqwest::Client,
    origin: reqwest::Url,
}

fn payload(ctx: &RequestContext) -> Value {
    let attributes: Vec<_> = ctx
        .attributes
        .iter()
        .map(|(name, value)| {
            let item = value.as_array().and_then(|a| a.first()).unwrap_or(value);
            let kind = match item {
                Value::Bool(_) => "bool",
                Value::Number(_) => "numeric",
                Value::String(_) => "string",
                _ => "", // Let ADS handle untyped values like the Go client.
            };
            json!({"name":name, "type":kind, "value":value})
        })
        .collect();
    let subject = ctx.subject.as_ref().map(|s| {
        json!({
            "principals":s.principals, "token":s.token, "tokenType":s.token_type
        })
    });
    json!({"subject":subject, "serviceName":ctx.service_name, "action":ctx.action,
           "resource":ctx.resource, "attributes":attributes})
}

impl AdsRestClient {
    pub fn new(config: impl Into<AdsClientConfig>) -> Result<Self> {
        let config = config.into();
        let origin = config.origin()?;
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ca) = config.ca {
            builder = builder.tls_built_in_root_certs(false);
            for cert in reqwest::Certificate::from_pem_bundle(&ca)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        if let Some((mut cert, key)) = config.identity {
            cert.push(b'\n');
            cert.extend(key);
            builder = builder.identity(reqwest::Identity::from_pem(&cert)?);
        }
        Ok(Self {
            client: builder.build()?,
            origin,
        })
    }

    async fn post<T: DeserializeOwned>(&self, path: &str, ctx: &RequestContext) -> Result<T> {
        let mut url = self.origin.clone();
        url.set_path(&format!("{POLICY_ATZ_PATH}{path}"));
        let mut response = self.client.post(url).json(&payload(ctx)).send().await?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > 4 * 1024 * 1024 {
                return Err(AdsClientError::Protocol("response exceeds 4 MiB".into()));
            }
            body.extend_from_slice(&chunk);
        }
        if status != http::StatusCode::OK {
            let envelope = serde_json::from_slice::<Value>(&body).unwrap_or_default();
            let message = envelope["error"]
                .as_str()
                .unwrap_or("unexpected HTTP status")
                .to_owned();
            return Err(AdsClientError::Status { status, message });
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// An evaluator error is an Err even on HTTP 200.
    pub async fn is_allowed(&self, ctx: &RequestContext) -> Result<bool> {
        Ok(self.is_allowed_decision(ctx).await?.allowed)
    }
    pub async fn is_allowed_decision(&self, ctx: &RequestContext) -> Result<AdsDecision> {
        self.post::<WireDecision>("is-allowed", ctx)
            .await?
            .checked()
    }
    pub async fn discover(&self, ctx: &RequestContext) -> Result<AdsDecision> {
        self.post::<WireDecision>("discover", ctx).await?.checked()
    }
    pub async fn get_all_granted_roles(&self, ctx: &RequestContext) -> Result<Vec<String>> {
        Ok(self
            .post::<Option<_>>("all-granted-roles", ctx)
            .await?
            .unwrap_or_default())
    }
    pub async fn get_all_granted_permissions(
        &self,
        ctx: &RequestContext,
    ) -> Result<Vec<Permission>> {
        Ok(self
            .post::<Option<_>>("all-granted-permissions", ctx)
            .await?
            .unwrap_or_default())
    }
    /// Normalize the REST-only attribute array and plural resourceExpressions
    /// field into the evaluator's domain types.
    pub async fn diagnose(&self, ctx: &RequestContext) -> Result<EvaluationResult> {
        let mut data: Value = self.post("diagnose", ctx).await?;
        if !data["allowed"].is_boolean() || !data["reason"].is_string() {
            return Err(AdsClientError::Protocol(
                "missing diagnostic decision".into(),
            ));
        }
        if let Some(input) = data
            .get_mut("requestContext")
            .and_then(Value::as_object_mut)
        {
            if let Some(Value::Array(attrs)) = input.remove("attributes") {
                let mut values = serde_json::Map::new();
                for mut attr in attrs {
                    let name = attr["name"]
                        .as_str()
                        .ok_or_else(|| {
                            AdsClientError::Protocol("missing diagnostic attribute name".into())
                        })?
                        .to_owned();
                    values.insert(name, attr["value"].take());
                }
                input.insert("attributes".into(), Value::Object(values));
            }
        }
        if let Some(roles) = data.get_mut("rolePolicies").and_then(Value::as_array_mut) {
            for role in roles.iter_mut().filter_map(Value::as_object_mut) {
                if let Some(expressions) = role.remove("resourceExpressions") {
                    role.insert("resourceExpression".into(), expressions);
                }
            }
        }
        Ok(serde_json::from_value(data)?)
    }
}

#[async_trait::async_trait]
impl crate::Authorizer for AdsRestClient {
    async fn authorize(&self, ctx: &RequestContext) -> anyhow::Result<bool> {
        Ok(self.is_allowed(ctx).await?)
    }
}
