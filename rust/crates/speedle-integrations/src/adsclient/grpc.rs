use super::{AdsClientConfig, AdsClientError, AdsDecision, Result, WireDecision};
use speedle_api::{
    ads::{
        EvaluatedCondition, EvaluatedPolicy, EvaluatedRolePolicy, EvaluationResult, RequestContext,
    },
    pms::Permission,
};
use speedle_svcs::ads_pb::{self as pb, evaluator_client::EvaluatorClient};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

/// Multiplexed tonic client. The protobuf attribute map is string-only.
/// Reject other JSON types instead of changing their comparison semantics.
#[derive(Clone)]
pub struct AdsGrpcClient {
    client: EvaluatorClient<Channel>,
}

fn request(ctx: &RequestContext) -> Result<pb::ContextRequest> {
    let mut attributes = std::collections::HashMap::with_capacity(ctx.attributes.len());
    for (key, value) in &ctx.attributes {
        let text = value.as_str().ok_or_else(|| {
            AdsClientError::Request(format!("gRPC attribute {key:?} must be a string"))
        })?;
        attributes.insert(key.clone(), text.to_owned());
    }
    Ok(pb::ContextRequest {
        service_name: ctx.service_name.clone(),
        resource: ctx.resource.clone(),
        action: ctx.action.clone(),
        attributes,
        subject: ctx.subject.as_ref().map(|s| pb::Subject {
            principals: s
                .principals
                .iter()
                .map(|p| pb::Principal {
                    r#type: p.principal_type.clone(),
                    name: p.name.clone(),
                    idd: p.idd.clone(),
                })
                .collect(),
            token_type: s.token_type.clone(),
            token: s.token.clone(),
        }),
    })
}

fn decision(resp: pb::IsAllowedResponse) -> Result<AdsDecision> {
    WireDecision {
        allowed: resp.allowed,
        reason: Some(resp.reason.try_into().map_err(AdsClientError::Protocol)?),
        error_message: resp.err_msg,
    }
    .checked()
}

fn condition(c: pb::EvaluatedCondition) -> EvaluatedCondition {
    EvaluatedCondition {
        condition_expression: c.condition_expression,
        evaluation_result: c.evaluation_result,
    }
}

fn policy(p: pb::EvaluatedPolicy) -> Result<EvaluatedPolicy> {
    Ok(EvaluatedPolicy {
        status: p.status.parse().map_err(AdsClientError::Protocol)?,
        id: p.id,
        name: p.name,
        effect: p.effect,
        permissions: p
            .permissions
            .into_iter()
            .map(|v| Permission {
                resource: v.resource,
                resource_expression: v.resource_expression,
                actions: v.actions,
            })
            .collect(),
        principals: if p.principals.is_empty() {
            vec![]
        } else {
            vec![p.principals]
        },
        condition: p.condition.map(condition),
    })
}
fn role_policy(p: pb::EvaluatedRolePolicy) -> Result<EvaluatedRolePolicy> {
    Ok(EvaluatedRolePolicy {
        status: p.status.parse().map_err(AdsClientError::Protocol)?,
        id: p.id,
        name: p.name,
        effect: p.effect,
        roles: p.roles,
        principals: p.principals,
        resources: p.resources,
        resource_expressions: p.resource_expressions,
        condition: p.condition.map(condition),
    })
}

impl AdsGrpcClient {
    /// Connect immediately. With HTTPS, tonic needs a process-wide rustls
    /// provider. Keep the application's choice, defaulting to workspace ring.
    pub async fn connect(config: impl Into<AdsClientConfig>) -> Result<Self> {
        let config = config.into();
        let origin = config.origin()?;
        let mut endpoint = Endpoint::from_shared(origin.to_string())
            .map_err(|_| AdsClientError::Config("invalid gRPC URI"))?
            .connect_timeout(config.timeout)
            .timeout(config.timeout);
        if origin.scheme() == "https" {
            let ca = config
                .ca
                .ok_or(AdsClientError::Config("gRPC TLS requires a CA bundle"))?;
            if rustls::crypto::CryptoProvider::get_default().is_none() {
                // The workspace enables multiple providers. tonic 0.12 calls
                // ClientConfig::builder(), which would panic without a default.
                #[allow(deprecated)]
                let _ = rustls::crypto::ring::default_provider().install_default();
            }
            let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca));
            if let Some((cert, key)) = config.identity {
                tls = tls.identity(Identity::from_pem(cert, key));
            }
            endpoint = endpoint.tls_config(tls)?;
        }
        Ok(Self {
            client: EvaluatorClient::new(endpoint.connect().await?),
        })
    }

    pub async fn is_allowed(&self, ctx: &RequestContext) -> Result<bool> {
        Ok(self.is_allowed_decision(ctx).await?.allowed)
    }
    pub async fn is_allowed_decision(&self, ctx: &RequestContext) -> Result<AdsDecision> {
        decision(
            self.client
                .clone()
                .is_allowed(request(ctx)?)
                .await?
                .into_inner(),
        )
    }
    pub async fn discover(&self, ctx: &RequestContext) -> Result<AdsDecision> {
        decision(
            self.client
                .clone()
                .discover(request(ctx)?)
                .await?
                .into_inner(),
        )
    }
    pub async fn get_all_granted_roles(&self, ctx: &RequestContext) -> Result<Vec<String>> {
        Ok(self
            .client
            .clone()
            .get_all_granted_roles(request(ctx)?)
            .await?
            .into_inner()
            .roles)
    }
    pub async fn get_all_granted_permissions(
        &self,
        ctx: &RequestContext,
    ) -> Result<Vec<Permission>> {
        let resp = self
            .client
            .clone()
            .get_all_permissions(request(ctx)?)
            .await?
            .into_inner();
        Ok(resp
            .permissions
            .into_iter()
            .map(|p| Permission {
                resource: p.resource,
                actions: p.actions,
                ..Default::default()
            })
            .collect())
    }
    /// The server returns only the first principal conjunction per policy
    /// and omits evaluated attributes. The echoed input retains its attributes.
    pub async fn diagnose(&self, ctx: &RequestContext) -> Result<EvaluationResult> {
        let resp = self
            .client
            .clone()
            .diagnose(request(ctx)?)
            .await?
            .into_inner();
        Ok(EvaluationResult {
            allowed: resp.allowed,
            reason: resp.reason.parse().map_err(AdsClientError::Protocol)?,
            request_ctx: resp.request_context.map(Into::into),
            granted_roles: resp.granted_roles,
            policies: resp
                .policies
                .into_iter()
                .map(policy)
                .collect::<Result<_>>()?,
            role_policies: resp
                .role_policies
                .into_iter()
                .map(role_policy)
                .collect::<Result<_>>()?,
            attributes: Default::default(),
        })
    }
}

#[async_trait::async_trait]
impl crate::Authorizer for AdsGrpcClient {
    async fn authorize(&self, ctx: &RequestContext) -> anyhow::Result<bool> {
        Ok(self.is_allowed(ctx).await?)
    }
}
