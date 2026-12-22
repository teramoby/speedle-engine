//! Speedle ADS clients, HTTP authorization adapters and embedded evaluators.
//!
//! The routers accept an in-process evaluator or either remote client. Deploy
//! them behind authenticated transports. Each receives identity assertions
//! from its caller and does not verify the caller's credentials.

pub mod adsclient;
pub mod docker_plugin;
pub mod embedded_expenses;
pub mod k8s_webhook;
pub mod wasm_host;

use speedle_api::ads::{PolicyEvaluator, Principal, RequestContext, Subject};
use std::sync::Arc;

/// Minimal decision interface shared by the adapters. An error always prevents
/// forwarding, even if an upstream decision also contained an allow flag.
#[async_trait::async_trait]
pub trait Authorizer: Send + Sync + 'static {
    async fn authorize(&self, context: &RequestContext) -> anyhow::Result<bool>;
}

async fn evaluate<E: PolicyEvaluator + ?Sized>(
    eval: &E,
    context: &RequestContext,
) -> anyhow::Result<bool> {
    let decision = eval.is_allowed(context).await;
    if let Some(error) = decision.error {
        return Err(error.into());
    }
    Ok(decision.allowed)
}

#[async_trait::async_trait]
impl Authorizer for speedle_eval::PolicyEvalImpl {
    async fn authorize(&self, context: &RequestContext) -> anyhow::Result<bool> {
        evaluate(self, context).await
    }
}

#[async_trait::async_trait]
impl<E: PolicyEvaluator + ?Sized + 'static> Authorizer for Arc<E> {
    async fn authorize(&self, context: &RequestContext) -> anyhow::Result<bool> {
        evaluate(self.as_ref(), context).await
    }
}

fn user_subject(name: &str) -> Subject {
    Subject {
        principals: vec![Principal {
            principal_type: "user".into(),
            name: name.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}
