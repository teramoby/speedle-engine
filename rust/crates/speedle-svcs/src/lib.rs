//! Speedle policy management and authorization transports.
//! Use the routers directly for embedding, or run both listeners with
//! [start_pms_server] or [start_ads_server] and runtime flag parameters.

use futures::FutureExt;
use speedle_api::{
    ads::{PolicyEvaluator, RequestContext},
    gate::{self, Gate, Operation},
    pms::PolicyStoreManager,
};
use speedle_eval::{PolicyEvalImpl, TokenAsserter};
use speedle_runtime::pmsimpl::SystemLimitation;
use std::{future::Future, panic::AssertUnwindSafe, sync::Arc};
use tonic::{Response, Status};

pub mod pms_pb {
    pub mod speedle {
        pub mod pms {
            include!(concat!(env!("OUT_DIR"), "/pms_pb/speedle.pms.rs"));
        }
    }
    // Tonic fixes the generated error type to Status.
    #[allow(clippy::result_large_err)]
    pub mod pb {
        include!(concat!(env!("OUT_DIR"), "/pms_pb/pb.rs"));
    }
    pub use pb::*;
    pub use speedle::pms::*;
    pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("pms_descriptor");
}
pub mod ads_pb {
    pub mod speedle {
        pub mod ads {
            include!(concat!(env!("OUT_DIR"), "/ads_pb/speedle.ads.rs"));
        }
    }
    // Tonic fixes the generated error type to Status.
    #[allow(clippy::result_large_err)]
    pub mod pb {
        include!(concat!(env!("OUT_DIR"), "/ads_pb/pb.rs"));
    }
    pub use pb::*;
    pub use speedle::ads::*;
    pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("ads_descriptor");
}

pub mod ads_grpc;
pub mod ads_rest;
mod audit;
pub mod pms_grpc;
pub mod pms_rest;
mod rest;
mod server;

pub use ads_grpc::ads_grpc_service;
pub use ads_rest::ads_rest_router;
pub use pms_grpc::pms_grpc_service;
pub use pms_rest::pms_rest_router;
pub use server::*;
pub use speedle_runtime::httputils::{POLICY_ATZ_PATH, POLICY_MGMT_PATH, PRINCIPALS_HEADER};

#[derive(Clone)]
pub struct PmsService {
    pub store: Arc<dyn PolicyStoreManager>,
    pub limits: SystemLimitation,
}

impl PmsService {
    pub fn new(store: Arc<dyn PolicyStoreManager>) -> Self {
        Self {
            store,
            limits: SystemLimitation::default(),
        }
    }
}

impl<T: PolicyStoreManager + 'static> From<Arc<T>> for PmsService {
    fn from(store: Arc<T>) -> Self {
        Self::new(store)
    }
}
impl From<Arc<dyn PolicyStoreManager>> for PmsService {
    fn from(store: Arc<dyn PolicyStoreManager>) -> Self {
        Self::new(store)
    }
}

#[derive(Clone)]
pub struct AdsService {
    evaluator: Arc<dyn PolicyEvaluator>,
    native: Option<PolicyEvalImpl>,
    assertion: Option<Arc<dyn TokenAsserter>>,
    gate: Option<Arc<dyn Gate>>,
    audit: Option<audit::Audit>,
}

impl From<PolicyEvalImpl> for AdsService {
    fn from(eval: PolicyEvalImpl) -> Self {
        Self {
            native: Some(eval.clone()),
            ..Self::new(Arc::new(eval))
        }
    }
}
impl From<Arc<PolicyEvalImpl>> for AdsService {
    fn from(eval: Arc<PolicyEvalImpl>) -> Self {
        eval.as_ref().clone().into()
    }
}
impl From<Arc<dyn PolicyEvaluator>> for AdsService {
    fn from(eval: Arc<dyn PolicyEvaluator>) -> Self {
        Self::new(eval)
    }
}
impl AdsService {
    /// For custom evaluators, attach the explicit gRPC and discovery assertion
    /// hook with with_asserter. Passing PolicyEvalImpl via From wires it automatically.
    pub fn new(evaluator: Arc<dyn PolicyEvaluator>) -> Self {
        let gate = gate::of(evaluator.as_ref());
        Self {
            evaluator,
            gate,
            native: None,
            assertion: None,
            audit: None,
        }
    }
    pub fn with_gate(mut self, gate: Option<Arc<dyn Gate>>) -> Self {
        self.gate = gate;
        self
    }
    pub fn with_asserter(mut self, hook: Arc<dyn TokenAsserter>) -> Self {
        self.assertion = Some(hook);
        self
    }
    pub fn with_audit(
        mut self,
        logger: speedle_runtime::logging::Logger,
        format: speedle_runtime::logging::Format,
    ) -> Self {
        self.audit = Some(audit::Audit { logger, format });
        self
    }
    async fn assert_token(&self, ctx: &mut RequestContext) -> speedle_api::Result<()> {
        if let Some(hook) = &self.assertion {
            hook.assert_token(ctx).await?;
        } else if let Some(eval) = &self.native {
            eval.assert_token(ctx).await?;
        }
        Ok(())
    }
    async fn dispatch(
        &self,
        op: Operation,
        ctx: &RequestContext,
        grpc: bool,
    ) -> Result<Option<gate::Response>, String> {
        let (response, handled, error) = gate::dispatch(self.gate.as_deref(), op, ctx).await;
        if !handled {
            return Ok(None);
        }
        let result = response.ok_or_else(|| {
            error.map_or_else(|| "fallback_unavailable".into(), |e| gate::reason(&e))
        });
        if let Some(audit) = &self.audit {
            audit.gated(op, ctx, &result, grpc);
        }
        result.map(Some)
    }
}

fn upstream_headers(resp: &gate::Response) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-speedle-decision-source",
        http::HeaderValue::from_static("upstream"),
    );
    if resp.error_message.is_empty() {
        for (key, entries) in gate::filter_metadata(Some(&resp.metadata)).unwrap_or_default() {
            if let Ok(key) = http::HeaderName::try_from(key) {
                for value in entries {
                    if let Ok(value) = http::HeaderValue::try_from(value) {
                        headers.append(key.clone(), value);
                    }
                }
            }
        }
    }
    headers
}

type Rpc<T> = Result<Response<T>, Status>;

#[allow(clippy::result_large_err)] // Keep the unary tonic signature.
async fn recover<T>(f: impl Future<Output = Rpc<T>>) -> Rpc<T> {
    AssertUnwindSafe(f)
        .catch_unwind()
        .await
        .unwrap_or_else(|_| Err(Status::internal("internal error")))
}

#[cfg(test)]
mod unit;
