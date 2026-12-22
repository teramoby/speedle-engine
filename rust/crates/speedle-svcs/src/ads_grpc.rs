use crate::{ads_pb as pb, recover, upstream_headers, AdsService, Rpc};
use pb::evaluator_server::{Evaluator, EvaluatorServer};
use speedle_api::{
    ads::{self, RequestContext},
    gate::{self, Operation},
    pms, SpeedleError,
};
use tonic::{Request, Response, Status};

pub fn ads_grpc_service(service: impl Into<AdsService>) -> EvaluatorServer<AdsService> {
    EvaluatorServer::new(service.into())
}

impl From<pb::ContextRequest> for RequestContext {
    fn from(r: pb::ContextRequest) -> Self {
        Self {
            subject: r.subject.map(|s| ads::Subject {
                token_type: s.token_type,
                token: s.token,
                asserted: false,
                principals: s
                    .principals
                    .into_iter()
                    .map(|p| ads::Principal {
                        principal_type: p.r#type,
                        name: p.name,
                        idd: p.idd,
                    })
                    .collect(),
            }),
            service_name: r.service_name,
            resource: r.resource,
            action: r.action,
            attributes: r
                .attributes
                .into_iter()
                .map(|(k, v)| (k, v.into()))
                .collect(),
        }
    }
}
impl From<ads::EvaluatedCondition> for pb::EvaluatedCondition {
    fn from(c: ads::EvaluatedCondition) -> Self {
        Self {
            condition_expression: c.condition_expression,
            evaluation_result: c.evaluation_result,
        }
    }
}
impl From<ads::EvaluatedRolePolicy> for pb::EvaluatedRolePolicy {
    fn from(p: ads::EvaluatedRolePolicy) -> Self {
        Self {
            status: p.status.as_str().into(),
            id: p.id,
            name: p.name,
            effect: p.effect,
            roles: p.roles,
            principals: p.principals,
            resources: p.resources,
            resource_expressions: p.resource_expressions,
            condition: p.condition.map(Into::into),
        }
    }
}
impl From<ads::EvaluatedPolicy> for pb::EvaluatedPolicy {
    fn from(p: ads::EvaluatedPolicy) -> Self {
        Self {
            status: p.status.as_str().into(),
            id: p.id,
            name: p.name,
            effect: p.effect,
            permissions: p
                .permissions
                .into_iter()
                .map(|v| pb::evaluated_policy::Permission {
                    resource: v.resource,
                    resource_expression: v.resource_expression,
                    actions: v.actions,
                })
                .collect(),
            principals: p.principals.into_iter().next().unwrap_or_default(),
            condition: p.condition.map(Into::into),
        }
    }
}

fn permissions(items: Vec<pms::Permission>) -> pb::AllPermissionResponse {
    pb::AllPermissionResponse {
        permissions: items
            .into_iter()
            .map(|p| pb::all_permission_response::Permission {
                resource: p.resource,
                actions: p.actions,
            })
            .collect(),
    }
}
fn decision(allowed: bool, reason: ads::Reason) -> pb::IsAllowedResponse {
    pb::IsAllowedResponse {
        allowed,
        reason: reason.code(),
        err_msg: String::new(),
    }
}
fn unknown(e: SpeedleError) -> Status {
    Status::unknown(e.to_string())
}

#[allow(clippy::result_large_err)] // These helpers propagate tonic::Status unchanged.
impl AdsService {
    async fn prepare<T>(
        &self,
        op: Operation,
        ctx: &mut RequestContext,
        convert: impl FnOnce(gate::Response) -> T,
    ) -> Result<Option<Response<T>>, Status> {
        if let Some(r) = self
            .dispatch(op, ctx, true)
            .await
            .map_err(Status::unavailable)?
        {
            if !r.error_message.is_empty() {
                return Err(Status::internal(r.error_message));
            }
            let headers = upstream_headers(&r);
            let mut response = Response::new(convert(r));
            *response.metadata_mut() = tonic::metadata::MetadataMap::from_headers(headers);
            return Ok(Some(response));
        }
        self.assert_token(ctx).await.map_err(unknown)?;
        Ok(None)
    }
    fn local<T: crate::audit::AuditValue>(
        &self,
        op: Operation,
        ctx: &RequestContext,
        result: speedle_api::Result<T>,
    ) -> Rpc<T> {
        if let Some(audit) = &self.audit {
            audit.local(op, ctx, &result);
        }
        result.map(Response::new).map_err(unknown)
    }
    async fn check(
        &self,
        op: Operation,
        req: Request<pb::ContextRequest>,
    ) -> Rpc<pb::IsAllowedResponse> {
        let mut ctx = req.into_inner().into();
        if let Some(r) = self
            .prepare(op, &mut ctx, |r| decision(r.allowed, r.reason))
            .await?
        {
            return Ok(r);
        }
        let d = if op == Operation::Discover {
            self.evaluator.discover(&ctx).await
        } else {
            self.evaluator.is_allowed(&ctx).await
        };
        self.local(
            op,
            &ctx,
            match d.error {
                Some(e) => Err(e),
                None => Ok(decision(d.allowed, d.reason)),
            },
        )
    }
}
#[tonic::async_trait]
impl Evaluator for AdsService {
    async fn is_allowed(&self, req: Request<pb::ContextRequest>) -> Rpc<pb::IsAllowedResponse> {
        recover(self.check(Operation::IsAllowed, req)).await
    }
    async fn discover(&self, req: Request<pb::ContextRequest>) -> Rpc<pb::IsAllowedResponse> {
        recover(self.check(Operation::Discover, req)).await
    }
    async fn get_all_granted_roles(
        &self,
        req: Request<pb::ContextRequest>,
    ) -> Rpc<pb::AllRoleResponse> {
        recover(async {
            let mut ctx = req.into_inner().into();
            let op = Operation::AllGrantedRoles;
            if let Some(r) = self
                .prepare(op, &mut ctx, |r| pb::AllRoleResponse { roles: r.roles })
                .await?
            {
                return Ok(r);
            }
            let result = self
                .evaluator
                .get_all_granted_roles(&ctx)
                .await
                .map(|roles| pb::AllRoleResponse { roles });
            self.local(op, &ctx, result)
        })
        .await
    }
    async fn get_all_permissions(
        &self,
        req: Request<pb::ContextRequest>,
    ) -> Rpc<pb::AllPermissionResponse> {
        recover(async {
            let mut ctx = req.into_inner().into();
            let op = Operation::AllGrantedPermissions;
            if let Some(r) = self
                .prepare(op, &mut ctx, |r| permissions(r.permissions))
                .await?
            {
                return Ok(r);
            }
            let result = self
                .evaluator
                .get_all_granted_permissions(&ctx)
                .await
                .map(permissions);
            self.local(op, &ctx, result)
        })
        .await
    }
    async fn diagnose(&self, req: Request<pb::ContextRequest>) -> Rpc<pb::EvaluationDebugResponse> {
        recover(async {
            let input = req.into_inner();
            let mut ctx = input.clone().into();
            let op = Operation::Diagnose;
            // Dispatch does not permit fallback for diagnostics.
            if self.prepare(op, &mut ctx, |_| ()).await?.is_some() {
                return Err(Status::unavailable("fallback_unavailable"));
            }
            let result = self
                .evaluator
                .diagnose(&ctx)
                .await
                .map(|d| pb::EvaluationDebugResponse {
                    allowed: d.allowed,
                    reason: d.reason.as_str().into(),
                    request_context: Some(input),
                    granted_roles: d.granted_roles,
                    role_policies: d.role_policies.into_iter().map(Into::into).collect(),
                    policies: d.policies.into_iter().map(Into::into).collect(),
                });
            self.local(op, &ctx, result)
        })
        .await
    }
}
