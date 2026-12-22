use crate::{pms_pb as pb, recover, PmsService, Rpc};
use pb::policy_manager_server::{PolicyManager, PolicyManagerServer};
use serde_json::Value;
use speedle_api::{ads, pms, ErrorCode, SpeedleError};
use tonic::{Code, Request, Response, Status};

pub fn pms_grpc_service(service: impl Into<PmsService>) -> PolicyManagerServer<PmsService> {
    PolicyManagerServer::new(service.into())
}

fn status(e: SpeedleError) -> Status {
    let code = match e.code() {
        ErrorCode::EntityNotFound => Code::NotFound,
        ErrorCode::EntityAlreadyExists => Code::AlreadyExists,
        ErrorCode::InvalidRequest => Code::InvalidArgument,
        ErrorCode::ExceedLimit => Code::ResourceExhausted,
        ErrorCode::StoreError | ErrorCode::SerializationError => Code::Internal,
        _ => Code::Unknown,
    };
    Status::new(code, e.to_string())
}
fn effect(e: i32) -> String {
    match pb::Effect::try_from(e) {
        Ok(pb::Effect::Grant) => pms::GRANT,
        Ok(pb::Effect::Deny) => pms::DENY,
        _ => "",
    }
    .into()
}
impl From<pb::Policy> for pms::Policy {
    fn from(p: pb::Policy) -> Self {
        Self {
            id: p.id,
            name: p.name,
            effect: effect(p.effect),
            condition: p.condition,
            principals: p.principals.into_iter().map(|a| a.principals).collect(),
            permissions: p
                .permissions
                .into_iter()
                .map(|v| pms::Permission {
                    resource: v.resource,
                    resource_expression: v.resource_expression,
                    actions: v.actions,
                })
                .collect(),
            ..Default::default()
        }
    }
}
impl From<pms::Policy> for pb::Policy {
    fn from(p: pms::Policy) -> Self {
        Self {
            id: p.id,
            name: p.name,
            effect: i32::from(p.effect == pms::DENY),
            condition: p.condition,
            principals: p
                .principals
                .into_iter()
                .map(|principals| pb::AndPrincipals { principals })
                .collect(),
            permissions: p
                .permissions
                .into_iter()
                .map(|v| pb::policy::Permission {
                    resource: v.resource,
                    resource_expression: v.resource_expression,
                    actions: v.actions,
                })
                .collect(),
        }
    }
}
impl From<pb::RolePolicy> for pms::RolePolicy {
    fn from(p: pb::RolePolicy) -> Self {
        Self {
            id: p.id,
            name: p.name,
            effect: effect(p.effect),
            roles: p.roles,
            principals: p.principals,
            resources: p.resources,
            resource_expressions: p.resource_expressions,
            condition: p.condition,
            ..Default::default()
        }
    }
}
impl From<pms::RolePolicy> for pb::RolePolicy {
    fn from(p: pms::RolePolicy) -> Self {
        Self {
            id: p.id,
            name: p.name,
            effect: i32::from(p.effect == pms::DENY),
            roles: p.roles,
            principals: p.principals,
            resources: p.resources,
            resource_expressions: p.resource_expressions,
            condition: p.condition,
        }
    }
}
impl From<pms::Service> for pb::Service {
    fn from(s: pms::Service) -> Self {
        Self {
            name: s.name,
            r#type: i32::from(s.service_type == pms::TYPE_K8S_CLUSTER),
            policies: s.policies.into_iter().map(Into::into).collect(),
            role_policies: s.role_policies.into_iter().map(Into::into).collect(),
        }
    }
}
impl From<pms::Function> for pb::Function {
    fn from(f: pms::Function) -> Self {
        Self {
            name: f.name,
            description: f.description,
            func_url: f.func_url,
            local_func_url: f.local_func_url,
            ca: f.ca,
            result_cachable: f.result_cachable,
            result_ttl: f.result_ttl,
        }
    }
}
fn attribute(v: Value) -> String {
    match v {
        Value::String(s) => s,
        Value::Null => "<nil>".into(),
        Value::Array(a) => format!(
            "[{}]",
            a.into_iter().map(attribute).collect::<Vec<_>>().join(" ")
        ),
        Value::Object(m) => format!(
            "map[{}]",
            m.into_iter()
                .map(|(k, v)| format!("{k}:{}", attribute(v)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Value::Number(n) if n.is_f64() => n.as_f64().unwrap_or_default().to_string(),
        _ => v.to_string(),
    }
}
impl From<ads::RequestContext> for pb::ContextRequest {
    fn from(r: ads::RequestContext) -> Self {
        Self {
            service_name: r.service_name,
            resource: r.resource,
            action: r.action,
            attributes: r
                .attributes
                .into_iter()
                .map(|(k, v)| (k, attribute(v)))
                .collect(),
            subject: r.subject.map(|s| pb::Subject {
                token_type: s.token_type,
                token: s.token,
                principals: s
                    .principals
                    .into_iter()
                    .map(|p| pb::Principal {
                        r#type: p.principal_type,
                        name: p.name,
                        idd: p.idd,
                    })
                    .collect(),
            }),
        }
    }
}
fn unsupported() -> Status {
    Status::unimplemented("policy store does not support Discover")
}

#[tonic::async_trait]
impl PolicyManager for PmsService {
    async fn create_function(&self, req: Request<pb::Function>) -> Rpc<pb::Function> {
        recover(async {
            let f = req.into_inner();
            let func = pms::Function {
                name: f.name,
                description: f.description,
                func_url: f.func_url,
                local_func_url: f.local_func_url,
                ca: f.ca,
                result_cachable: f.result_cachable,
                result_ttl: f.result_ttl,
                ..Default::default()
            };
            self.store.create_function(&func).await.map_err(status)?;
            Ok(Response::new(func.into()))
        })
        .await
    }
    async fn query_functions(
        &self,
        req: Request<pb::FunctionQueryRequest>,
    ) -> Rpc<pb::FunctionQueryResponse> {
        recover(async {
            let q = req.into_inner();
            let list = if q.name.is_empty() {
                let filter = if q.filters.starts_with("name") {
                    &q.filters
                } else {
                    ""
                };
                self.store
                    .list_all_functions(filter)
                    .await
                    .map_err(status)?
            } else {
                vec![self.store.get_function(&q.name).await.map_err(status)?]
            };
            Ok(Response::new(pb::FunctionQueryResponse {
                functions: list.into_iter().map(Into::into).collect(),
            }))
        })
        .await
    }
    async fn delete_functions(&self, req: Request<pb::FunctionQueryRequest>) -> Rpc<pb::Empty> {
        recover(async {
            let q = req.into_inner();
            if q.name.is_empty() && q.filters.is_empty() {
                return Err(Status::invalid_argument(
                    "both Name and Filters are not passed",
                ));
            }
            if q.name.is_empty() {
                self.store.delete_functions().await
            } else {
                self.store.delete_function(&q.name).await
            }
            .map_err(status)?;
            Ok(Response::new(pb::Empty {}))
        })
        .await
    }
    async fn create_service(&self, req: Request<pb::ServiceRequest>) -> Rpc<pb::Service> {
        recover(async {
            let q = req.into_inner();
            let service_type = match pb::ServiceType::try_from(q.r#type) {
                Ok(pb::ServiceType::Application) => pms::TYPE_APPLICATION,
                Ok(pb::ServiceType::K8sCluster) => pms::TYPE_K8S_CLUSTER,
                _ => "",
            }
            .into();
            let s = pms::Service {
                name: q.name,
                service_type,
                ..Default::default()
            };
            self.limits
                .check_service(&s, self.store.as_ref())
                .await
                .map_err(status)?;
            self.store.create_service(&s).await.map_err(status)?;
            Ok(Response::new(s.into()))
        })
        .await
    }
    async fn query_services(
        &self,
        req: Request<pb::ServiceQueryRequest>,
    ) -> Rpc<pb::ServiceQueryResponse> {
        recover(async {
            let name = req.into_inner().name;
            let list = if name.is_empty() {
                self.store.list_all_services().await.map_err(status)?
            } else {
                vec![self.store.get_service(&name).await.map_err(status)?]
            };
            Ok(Response::new(pb::ServiceQueryResponse {
                services: list.into_iter().map(Into::into).collect(),
            }))
        })
        .await
    }
    async fn delete_services(&self, req: Request<pb::ServiceQueryRequest>) -> Rpc<pb::Empty> {
        recover(async {
            let name = req.into_inner().name;
            if name.is_empty() {
                self.store.delete_services().await
            } else {
                self.store.delete_service(&name).await
            }
            .map_err(status)?;
            Ok(Response::new(pb::Empty {}))
        })
        .await
    }
    async fn create_policy(&self, req: Request<pb::PolicyRequest>) -> Rpc<pb::Policy> {
        recover(async {
            let q = req.into_inner();
            let name = &q.service_name;
            if name.is_empty() {
                return Err(Status::invalid_argument("service name is not passed"));
            }
            let p = q
                .policy
                .ok_or_else(|| Status::invalid_argument("policy is not passed"))?
                .into();
            self.limits
                .check_policy(name, &p, self.store.as_ref())
                .await
                .map_err(status)?;
            let item = self.store.create_policy(name, &p).await.map_err(status)?;
            Ok(Response::new(item.into()))
        })
        .await
    }
    async fn query_policies(
        &self,
        req: Request<pb::PolicyQueryRequest>,
    ) -> Rpc<pb::PolicyQueryResponse> {
        recover(async {
            let q = req.into_inner();
            let name = &q.service_name;
            if name.is_empty() {
                return Err(Status::invalid_argument("service name is not passed"));
            }
            let list = if !q.policy_id.is_empty() {
                // Go returns the raw store error on this branch.
                vec![self
                    .store
                    .get_policy(name, &q.policy_id)
                    .await
                    .map_err(|e| Status::unknown(e.to_string()))?]
            } else if q.filters.starts_with("name") {
                self.store
                    .list_all_policies(name, &q.filters)
                    .await
                    .map_err(status)?
            } else {
                self.store.get_service(name).await.map_err(status)?.policies
            };
            Ok(Response::new(pb::PolicyQueryResponse {
                policies: list.into_iter().map(Into::into).collect(),
            }))
        })
        .await
    }
    async fn delete_policies(&self, req: Request<pb::PolicyQueryRequest>) -> Rpc<pb::Empty> {
        recover(async {
            let q = req.into_inner();
            let name = &q.service_name;
            if name.is_empty() {
                return Err(Status::invalid_argument("service name is not passed"));
            }
            if q.policy_id.is_empty() {
                self.store.delete_policies(name).await
            } else {
                self.store.delete_policy(name, &q.policy_id).await
            }
            .map_err(status)?;
            Ok(Response::new(pb::Empty {}))
        })
        .await
    }
    async fn create_role_policy(&self, req: Request<pb::RolePolicyRequest>) -> Rpc<pb::RolePolicy> {
        recover(async {
            let q = req.into_inner();
            let name = &q.service_name;
            if name.is_empty() {
                return Err(Status::invalid_argument("service name is not passed"));
            }
            let p = q
                .role_policy
                .ok_or_else(|| Status::invalid_argument("Policy is not passed"))?
                .into();
            self.limits
                .check_role_policy(name, &p, self.store.as_ref())
                .await
                .map_err(status)?;
            let item = self
                .store
                .create_role_policy(name, &p)
                .await
                .map_err(status)?;
            Ok(Response::new(item.into()))
        })
        .await
    }
    async fn query_role_policies(
        &self,
        req: Request<pb::RolePolicyQueryRequest>,
    ) -> Rpc<pb::RolePolicyQueryResponse> {
        recover(async {
            let q = req.into_inner();
            let name = &q.service_name;
            if name.is_empty() {
                return Err(Status::invalid_argument("service name is not passed."));
            }
            let list = if !q.role_policy_id.is_empty() {
                vec![self
                    .store
                    .get_role_policy(name, &q.role_policy_id)
                    .await
                    .map_err(status)?]
            } else if q.filters.starts_with("name") {
                self.store
                    .list_all_role_policies(name, &q.filters)
                    .await
                    .map_err(status)?
            } else {
                self.store
                    .get_service(name)
                    .await
                    .map_err(status)?
                    .role_policies
            };
            Ok(Response::new(pb::RolePolicyQueryResponse {
                role_policies: list.into_iter().map(Into::into).collect(),
            }))
        })
        .await
    }
    async fn delete_role_policies(
        &self,
        req: Request<pb::RolePolicyQueryRequest>,
    ) -> Rpc<pb::Empty> {
        recover(async {
            let q = req.into_inner();
            let name = &q.service_name;
            if name.is_empty() {
                return Err(Status::invalid_argument("service name is not passed."));
            }
            if q.role_policy_id.is_empty() {
                self.store.delete_role_policies(name).await
            } else {
                self.store.delete_role_policy(name, &q.role_policy_id).await
            }
            .map_err(status)?;
            Ok(Response::new(pb::Empty {}))
        })
        .await
    }
    async fn list_policy_counts(&self, _: Request<pb::Empty>) -> Rpc<pb::PolicyCountsMap> {
        recover(async {
            let counts = self
                .store
                .get_policy_and_role_policy_counts()
                .await
                .map_err(status)?;
            let count_map = counts
                .into_iter()
                .map(|(name, v)| {
                    (
                        name,
                        pb::PolicyAndRolePolicyCounts {
                            policy_count: v.policy_count,
                            role_policy_count: v.role_policy_count,
                        },
                    )
                })
                .collect();
            Ok(Response::new(pb::PolicyCountsMap { count_map }))
        })
        .await
    }
    async fn get_discover_requests(
        &self,
        req: Request<pb::DiscoverRequestsRequest>,
    ) -> Rpc<pb::DiscoverRequestsResponse> {
        recover(async {
            let mgr = self.store.as_discover_manager().ok_or_else(unsupported)?;
            let q = req.into_inner();
            let (items, revision) = if q.last {
                let (item, rev) = mgr
                    .get_last_discover_request(&q.service_name)
                    .await
                    .map_err(status)?;
                // Go dereferences the last request and recovers if it is nil.
                (
                    vec![item.ok_or_else(|| Status::internal("internal error"))?],
                    rev,
                )
            } else if q.revision > 0 {
                mgr.get_discover_requests_since_revision(&q.service_name, q.revision)
                    .await
                    .map_err(status)?
            } else {
                mgr.get_discover_requests(&q.service_name)
                    .await
                    .map_err(status)?
            };
            Ok(Response::new(pb::DiscoverRequestsResponse {
                requests: items.into_iter().map(Into::into).collect(),
                revision,
            }))
        })
        .await
    }
    async fn reset_discover_requests(
        &self,
        req: Request<pb::ResetRequestsRequest>,
    ) -> Rpc<pb::ResetRequestsResponse> {
        recover(async {
            self.store
                .as_discover_manager()
                .ok_or_else(unsupported)?
                .reset_discover_requests(&req.into_inner().service_name)
                .await
                .map_err(status)?;
            Ok(Response::new(pb::ResetRequestsResponse {}))
        })
        .await
    }
    async fn get_discover_policies(
        &self,
        req: Request<pb::DiscoverPoliciesRequest>,
    ) -> Rpc<pb::DiscoverPoliciesResponse> {
        recover(async {
            let mgr = self.store.as_discover_manager().ok_or_else(unsupported)?;
            let q = req.into_inner();
            let (items, revision) = mgr
                .generate_policies(
                    &q.service_name,
                    &q.principal_type,
                    &q.principal_name,
                    &q.principal_idd,
                )
                .await
                .map_err(status)?;
            Ok(Response::new(pb::DiscoverPoliciesResponse {
                services: items.into_values().map(Into::into).collect(),
                revision,
            }))
        })
        .await
    }
}
