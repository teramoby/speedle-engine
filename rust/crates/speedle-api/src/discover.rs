// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! Discover request management traits and policy synthesis mirroring `pkg/store/discover.go`.

use std::collections::{BTreeMap, HashSet};

use async_trait::async_trait;

use crate::ads::{RequestContext, BUILTIN_ROLE_ANONYMOUS};
use crate::error::Result;
use crate::pms::{Permission, Policy, RolePolicy, Service, GRANT};
use crate::subject::encode_principal;

pub const DEFAULT_MAX_DISCOVER_REQUEST_NUM: i64 = 50_000;
pub const DEFAULT_DELETE_NUM_WHEN_REACH_MAX_DISCOVER_REQUEST: i64 = 100;

#[async_trait]
pub trait DiscoverPolicyGenerator: Send + Sync {
    async fn generate_policies(
        &self,
        service_name: &str,
        principal_type: &str,
        principal_name: &str,
        principal_idd: &str,
    ) -> Result<(BTreeMap<String, Service>, i64)>;
}

#[async_trait]
pub trait DiscoverRequestManager: DiscoverPolicyGenerator + Send + Sync {
    async fn save_discover_request(&self, discover_request: &RequestContext) -> Result<()>;
    async fn get_last_discover_request(
        &self,
        service_name: &str,
    ) -> Result<(Option<RequestContext>, i64)>;
    async fn get_discover_requests_since_revision(
        &self,
        service_name: &str,
        revision: i64,
    ) -> Result<(Vec<RequestContext>, i64)>;
    async fn get_discover_requests(&self, service_name: &str) -> Result<(Vec<RequestContext>, i64)>;
    async fn reset_discover_requests(&self, service_name: &str) -> Result<()>;
}

/// Synthesizes role policies and authorization policies from recorded discover requests.
pub fn generate_policies_from_discover_requests(
    requests: &[RequestContext],
    principal_type: &str,
    principal_name: &str,
    principal_idd: &str,
) -> Result<BTreeMap<String, Service>> {
    let mut service_map: BTreeMap<String, Service> = BTreeMap::new();
    let mut principal_map: HashSet<String> = HashSet::new();
    let mut policy_index: BTreeMap<String, (String, usize)> = BTreeMap::new();

    for req in requests {
        service_map
            .entry(req.service_name.clone())
            .or_insert_with(|| Service {
                name: req.service_name.clone(),
                ..Default::default()
            });

        let principals = req
            .subject
            .as_ref()
            .map(|s| s.principals.as_slice())
            .unwrap_or(&[]);

        if principals.is_empty() {
            let role_name = BUILTIN_ROLE_ANONYMOUS;
            let policy_key = format!(
                "svc={};res={};role={role_name}",
                req.service_name, req.resource
            );
            upsert_discover_policy(
                &mut service_map,
                &mut policy_index,
                &policy_key,
                &req.service_name,
                &req.resource,
                &req.action,
                role_name,
            );
        } else {
            for princ in principals {
                if (!principal_type.is_empty() && principal_type != princ.principal_type)
                    || (!principal_name.is_empty() && principal_name != princ.name)
                    || (!principal_idd.is_empty() && principal_idd != princ.idd)
                {
                    continue;
                }
                let encoded = encode_principal(princ);
                let role_name = format!("role_{encoded}");
                let policy_key = format!(
                    "svc={};res={};role={role_name}",
                    req.service_name, req.resource
                );

                if principal_map.insert(encoded.clone()) {
                    let role_policy = RolePolicy {
                        effect: GRANT.to_string(),
                        principals: vec![encoded],
                        roles: vec![role_name.clone()],
                        ..Default::default()
                    };
                    if let Some(svc) = service_map.get_mut(&req.service_name) {
                        svc.role_policies.push(role_policy);
                    }
                }

                upsert_discover_policy(
                    &mut service_map,
                    &mut policy_index,
                    &policy_key,
                    &req.service_name,
                    &req.resource,
                    &req.action,
                    &role_name,
                );
            }
        }
    }

    Ok(service_map)
}

fn upsert_discover_policy(
    service_map: &mut BTreeMap<String, Service>,
    policy_index: &mut BTreeMap<String, (String, usize)>,
    policy_key: &str,
    service_name: &str,
    resource: &str,
    action: &str,
    role_name: &str,
) {
    if let Some((svc_key, idx)) = policy_index.get(policy_key) {
        if let Some(svc) = service_map.get_mut(svc_key) {
            if let Some(policy) = svc.policies.get_mut(*idx) {
                if let Some(perm) = policy.permissions.first_mut() {
                    if !perm.actions.iter().any(|a| a == action) {
                        perm.actions.push(action.to_string());
                    }
                }
            }
        }
    } else {
        let policy = Policy {
            effect: GRANT.to_string(),
            principals: vec![vec![format!("role:{role_name}")]],
            permissions: vec![Permission {
                resource: resource.to_string(),
                actions: vec![action.to_string()],
                ..Default::default()
            }],
            ..Default::default()
        };
        if let Some(svc) = service_map.get_mut(service_name) {
            if !svc.policies.iter().any(|existing| existing == &policy) {
                let idx = svc.policies.len();
                svc.policies.push(policy);
                policy_index.insert(policy_key.to_string(), (service_name.to_string(), idx));
            }
        }
    }
}
