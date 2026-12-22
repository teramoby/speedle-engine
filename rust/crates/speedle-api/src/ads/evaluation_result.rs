// Copyright (c) 2018, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Universal Permissive License (UPL) Version 1.0 as shown at http://oss.oracle.com/licenses/upl.

//! EvaluationResult builder helpers mirroring `api/ads/evaluation_result.go`.

use crate::ads::types::{
    EvaluatedCondition, EvaluatedPolicy, EvaluatedRolePolicy, EvaluationResult, EvaluationStatus,
};
use crate::pms::{Policy, RolePolicy};

impl EvaluationResult {
    /// Converts a PMS [`RolePolicy`] into an [`EvaluatedRolePolicy`] and appends it.
    pub fn add_role_policy(&mut self, role_policy: &RolePolicy, result: bool) {
        self.role_policies
            .push(convert_meta_role_policy(role_policy, result));
    }

    /// Converts a PMS [`Policy`] into an [`EvaluatedPolicy`] with `policy_status` and appends it.
    pub fn add_policy(
        &mut self,
        policy: &Policy,
        policy_status: EvaluationStatus,
        result: bool,
    ) {
        let eval_result = if result { "true" } else { "false" };
        self.policies
            .push(convert_meta_policy(policy, policy_status, eval_result));
    }

    /// Appends denied policies then granted policies, marking only the very first
    /// policy as `TakeEffect` and all subsequent policies as `Ignored`.
    pub fn add_policies(&mut self, granted_policies: &[Policy], denied_policies: &[Policy]) {
        let mut need_ignore = false;
        for meta_policy in denied_policies {
            let evaluated = if need_ignore {
                convert_meta_policy(meta_policy, EvaluationStatus::Ignored, "")
            } else {
                need_ignore = true;
                convert_meta_policy(meta_policy, EvaluationStatus::TakeEffect, "true")
            };
            self.policies.push(evaluated);
        }
        for meta_policy in granted_policies {
            let evaluated = if need_ignore {
                convert_meta_policy(meta_policy, EvaluationStatus::Ignored, "")
            } else {
                need_ignore = true;
                convert_meta_policy(meta_policy, EvaluationStatus::TakeEffect, "true")
            };
            self.policies.push(evaluated);
        }
    }
}

fn convert_meta_policy(
    meta_policy: &Policy,
    policy_status: EvaluationStatus,
    evaluation_result: &str,
) -> EvaluatedPolicy {
    let condition = if !meta_policy.condition.is_empty() {
        Some(EvaluatedCondition {
            condition_expression: meta_policy.condition.clone(),
            evaluation_result: evaluation_result.to_string(),
        })
    } else {
        None
    };

    EvaluatedPolicy {
        status: policy_status,
        id: meta_policy.id.clone(),
        name: meta_policy.name.clone(),
        effect: meta_policy.effect.clone(),
        permissions: meta_policy.permissions.clone(),
        principals: meta_policy.principals.clone(),
        condition,
    }
}

fn convert_meta_role_policy(
    meta_role_policy: &RolePolicy,
    evaluation_result: bool,
) -> EvaluatedRolePolicy {
    let status = if evaluation_result {
        EvaluationStatus::TakeEffect
    } else {
        EvaluationStatus::ConditionFailed
    };

    let condition = if !meta_role_policy.condition.is_empty() {
        Some(EvaluatedCondition {
            condition_expression: meta_role_policy.condition.clone(),
            evaluation_result: if evaluation_result {
                "true".to_string()
            } else {
                "false".to_string()
            },
        })
    } else {
        None
    };

    EvaluatedRolePolicy {
        status,
        id: meta_role_policy.id.clone(),
        name: meta_role_policy.name.clone(),
        effect: meta_role_policy.effect.clone(),
        roles: meta_role_policy.roles.clone(),
        principals: meta_role_policy.principals.clone(),
        resources: meta_role_policy.resources.clone(),
        resource_expressions: meta_role_policy.resource_expressions.clone(),
        condition,
    }
}
