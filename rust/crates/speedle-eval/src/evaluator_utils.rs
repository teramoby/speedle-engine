use crate::{runtimeservice::Attributes, ExpressionCache};
use chrono::{DateTime, Datelike, FixedOffset, Timelike};
use serde_json::Value;
use speedle_api::{
    ads::*,
    pms::{Permission, Policy},
    subject::encode_principal,
};
use speedle_condexpr::{CondExprError, Parameters};

pub fn deny_overwrite_combiner(granted: usize, denied: usize) -> (bool, Reason) {
    if denied > 0 {
        (false, Reason::DenyPolicyFound)
    } else if granted == 0 {
        (false, Reason::NoApplicablePolicies)
    } else {
        (true, Reason::GrantPolicyFound)
    }
}

pub(crate) fn principals(ctx: &RequestContext) -> Vec<String> {
    let mut out = Vec::with_capacity(3 + ctx.subject.as_ref().map_or(0, |s| s.principals.len()));
    out.push(format!("role:{BUILTIN_ROLE_EVERYONE}"));
    if let Some(s) = &ctx.subject {
        for p in &s.principals {
            if matches!(
                p.principal_type.as_str(),
                PRINCIPAL_TYPE_USER | PRINCIPAL_TYPE_ENTITY | PRINCIPAL_TYPE_GROUP
            ) {
                out.push(encode_principal(p));
                if !p.idd.is_empty() {
                    out.push(format!("{}:{}", p.principal_type, p.name));
                }
            }
        }
    }
    let builtin = if out.len() == 1 {
        BUILTIN_ROLE_ANONYMOUS
    } else {
        BUILTIN_ROLE_AUTHENTICATED
    };
    out.push(format!("role:{builtin}"));
    out
}
// Keep one timestamp for the whole request, including role expansion. Local
// expressions borrow the request and fetch only the fields they actually read.
pub(crate) struct RequestAttributes<'a> {
    pub ctx: &'a RequestContext,
    pub now: Option<DateTime<FixedOffset>>,
}

impl RequestAttributes<'_> {
    fn builtin(&self, name: &str) -> Option<Value> {
        let now = self.now?;
        let ctx = self.ctx;
        Some(match name {
            BUILTIN_ATTR_REQUEST_TIME => now.timestamp().into(),
            BUILTIN_ATTR_REQUEST_YEAR => now.year().into(),
            BUILTIN_ATTR_REQUEST_MONTH => now.month().into(),
            BUILTIN_ATTR_REQUEST_DAY => now.day().into(),
            BUILTIN_ATTR_REQUEST_WEEKDAY => now.format("%A").to_string().into(),
            BUILTIN_ATTR_REQUEST_HOUR => now.hour().into(),
            BUILTIN_ATTR_REQUEST_RESOURCE => ctx.resource.clone().into(),
            BUILTIN_ATTR_REQUEST_ACTION => ctx.action.clone().into(),
            BUILTIN_ATTR_REQUEST_USER | BUILTIN_ATTR_REQUEST_ENTITY => {
                let kind = if name == BUILTIN_ATTR_REQUEST_USER {
                    PRINCIPAL_TYPE_USER
                } else {
                    PRINCIPAL_TYPE_ENTITY
                };
                let first = ctx
                    .subject
                    .as_ref()?
                    .principals
                    .iter()
                    .find(|p| p.principal_type == kind)?;
                first.name.clone().into()
            }
            BUILTIN_ATTR_REQUEST_GROUPS => Value::Array(
                ctx.subject
                    .as_ref()?
                    .principals
                    .iter()
                    .filter(|p| p.principal_type == PRINCIPAL_TYPE_GROUP)
                    .map(|p| Value::String(p.name.clone()))
                    .collect(),
            ),
            _ => return None,
        })
    }

    // Diagnostics expose all attributes. HTTP callbacks also need owned data
    // to cross the blocking task boundary.
    pub fn owned(&self) -> Attributes {
        let mut attrs = self.ctx.attributes.clone();
        for name in [
            BUILTIN_ATTR_REQUEST_TIME,
            BUILTIN_ATTR_REQUEST_YEAR,
            BUILTIN_ATTR_REQUEST_MONTH,
            BUILTIN_ATTR_REQUEST_DAY,
            BUILTIN_ATTR_REQUEST_WEEKDAY,
            BUILTIN_ATTR_REQUEST_HOUR,
            BUILTIN_ATTR_REQUEST_RESOURCE,
            BUILTIN_ATTR_REQUEST_ACTION,
            BUILTIN_ATTR_REQUEST_USER,
            BUILTIN_ATTR_REQUEST_ENTITY,
            BUILTIN_ATTR_REQUEST_GROUPS,
        ] {
            if !attrs.contains_key(name) {
                if let Some(v) = self.builtin(name) {
                    attrs.insert(name.into(), v);
                }
            }
        }
        attrs
    }
}

impl Parameters for RequestAttributes<'_> {
    fn get(&self, name: &str) -> Result<speedle_condexpr::Value, CondExprError> {
        // An explicit value (including null) shadows a built-in. Built-ins
        // have no object fields, so dotted lookup belongs to condexpr.
        if let Some(v) = self.ctx.attributes.get(name) {
            return Ok(v.into());
        }
        if let Some(v) = self.builtin(name) {
            return Ok(v.into());
        }
        Parameters::get(&self.ctx.attributes, name)
    }
}

pub fn match_principals(subject: &[String], dnf: &[Vec<String>]) -> bool {
    dnf.is_empty()
        || dnf
            .iter()
            .any(|group| group.iter().all(|p| subject.contains(p)))
}

fn matches_resource(cache: &ExpressionCache, perm: &Permission, r: &str, on_error: bool) -> bool {
    perm.resource == r
        || (perm.resource.is_empty() && perm.resource_expression.is_empty())
        || (!perm.resource_expression.is_empty()
            && cache
                .match_string(&perm.resource_expression, r)
                .unwrap_or(on_error))
}
pub fn match_resource_action(
    cache: &ExpressionCache,
    policy: &Policy,
    ctx: &RequestContext,
) -> bool {
    policy.permissions.is_empty()
        || policy.permissions.iter().any(|perm| {
            (perm.actions.is_empty() || perm.actions.contains(&ctx.action))
                && matches_resource(cache, perm, &ctx.resource, false)
        })
}
pub fn calculate_permissions(
    cache: &ExpressionCache,
    grants: &[&Policy],
    denies: &[&Policy],
) -> Vec<Permission> {
    if denies.iter().any(|p| p.permissions.is_empty()) {
        return vec![];
    }
    let mut result = vec![];
    'grant: for p in grants
        .iter()
        .flat_map(|p| &p.permissions)
        .filter(|p| !p.resource.is_empty())
    {
        let mut actions = p.actions.clone();
        for d in denies.iter().flat_map(|p| &p.permissions) {
            if matches_resource(cache, d, &p.resource, true) {
                if d.actions.is_empty() {
                    continue 'grant;
                }
                actions.retain(|a| !d.actions.contains(a));
                if actions.is_empty() {
                    continue 'grant;
                }
            }
        }
        result.push(Permission {
            resource: p.resource.clone(),
            actions,
            ..Permission::default()
        });
    }
    result
}
