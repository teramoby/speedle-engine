use crate::{
    basepolicycache::{Index, SingleResource},
    ExpressionCache,
};
use speedle_api::pms::RolePolicy;
use std::collections::HashSet;

#[derive(Default)]
pub struct RolePolicyCacheData {
    index: Index,
    pub expressions: ExpressionCache,
    len: usize,
    pub(crate) has_unrestricted_principals: bool,
    pub(crate) role_sources: HashSet<String>,
}
impl RolePolicyCacheData {
    pub fn new(policies: &[RolePolicy]) -> Self {
        let mut cache = Self {
            len: policies.len(),
            ..Self::default()
        };
        for (id, p) in policies.iter().enumerate() {
            for expr in &p.resource_expressions {
                cache.expressions.acquire(expr);
            }
            cache.has_unrestricted_principals |= p.principals.is_empty();
            cache.role_sources.extend(
                p.principals
                    .iter()
                    .filter_map(|s| s.strip_prefix("role:"))
                    .map(str::to_owned),
            );
            let resource = match (p.resources.as_slice(), p.resource_expressions.as_slice()) {
                ([], []) => SingleResource::Any,
                ([r], []) => SingleResource::Exact(r),
                _ => SingleResource::Complex,
            };
            cache
                .index
                .add(id, p.principals.iter(), resource, |bucket| {
                    if p.resources.is_empty() && p.resource_expressions.is_empty() {
                        bucket.any.push(id);
                    }
                    for r in &p.resources {
                        bucket.exact.entry(r.clone()).or_default().push(id);
                    }
                    for expr in &p.resource_expressions {
                        bucket.expression(expr, id);
                    }
                });
        }
        cache
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn candidates(&self, principals: &[String], resource: &str) -> Vec<usize> {
        self.index
            .candidates(principals, Some(resource), &self.expressions)
    }
}
