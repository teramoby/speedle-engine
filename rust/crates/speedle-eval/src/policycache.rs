use crate::{
    basepolicycache::{Index, SingleResource},
    ExpressionCache,
};
use speedle_api::pms::Policy;

#[derive(Default)]
pub struct PolicyCacheData {
    index: Index,
    pub expressions: ExpressionCache,
    len: usize,
}
impl PolicyCacheData {
    pub fn new(policies: &[Policy]) -> Self {
        let mut cache = Self {
            len: policies.len(),
            ..Self::default()
        };
        for (id, p) in policies.iter().enumerate() {
            for perm in &p.permissions {
                if !perm.resource_expression.is_empty() {
                    cache.expressions.acquire(&perm.resource_expression);
                }
            }
            let resource = match p.permissions.as_slice() {
                [] => SingleResource::Any,
                [perm] if perm.resource_expression.is_empty() => {
                    if perm.resource.is_empty() {
                        SingleResource::Any
                    } else {
                        SingleResource::Exact(&perm.resource)
                    }
                }
                _ => SingleResource::Complex,
            };
            cache
                .index
                .add(id, p.principals.iter().flatten(), resource, |bucket| {
                    if p.permissions.is_empty() {
                        bucket.any.push(id);
                    }
                    for perm in &p.permissions {
                        if !perm.resource.is_empty() {
                            bucket
                                .exact
                                .entry(perm.resource.clone())
                                .or_default()
                                .push(id);
                        } else if perm.resource_expression.is_empty() {
                            bucket.any.push(id);
                        }
                        if !perm.resource_expression.is_empty() {
                            bucket.expression(&perm.resource_expression, id);
                        }
                    }
                });
        }
        cache
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Offsets into the original policy slice. None disables resource filtering.
    pub fn candidates(&self, principals: &[String], resource: Option<&str>) -> Vec<usize> {
        self.index
            .candidates(principals, resource, &self.expressions)
    }
}
