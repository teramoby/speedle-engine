//! Resolve both services in a single graph. Names borrow the immutable
//! snapshot, so even very deep role chains need no recursive calls.
use crate::{evaluator_utils::RequestAttributes, RuntimeService};
use speedle_api::{
    ads::EvaluationResult,
    pms::{RolePolicy, DENY, GRANT},
    ErrorCode, Result, SpeedleError,
};
use std::collections::{HashMap, HashSet};

type Names<'a> = HashSet<&'a str>;
#[derive(Default)]
struct Role<'a> {
    rooted: bool,
    parents: Names<'a>,
    children: Names<'a>,
    denied_by: Names<'a>,
}
type Graph<'a> = HashMap<&'a str, Role<'a>>;

fn has_source<'a>(name: &'a str, graph: &Graph<'a>, pending: &Names<'a>) -> Result<bool> {
    let mut stack = vec![(name, false)];
    let mut active = HashSet::new();
    let mut visited = HashSet::new();
    let mut cyclic = false;
    while let Some((role, exit)) = stack.pop() {
        if exit {
            active.remove(role);
            continue;
        }
        if pending.contains(role) {
            continue;
        }
        if !visited.insert(role) {
            cyclic |= active.contains(role);
            continue;
        }
        let Some(node) = graph.get(role) else {
            continue;
        };
        if node.rooted {
            return Ok(true);
        }
        active.insert(role);
        stack.push((role, true));
        stack.extend(node.parents.iter().map(|&p| (p, false)));
    }
    if cyclic {
        return Err(SpeedleError::new(
            ErrorCode::EvalEngineError,
            "role dependency cycle has no independent subject source",
        ));
    }
    Ok(false)
}

fn deny_role_and_descendants<'a>(graph: &mut Graph<'a>, denied: Vec<&'a str>) {
    let mut stack = denied;
    while let Some(role) = stack.pop() {
        let Some(node) = graph.remove(role) else {
            continue;
        };
        for child in node.children {
            if let Some(other) = graph.get_mut(child) {
                other.parents.remove(role);
                if !other.rooted && other.parents.is_empty() {
                    stack.push(child);
                }
            }
        }
    }
}

fn resolve_denials(mut graph: Graph<'_>) -> Result<Vec<&str>> {
    let granted: Names = graph.keys().copied().collect();
    for node in graph.values_mut() {
        node.parents.retain(|p| granted.contains(p));
        node.denied_by.retain(|p| granted.contains(p));
    }
    loop {
        let pending: Names = graph
            .iter()
            .filter(|(_, r)| r.denied_by.iter().any(|p| graph.contains_key(p)))
            .map(|(&name, _)| name)
            .collect();
        if pending.is_empty() {
            break;
        }
        let mut safe = Vec::new();
        for &role in &pending {
            for &source in &graph[role].denied_by {
                if has_source(source, &graph, &pending)? {
                    safe.push(role);
                    break;
                }
            }
        }
        // If every denial depends on another pending denial, none of those
        // contested roles can be used as evidence of a grant.
        let last = safe.is_empty();
        if last {
            safe.extend(pending)
        }
        safe.extend(
            graph
                .iter()
                .filter(|(_, r)| !r.rooted && r.parents.is_empty())
                .map(|(&n, _)| n),
        );
        deny_role_and_descendants(&mut graph, safe);
        if last {
            break;
        }
    }
    let mut roles: Vec<_> = graph.into_keys().collect();
    roles.sort_unstable();
    Ok(roles)
}

#[derive(Hash, PartialEq, Eq)]
enum RuleKey<'a> {
    Id(&'a str),
    Position(usize, usize),
}
struct Search<'a, 'b> {
    services: [Option<&'a RuntimeService>; 2],
    resource: &'b str,
    attributes: &'b RequestAttributes<'b>,
    diagnostic: Option<&'b mut EvaluationResult>,
    seen: HashSet<RuleKey<'a>>,
}
impl<'a> Search<'a, '_> {
    async fn matching(
        &mut self,
        principals: &[String],
        grants_only: bool,
    ) -> Result<Vec<&'a RolePolicy>> {
        let mut matches = vec![];
        for (index, &svc) in self.services.iter().flatten().enumerate() {
            let cache = &svc.role_policies_cache;
            for i in cache.candidates(principals, self.resource) {
                let p = &svc.service.role_policies[i];
                // ID-less in-memory rules still have distinct identities.
                let key = if p.id.is_empty() {
                    RuleKey::Position(index, i)
                } else {
                    RuleKey::Id(&p.id)
                };
                if self.seen.contains(&key) {
                    continue;
                }
                if !(p.resources.is_empty() && p.resource_expressions.is_empty()
                    || p.resources.iter().any(|r| r == self.resource)
                    || p.resource_expressions.iter().any(|e| {
                        cache
                            .expressions
                            .match_string(e, self.resource)
                            .unwrap_or(false)
                    }))
                {
                    continue;
                }
                let ok = svc.role_conditions[i].matches(self.attributes).await?;
                if let Some(d) = self.diagnostic.as_deref_mut() {
                    d.add_role_policy(p, ok);
                }
                if ok && (!grants_only || p.effect == GRANT) && self.seen.insert(key) {
                    matches.push(p);
                }
            }
        }
        Ok(matches)
    }
}

pub(crate) async fn get_granted_roles_from_service<'a>(
    service: &'a RuntimeService,
    global: Option<&'a RuntimeService>,
    principals: &[String],
    resource: &str,
    attributes: &RequestAttributes<'_>,
    diagnostic: Option<&mut EvaluationResult>,
) -> Result<Vec<&'a str>> {
    if service.role_policies_cache.is_empty()
        && global.is_none_or(|s| s.role_policies_cache.is_empty())
    {
        return Ok(vec![]);
    }
    let mut search = Search {
        services: [Some(service), global],
        resource,
        attributes,
        diagnostic,
        seen: HashSet::new(),
    };
    let mut matches = search.matching(principals, false).await?;
    // If only grants matched and no granted role can be a source in
    // either service, expansion and the final denial scan are both empty.
    // Principal-less rules must still be visited on subsequent passes.
    if matches.iter().all(|p| p.effect == GRANT)
        && search.services.iter().flatten().all(|s| {
            let cache = &s.role_policies_cache;
            !cache.has_unrestricted_principals
                && matches
                    .iter()
                    .flat_map(|p| &p.roles)
                    .all(|role| !cache.role_sources.contains(role))
        })
    {
        let mut roles: Vec<_> = matches
            .into_iter()
            .flat_map(|p| p.roles.iter().map(String::as_str))
            .collect();
        roles.sort_unstable();
        roles.dedup();
        return Ok(roles);
    }
    let subject: Names = principals
        .iter()
        .map(String::as_str)
        .filter(|p| !p.starts_with("role:"))
        .collect();
    let mut graph = Graph::new();
    let mut blocked = Names::new();
    let mut denials = vec![];
    loop {
        for p in matches.iter().filter(|p| p.effect == DENY) {
            if p.principals.iter().any(|k| subject.contains(k.as_str())) {
                blocked.extend(p.roles.iter().map(String::as_str));
            } else {
                denials.push(*p);
            }
        }
        let mut frontier = Vec::new();
        for p in matches.iter().filter(|p| p.effect == GRANT) {
            let rooted = p.principals.iter().any(|k| subject.contains(k.as_str()));
            for role in &p.roles {
                if blocked.contains(role.as_str()) {
                    continue;
                }
                let node = graph.entry(role).or_insert_with(|| {
                    frontier.push(format!("role:{role}"));
                    Role::default()
                });
                node.rooted |= rooted;
                node.parents
                    .extend(p.principals.iter().filter_map(|k| k.strip_prefix("role:")));
            }
        }
        if frontier.is_empty() {
            break;
        }
        // Go evaluates matching conditions while expanding grants, but
        // defers role-sourced denials until the entire frontier is known.
        matches = search.matching(&frontier, true).await?;
    }
    let all_roles: Vec<_> = graph.keys().map(|r| format!("role:{r}")).collect();
    denials.extend(
        search
            .matching(&all_roles, false)
            .await?
            .into_iter()
            .filter(|p| p.effect == DENY),
    );
    if !denials.is_empty() {
        for p in denials {
            for role in &p.roles {
                if let Some(node) = graph.get_mut(role.as_str()) {
                    node.denied_by
                        .extend(p.principals.iter().filter_map(|k| k.strip_prefix("role:")));
                }
            }
        }
        let edges: Vec<_> = graph
            .iter()
            .flat_map(|(&child, node)| node.parents.iter().map(move |&p| (p, child)))
            .collect();
        for (parent, child) in edges {
            if let Some(node) = graph.get_mut(parent) {
                node.children.insert(child);
            }
        }
    }
    resolve_denials(graph)
}
