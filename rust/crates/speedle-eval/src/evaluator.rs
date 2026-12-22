use crate::{
    assertion_attributes::{asserted, check_depth, needs_assertion},
    evaluator_utils::*,
    rbac::get_granted_roles_from_service,
    recovery::guard,
    store_health::Health,
    EvaluatorOptions, RuntimePolicyStore,
};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use parking_lot::RwLock;
use speedle_api::{
    ads::*,
    gate::Gate,
    pms::{Permission, PolicyStoreManagerADS, DENY, GLOBAL_SERVICE, GRANT},
    ErrorCode, Result, SpeedleError,
};
use std::{borrow::Cow, sync::Arc};

#[async_trait]
pub trait TokenAsserter: Send + Sync {
    async fn assert_token(&self, ctx: &mut RequestContext) -> Result<()>;
}
#[async_trait]
impl<F> TokenAsserter for F
where
    F: Fn(&mut RequestContext) -> Result<()> + Send + Sync,
{
    async fn assert_token(&self, ctx: &mut RequestContext) -> Result<()> {
        self(ctx)
    }
}

/// Clones share a single published snapshot and watch lifecycle.
#[derive(Clone)]
pub struct PolicyEvalImpl(pub(crate) Arc<State>);
pub(crate) struct State {
    pub runtime: ArcSwap<RuntimePolicyStore>,
    pub options: EvaluatorOptions,
    pub store: Option<Arc<dyn PolicyStoreManagerADS>>,
    pub asserter: RwLock<Option<Arc<dyn TokenAsserter>>>,
    pub health: Health,
    pub updates: crate::store_health::Updates,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Decision,
    Roles,
    Permissions,
}
#[derive(Default)]
struct Outcome {
    decision: Option<(bool, Reason)>,
    roles: Vec<String>,
    permissions: Vec<Permission>,
}

impl PolicyEvalImpl {
    pub fn runtime_policy_store(&self) -> Arc<RuntimePolicyStore> {
        self.0.runtime.load_full()
    }
    pub fn distribution_store(&self) -> Option<&Arc<dyn PolicyStoreManagerADS>> {
        self.0.store.as_ref()
    }
    pub fn set_asserter_func<F>(&self, f: F)
    where
        F: Fn(&mut RequestContext) -> Result<()> + Send + Sync + 'static,
    {
        self.set_token_asserter(Some(Arc::new(f)));
    }
    pub fn set_token_asserter(&self, f: Option<Arc<dyn TokenAsserter>>) {
        *self.0.asserter.write() = f;
    }
    async fn assertion(&self, ctx: &RequestContext) -> Result<Option<RequestContext>> {
        if needs_assertion(ctx) {
            let hook = self.0.asserter.read().clone();
            if let Some(hook) = hook {
                return asserted(ctx, hook.as_ref()).await.map(Some);
            }
        }
        Ok(None)
    }
    pub async fn assert_token(&self, ctx: &mut RequestContext) -> Result<()> {
        if let Some(new) = guard(self.assertion(ctx)).await? {
            *ctx = new;
        }
        Ok(())
    }
    pub fn clean_expired_function_result(&self) {
        let _ = crate::recovery::recover(|| {
            self.0
                .runtime
                .load()
                .function_result_cache
                .clean_expired_result();
            Ok(())
        });
    }
    async fn run(
        &self,
        mut ctx: Cow<'_, RequestContext>,
        mode: Mode,
        mut debug: Option<&mut EvaluationResult>,
        reason: &mut Reason,
    ) -> Result<Outcome> {
        let _generation = self.ensure_available().await?;
        // Hold the published generation without incrementing its shared
        // strong count on every reader.
        let snapshot = self.0.runtime.load();
        let svc = snapshot
            .runtime_services
            .get(&ctx.service_name)
            .ok_or_else(|| {
                *reason = Reason::ServiceNotFound;
                SpeedleError::new(
                    ErrorCode::EvalEngineError,
                    format!("Application {} is not found ", ctx.service_name),
                )
            })?;
        if let Some(new) = self
            .assertion(&ctx)
            .await
            .inspect_err(|_| *reason = Reason::ServiceNotFound)?
        {
            ctx = Cow::Owned(new);
        }
        let cache = &svc.policies_cache;
        let mut out = Outcome::default();
        if mode != Mode::Roles && cache.is_empty() {
            out.decision = Some((false, Reason::NoApplicablePolicies));
            return Ok(out);
        }
        let global = snapshot
            .runtime_services
            .get(GLOBAL_SERVICE)
            .filter(|_| ctx.service_name != GLOBAL_SERVICE)
            .map(Arc::as_ref);
        let now =
            if debug.is_some() || svc.has_conditions || global.is_some_and(|s| s.has_conditions) {
                check_depth(&ctx)?;
                Some((self.0.options.clock)())
            } else {
                None
            };
        let attrs = RequestAttributes { ctx: &ctx, now };
        if let Some(d) = debug.as_deref_mut() {
            d.attributes = attrs.owned();
        }
        let mut subject = principals(&ctx);
        let roles = get_granted_roles_from_service(
            svc,
            global,
            &subject,
            &ctx.resource,
            &attrs,
            debug.as_deref_mut(),
        )
        .await?;
        if mode == Mode::Roles {
            out.roles = roles.into_iter().map(str::to_owned).collect();
            return Ok(out);
        }
        subject.extend(roles.iter().map(|role| format!("role:{role}")));
        if let Some(d) = debug.as_deref_mut() {
            d.granted_roles = roles.into_iter().map(str::to_owned).collect();
        }
        let filter = mode == Mode::Decision;
        // Keep evaluating in policy order even after a deny: later
        // conditions may fail with an error or invoke a callback.
        let collect = !filter || debug.is_some();
        let (mut granted, mut denied) = (0, 0);
        let mut grants = Vec::new();
        let mut denies = Vec::new();
        for i in cache.candidates(&subject, filter.then_some(&ctx.resource)) {
            let p = &svc.service.policies[i];
            if !match_principals(&subject, &p.principals)
                || filter && !match_resource_action(&cache.expressions, p, &ctx)
            {
                continue;
            }
            if !svc.conditions[i].matches(&attrs).await? {
                if let Some(d) = debug.as_deref_mut() {
                    d.add_policy(p, EvaluationStatus::ConditionFailed, false);
                }
                continue;
            }
            match p.effect.as_str() {
                GRANT => {
                    granted += 1;
                    if collect {
                        grants.push(p);
                    }
                }
                DENY => {
                    denied += 1;
                    if collect {
                        denies.push(p);
                    }
                }
                _ => {}
            }
        }
        if mode == Mode::Permissions {
            out.permissions = calculate_permissions(&cache.expressions, &grants, &denies);
        } else {
            out.decision = Some(deny_overwrite_combiner(granted, denied));
            if let Some(d) = debug {
                for (i, p) in denies.into_iter().chain(grants).enumerate() {
                    if i == 0 {
                        d.add_policy(p, EvaluationStatus::TakeEffect, true);
                    } else {
                        d.add_policy(p, EvaluationStatus::Ignored, true);
                        if let Some(condition) =
                            d.policies.last_mut().and_then(|p| p.condition.as_mut())
                        {
                            condition.evaluation_result.clear();
                        }
                    }
                }
            }
        }
        Ok(out)
    }
    pub async fn internal_is_allowed(
        &self,
        ctx: &RequestContext,
        mut debug: Option<&mut EvaluationResult>,
    ) -> Decision {
        let mut reason = Reason::ErrorInEvaluation;
        let result = guard(async {
            if let Some(d) = debug.as_deref_mut() {
                *d = EvaluationResult::default();
                check_depth(ctx)?;
                d.request_ctx = Some(ctx.clone());
            }
            self.run(
                Cow::Borrowed(ctx),
                Mode::Decision,
                debug.as_deref_mut(),
                &mut reason,
            )
            .await
        })
        .await;
        let decision = match result {
            Ok(out) => match out.decision {
                Some((true, r)) => Decision::allow(r),
                Some((false, r)) => Decision::deny(r),
                None => Decision::deny(Reason::ErrorInEvaluation),
            },
            Err(err) => Decision::with_error(false, reason, err),
        };
        if let Some(d) = debug {
            d.allowed = decision.allowed;
            d.reason = decision.reason;
            if decision.error.is_some() {
                d.granted_roles.clear();
                d.role_policies.clear();
                d.policies.clear();
            }
        }
        decision
    }
}
#[async_trait]
impl PolicyEvaluator for PolicyEvalImpl {
    async fn is_allowed(&self, ctx: &RequestContext) -> Decision {
        self.internal_is_allowed(ctx, None).await
    }
    async fn get_all_granted_roles(&self, ctx: &RequestContext) -> Result<Vec<String>> {
        let mut reason = Reason::ErrorInEvaluation;
        Ok(
            guard(self.run(Cow::Borrowed(ctx), Mode::Roles, None, &mut reason))
                .await?
                .roles,
        )
    }
    async fn get_all_granted_permissions(&self, ctx: &RequestContext) -> Result<Vec<Permission>> {
        let mut reason = Reason::ErrorInEvaluation;
        Ok(
            guard(self.run(Cow::Borrowed(ctx), Mode::Permissions, None, &mut reason))
                .await?
                .permissions,
        )
    }
    async fn refresh(&self) -> Result<()> {
        self.apply_store_change(speedle_api::pms::StoreChangeEvent::full_reload(0, None))
            .await
    }
    fn distribution_store_gate(&self) -> Option<Arc<dyn Gate>> {
        self.distribution_store()?
            .as_gate_provider()?
            .request_gate()
    }
}
#[async_trait]
impl Diagnose for PolicyEvalImpl {
    async fn diagnose(&self, ctx: &RequestContext) -> Result<EvaluationResult> {
        let mut result = EvaluationResult::default();
        let decision = self.internal_is_allowed(ctx, Some(&mut result)).await;
        match decision.error {
            Some(err) => Err(err),
            None => Ok(result),
        }
    }
}
