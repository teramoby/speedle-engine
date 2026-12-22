//! A snapshot owns all callbacks and indexes that its readers can observe.
//! Only changed services are rebuilt on incremental policy updates.
use crate::{
    custom_function::callback, evaluator_utils::RequestAttributes, EvaluatorOptions,
    FuncResultCache, PolicyCacheData, RolePolicyCacheData,
};
use speedle_api::{pms::*, ErrorCode, Result, SpeedleError};
use speedle_condexpr::{
    builtin_functions, CompileOptions, CondExprError, EvaluableExpression, Functions, Value,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

pub(crate) type Attributes = BTreeMap<String, serde_json::Value>;

pub fn compile_condition(
    text: &str,
    functions: &Functions,
    drop_tokens: bool,
) -> Result<Option<EvaluableExpression>> {
    if text.is_empty() {
        return Ok(None);
    }
    EvaluableExpression::new_with_functions_and_options(
        text,
        functions,
        CompileOptions {
            drop_tokens_after_plan: drop_tokens,
        },
    )
    .map(Some)
    .map_err(|e| match e {
        CondExprError::Complexity(_) => SpeedleError::wrap(
            e,
            ErrorCode::EvalEngineError,
            "policy condition exceeds evaluation limits",
        ),
        other => other.into(),
    })
}

// A syntax error belongs to the matching policy only. A previously unknown
// function can become resolvable on a later function-add event.
pub(crate) enum Condition {
    Always,
    Invalid(String),
    Local(Box<EvaluableExpression>),
    #[cfg(feature = "http-funcs")]
    Http(Arc<EvaluableExpression>),
}
fn evaluate(plan: &EvaluableExpression, attrs: &dyn speedle_condexpr::Parameters) -> Result<bool> {
    match plan.eval(attrs) {
        Ok(Value::Bool(true)) => Ok(true),
        Err(e) if e.is_custom_function_error() => Err(e.into()),
        Err(e) => {
            tracing::debug!(error=%e,"condition failed");
            Ok(false)
        }
        _ => Ok(false),
    }
}
impl Condition {
    pub async fn matches(&self, attrs: &RequestAttributes<'_>) -> Result<bool> {
        match self {
            Self::Always => Ok(true),
            Self::Invalid(msg) => Err(SpeedleError::new(ErrorCode::EvalEngineError, msg)),
            Self::Local(expr) => evaluate(expr, attrs),
            #[cfg(feature = "http-funcs")]
            Self::Http(expr) => {
                // Expression callbacks are synchronous. Keep the runtime worker
                // free to drive I/O, even on a single-thread Tokio runtime.
                let handle = tokio::runtime::Handle::try_current().map_err(|_| {
                    crate::custom_function_error::failure("HTTP functions require a Tokio runtime")
                })?;
                let plan = expr.clone();
                let attrs = attrs.owned();
                handle
                    .spawn_blocking(move || evaluate(&plan, &attrs))
                    .await
                    .map_err(|_| crate::recovery::panic_error())?
            }
        }
    }
}

pub struct RuntimeService {
    pub service: Service,
    pub policies_cache: PolicyCacheData,
    pub role_policies_cache: RolePolicyCacheData,
    pub(crate) conditions: Vec<Condition>,
    pub(crate) role_conditions: Vec<Condition>,
    pub(crate) has_conditions: bool,
}

#[derive(Clone)]
pub struct RuntimePolicyStore {
    pub runtime_services: HashMap<String, Arc<RuntimeService>>,
    pub functions: HashMap<String, Function>,
    pub function_result_cache: Arc<FuncResultCache>,
    registry: Functions,
}
impl RuntimePolicyStore {
    pub fn new(store: PolicyStore, options: &EvaluatorOptions) -> Result<Self> {
        let cache = Arc::new(FuncResultCache::new(options.clock.clone()));
        let mut registry = builtin_functions();
        let mut functions = HashMap::new();
        for f in store.functions {
            registry.insert(f.name.clone(), callback(f.clone(), cache.clone(), options));
            functions.insert(f.name.clone(), f);
        }
        let mut snapshot = Self {
            runtime_services: HashMap::new(),
            functions,
            function_result_cache: cache,
            registry,
        };
        for s in store.services {
            snapshot.put_service(s, options)?;
        }
        Ok(snapshot)
    }
    fn plan(&self, text: &str, options: &EvaluatorOptions) -> Result<Condition> {
        if text.is_empty() {
            return Ok(Condition::Always);
        }
        let compiled = compile_condition(text, &self.registry, false);
        // Classify callbacks before dropping token metadata. This also
        // covers escaped names that a scan of the raw input would miss.
        let external = options.host_function_caller.is_none()
            && !self.functions.is_empty()
            && match &compiled {
                Ok(Some(expr)) => expr.tokens().windows(2).any(|pair| {
                    use speedle_condexpr::TokenKind::{Accessor, Clause, Function};
                    matches!(pair[0].kind, Accessor | Function)
                        && pair[1].kind == Clause
                        && pair[0]
                            .value
                            .as_str()
                            .is_some_and(|name| self.functions.contains_key(name))
                }),
                _ => speedle_condexpr::condition::called_names(text)
                    .iter()
                    .any(|n| self.functions.contains_key(n)),
            };
        #[cfg(not(feature = "http-funcs"))]
        if external {
            return Err(SpeedleError::new(
                ErrorCode::EvalEngineError,
                "custom_function_unsupported: no host caller installed",
            ));
        }
        match compiled {
            Ok(None) => Ok(Condition::Always),
            Ok(Some(mut plan)) => {
                if options.drop_condition_tokens {
                    plan.drop_tokens();
                }
                #[cfg(feature = "http-funcs")]
                if external {
                    return Ok(Condition::Http(Arc::new(plan)));
                }
                Ok(Condition::Local(Box::new(plan)))
            }
            Err(e) => Ok(Condition::Invalid(e.message().into())),
        }
    }
    fn put_service(&mut self, service: Service, options: &EvaluatorOptions) -> Result<()> {
        let conditions = service
            .policies
            .iter()
            .map(|p| self.plan(&p.condition, options))
            .collect::<Result<Vec<_>>>()?;
        let role_conditions = service
            .role_policies
            .iter()
            .map(|p| self.plan(&p.condition, options))
            .collect::<Result<Vec<_>>>()?;
        let has_conditions = conditions
            .iter()
            .chain(&role_conditions)
            .any(|c| !matches!(c, Condition::Always));
        let policies_cache = PolicyCacheData::new(&service.policies);
        let role_policies_cache = RolePolicyCacheData::new(&service.role_policies);
        self.runtime_services.insert(
            service.name.clone(),
            Arc::new(RuntimeService {
                service,
                policies_cache,
                role_policies_cache,
                conditions,
                role_conditions,
                has_conditions,
            }),
        );
        Ok(())
    }
    pub fn to_policy_store(&self) -> PolicyStore {
        PolicyStore {
            services: self
                .runtime_services
                .values()
                .map(|s| s.service.clone())
                .collect(),
            functions: self.functions.values().cloned().collect(),
        }
    }
    pub(crate) fn apply_store_change(
        &self,
        event: StoreChangeEvent,
        options: &EvaluatorOptions,
    ) -> Result<Self> {
        use EventType as Kind;
        use StoreEventContent as Data;
        let mut next = self.clone();
        let mut changed = HashMap::new();
        let edit = |name: String| self.runtime_services.get(&name).map(|s| (name, s));
        match (event.event_type, event.content) {
            (Kind::ServiceAdd, Data::Service(s)) => next.put_service(*s, options)?,
            (Kind::ServiceDelete, Data::ServiceNames(names)) => {
                for n in names {
                    next.runtime_services.remove(&n);
                }
            }
            (kind @ (Kind::PolicyAdd | Kind::PolicyDelete), Data::Policies(updates)) => {
                for u in updates {
                    if let Some((name, old)) = edit(u.service_name) {
                        let s = changed.entry(name).or_insert_with(|| old.service.clone());
                        s.policies.retain(|p| p.id != u.data.id);
                        if kind == Kind::PolicyAdd {
                            s.policies.push(u.data)
                        }
                    }
                }
            }
            (
                kind @ (Kind::RolePolicyAdd | Kind::RolePolicyDelete),
                Data::RolePolicies(updates),
            ) => {
                for u in updates {
                    if let Some((name, old)) = edit(u.service_name) {
                        let s = changed.entry(name).or_insert_with(|| old.service.clone());
                        s.role_policies.retain(|p| p.id != u.data.id);
                        if kind == Kind::RolePolicyAdd {
                            s.role_policies.push(u.data)
                        }
                    }
                }
            }
            (Kind::FunctionAdd, Data::Function(f)) => {
                next.functions.insert(f.name.clone(), *f);
                return Self::new(next.to_policy_store(), options);
            }
            (Kind::FunctionDelete, Data::FunctionNames(names)) => {
                for n in names {
                    next.functions.remove(&n);
                }
                return Self::new(next.to_policy_store(), options);
            }
            _ => return Err(cache_error("invalid store event content")),
        }
        for service in changed.into_values() {
            next.put_service(service, options)?;
        }
        Ok(next)
    }
    pub(crate) async fn sync_runtime_cache(
        &self,
        data: SyncReloadData,
        store: &dyn PolicyStoreManagerADS,
        options: &EvaluatorOptions,
    ) -> Result<Self> {
        let mut services = HashMap::new();
        let mut policies = HashSet::new();
        let mut roles = HashSet::new();
        for name in data.services {
            let mut service = match self.runtime_services.get(&name) {
                Some(s) => s.service.clone(),
                None => store.get_service(&name).await?,
            };
            let id = |s: &str| {
                s.parse::<i64>()
                    .map_err(|_| cache_error(format!("unable to convert policy ID {s:?}")))
            };
            for p in &service.policies {
                policies.insert((name.clone(), id(&p.id)?));
            }
            for p in &service.role_policies {
                roles.insert((name.clone(), id(&p.id)?));
            }
            service
                .policies
                .retain(|p| id(&p.id).is_ok_and(|k| data.policies.get(&k) == Some(&name)));
            service
                .role_policies
                .retain(|p| id(&p.id).is_ok_and(|k| data.role_policies.get(&k) == Some(&name)));
            services.insert(name, service);
        }
        for (id, name) in data.policies {
            if !policies.contains(&(name.clone(), id)) {
                let s = services
                    .get_mut(&name)
                    .ok_or_else(|| cache_error("unknown service"))?;
                s.policies
                    .push(store.get_policy(&name, &id.to_string()).await?);
            }
        }
        for (id, name) in data.role_policies {
            if !roles.contains(&(name.clone(), id)) {
                let s = services
                    .get_mut(&name)
                    .ok_or_else(|| cache_error("unknown service"))?;
                s.role_policies
                    .push(store.get_role_policy(&name, &id.to_string()).await?);
            }
        }
        let mut functions = Vec::new();
        for name in data.functions {
            functions.push(match self.functions.get(&name) {
                Some(f) => f.clone(),
                None => store.get_function(&name).await?,
            });
        }
        Self::new(
            PolicyStore {
                services: services.into_values().collect(),
                functions,
            },
            options,
        )
    }
}
pub(crate) fn cache_error(msg: impl Into<String>) -> SpeedleError {
    SpeedleError::new(ErrorCode::EvalCacheError, msg)
}
