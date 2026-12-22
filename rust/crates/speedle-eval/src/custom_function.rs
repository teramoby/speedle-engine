use crate::{
    custom_function_error::{failure, CustomFunctionError},
    custom_function_types::*,
    Clock, EvaluatorOptions,
};
use parking_lot::Mutex;
use serde_json::Value;
use speedle_api::{ext::CustomerFunctionRequest, pms::Function, Result};
use speedle_condexpr::{ExpressionFunction, Value as Operand};
use std::{collections::HashMap, sync::Arc};

pub const MAX_FUNC_RESULT_CACHE_ENTRIES: usize = 10_000;

/// Synchronous embedder hook. The caller supplies the unwrapped result.
pub trait HostFunctionCaller: Send + Sync {
    fn call(&self, function: &Function, request: &CustomerFunctionRequest) -> Result<Value>;
}
impl<F> HostFunctionCaller for F
where
    F: Fn(&Function, &CustomerFunctionRequest) -> Result<Value> + Send + Sync,
{
    fn call(&self, f: &Function, r: &CustomerFunctionRequest) -> Result<Value> {
        self(f, r)
    }
}

struct Entry {
    value: Value,
    expires: Option<i64>,
}
impl Entry {
    fn valid(&self, now: i64) -> bool {
        self.expires.is_none_or(|until| now <= until)
    }
}
#[derive(Default)]
struct Entries {
    values: HashMap<String, Entry>,
    next_sweep: i64,
}
impl Entries {
    fn clean(&mut self, now: i64) {
        self.values.retain(|_, entry| entry.valid(now));
        self.next_sweep = now.saturating_add(1800);
    }
}
pub struct FuncResultCache {
    entries: Mutex<Entries>,
    clock: Clock,
}
impl Default for FuncResultCache {
    fn default() -> Self {
        Self::new(Arc::new(crate::evaluator_factory::now))
    }
}
impl FuncResultCache {
    pub fn new(clock: Clock) -> Self {
        Self {
            entries: Mutex::default(),
            clock,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.lock().values.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn clean_expired_result(&self) {
        let now = (self.clock)().timestamp();
        self.entries.lock().clean(now);
    }
    pub fn delete_from_cache(&self, name: &str) {
        let prefix = format!("{name}(");
        self.entries
            .lock()
            .values
            .retain(|k, _| !k.starts_with(&prefix));
    }
    pub fn add_to_cache(&self, key: String, f: &Function, value: Value) {
        if !f.result_cachable {
            return;
        }
        let now = (self.clock)().timestamp();
        let expires = (f.result_ttl > 0).then(|| now.saturating_add(f.result_ttl));
        let mut entries = self.entries.lock();
        if now >= entries.next_sweep {
            entries.clean(now)
        }
        if entries.values.len() < MAX_FUNC_RESULT_CACHE_ENTRIES || entries.values.contains_key(&key)
        {
            entries.values.insert(key, Entry { value, expires });
        }
    }
    pub fn read_from_cache(&self, key: &str, f: &Function) -> Option<Value> {
        if !f.result_cachable {
            return None;
        }
        let now = (self.clock)().timestamp();
        let mut entries = self.entries.lock();
        if now >= entries.next_sweep {
            entries.clean(now)
        }
        let entry = entries.values.get(key)?;
        if entry.valid(now) {
            return Some(entry.value.clone());
        }
        entries.values.remove(key);
        None
    }
    fn invoke(
        &self,
        f: &Function,
        args: &[Operand],
        call: impl FnOnce(&CustomerFunctionRequest) -> Result<Value>,
    ) -> Result<Operand> {
        let params = args.iter().map(argument).collect::<Result<Vec<_>>>()?;
        check_custom_function_arguments(f, &params)?;
        let key = get_key(&f.name, &params)?;
        if let Some(value) = self.read_from_cache(&key, f) {
            check_custom_function_result(f, &value)?;
            return Ok(value.into());
        }
        let value = call(&CustomerFunctionRequest { params })?;
        check_custom_function_result(f, &value)?;
        if f.result_cachable && !value.is_null() {
            self.add_to_cache(key, f, value.clone());
        }
        Ok(value.into())
    }
}
pub fn get_key(name: &str, args: &[Value]) -> Result<String> {
    let json = serde_json::to_string(args).map_err(|_| failure("failed to encode parameters"))?;
    Ok(format!("{name}({json})"))
}
// serde_json silently serializes NaN and infinity as null. Reject those
// operands before constructing either a cache key or a wire request.
fn argument(v: &Operand) -> Result<Value> {
    match v {
        Operand::Numeric(x) | Operand::Time(x) if !x.is_finite() => {
            Err(failure("failed to encode non-finite parameter"))
        }
        Operand::Numeric(x) | Operand::Time(x)
            if x.fract() == 0.0 && x.abs() < 9_007_199_254_740_992.0 =>
        {
            Ok((*x as i64).into())
        }
        Operand::Array(a) => a.iter().map(argument).collect(),
        Operand::Object(m) => m
            .iter()
            .map(|(k, v)| Ok((k.clone(), argument(v)?)))
            .collect::<Result<serde_json::Map<_, _>>>()
            .map(Value::Object),
        _ => Ok(v.clone().into()),
    }
}
pub(crate) fn callback(
    f: Function,
    cache: Arc<FuncResultCache>,
    options: &EvaluatorOptions,
) -> ExpressionFunction {
    let host = options.host_function_caller.clone();
    #[cfg(feature = "http-funcs")]
    let endpoint = options.funcsvc_endpoint.clone();
    Arc::new(move |args| {
        let result = cache.invoke(&f, args, |request| {
            if let Some(host) = &host {
                return host.call(&f, request);
            }
            #[cfg(feature = "http-funcs")]
            {
                let handle = tokio::runtime::Handle::try_current()
                    .map_err(|_| failure("HTTP functions require a Tokio runtime"))?;
                handle.block_on(
                    crate::custom_function_http::call_customer_function_via_delegator(
                        &endpoint, &f, request,
                    ),
                )
            }
            #[cfg(not(feature = "http-funcs"))]
            Err(failure("custom_function_unsupported"))
        });
        result.map_err(|source| {
            speedle_api::SpeedleError::from(CustomFunctionError {
                function: f.name.clone(),
                source,
            })
            .into()
        })
    })
}
