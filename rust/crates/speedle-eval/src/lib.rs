//! Speedle authorization decisions over immutable, indexed policy snapshots.
//! Construct a snapshot with [new_from_policy_store], or attach a live store
//! with [new_with_store_and_options]. Import the ADS traits for async queries.
mod assertion_attributes;
mod basepolicycache;
pub mod custom_function;
pub mod custom_function_error;
#[cfg(feature = "http-funcs")]
pub mod custom_function_http;
pub mod custom_function_types;
mod discover;
pub mod evaluator;
pub mod evaluator_factory;
pub mod evaluator_utils;
pub mod expressioncache;
pub mod policycache;
mod radix;
mod rbac;
mod recovery;
pub mod rolepolicycache;
pub mod runtimeservice;
mod store_health;

pub use custom_function::{FuncResultCache, HostFunctionCaller};
pub use custom_function_error::{is_custom_function_error, CustomFunctionError};
pub use evaluator::{PolicyEvalImpl, TokenAsserter};
pub use evaluator_factory::*;
pub use evaluator_utils::deny_overwrite_combiner;
pub use expressioncache::ExpressionCache;
pub use policycache::PolicyCacheData;
pub use rolepolicycache::RolePolicyCacheData;
pub use runtimeservice::{compile_condition, RuntimePolicyStore, RuntimeService};
pub use speedle_api::ads::{Decision, Diagnose, Discover, PolicyEvaluator};
