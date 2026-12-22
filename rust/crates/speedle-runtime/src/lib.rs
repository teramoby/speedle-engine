//! Shared Speedle server configuration, transports and runtime services.
//!
//! Resolve the server configuration before constructing listeners. Applications
//! can use [flags::parse_flags] with `std::env::args_os()` and the process
//! environment, or supply their own environment lookup.
//!
//! ```
//! use speedle_runtime::flags::{parse_flags_with_env, DEFAULT_ADS_ENDPOINT, STORE_PARAMS};
//!
//! let args = ["speedle-ads", "--insecure=true", "--enable-watch=false"];
//! let params = parse_flags_with_env(args, DEFAULT_ADS_ENDPOINT, STORE_PARAMS, |_| None)?;
//! params.validate_flags()?;
//! let server = params.http_server_config()?;
//! let options = params.config.evaluator_options()?;
//! assert!(server.tls.is_none());
//! assert!(!options.enable_watch);
//! # Ok::<(), speedle_api::SpeedleError>(())
//! ```
pub mod assertion;
pub mod cfg;
pub mod flags;
pub mod httputils;
pub mod logging;
pub mod pmsimpl;
pub mod store_registry;
pub mod tls;

fn config_error(message: impl Into<String>) -> speedle_api::SpeedleError {
    speedle_api::SpeedleError::new(speedle_api::ErrorCode::ConfigError, message)
}
