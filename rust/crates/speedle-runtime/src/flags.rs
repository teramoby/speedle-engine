//! Server flag resolution. Pass argv including the executable name.
pub use crate::store_registry::*;
pub use crate::tls::{build_client_config, build_server_config};
use crate::{cfg::*, config_error};
use clap::{Arg, ArgMatches, Command};
use serde_json::Value;
use speedle_api::Result;
use std::{ffi::OsString, time::Duration};

pub const DEFAULT_PMS_ENDPOINT: &str = "0.0.0.0:6733";
pub const DEFAULT_ADS_ENDPOINT: &str = "0.0.0.0:6734";
pub const DEFAULT_PMS_CONNECT_ENDPOINT: &str = "http://127.0.0.1:6733/policy-mgmt/v1/";

pub fn flag_to_env(name: &str) -> String {
    format!("SPDL_{}", name.replace('-', "_").to_ascii_uppercase())
}

pub(crate) fn boolean(name: &str, value: &str) -> Result<bool> {
    match value {
        "true" | "True" | "TRUE" | "1" | "t" | "T" => Ok(true),
        "false" | "False" | "FALSE" | "0" | "f" | "F" => Ok(false),
        _ => Err(config_error(format!(
            "{name} must be a boolean, got {value:?}"
        ))),
    }
}

/// Parse Go duration components in integer nanoseconds, including fractional units.
pub fn parse_grace_period(input: &str) -> Result<Duration> {
    let invalid =
        || config_error("store-failure-grace-period must be a finite nonnegative duration");
    let mut rest = input.strip_prefix('+').unwrap_or(input);
    if rest == "0" || input.is_empty() {
        return Ok(Duration::ZERO);
    }
    if rest.is_empty() {
        return Err(invalid());
    }
    let mut total = 0u64;
    while !rest.is_empty() {
        let before = rest;
        rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        let whole = &before[..before.len() - rest.len()];
        let mut fraction = "";
        if let Some(tail) = rest.strip_prefix('.') {
            rest = tail.trim_start_matches(|c: char| c.is_ascii_digit());
            fraction = &tail[..tail.len() - rest.len()];
        }
        if whole.is_empty() && fraction.is_empty() {
            return Err(invalid());
        }
        let (unit, scale) = [
            ("ns", 1u64),
            ("us", 1000),
            ("µs", 1000),
            ("μs", 1000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ]
        .into_iter()
        .find(|(u, _)| rest.starts_with(u))
        .ok_or_else(invalid)?;
        rest = &rest[unit.len()..];
        let n = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().map_err(|_| invalid())?
        };
        // Long multiplication from the least significant digit discards sub-ns residue.
        let nanos = fraction
            .bytes()
            .rev()
            .fold(0u64, |carry, d| (carry + u64::from(d - b'0') * scale) / 10);
        total = n
            .checked_mul(scale)
            .and_then(|v| v.checked_add(nanos))
            .and_then(|v| total.checked_add(v))
            .filter(|&v| v <= i64::MAX as u64)
            .ok_or_else(invalid)?;
    }
    Ok(Duration::from_nanos(total))
}

#[derive(Clone, Debug)]
pub struct Parameters {
    pub config: Config,
    pub config_file: String,
    pub grpc_endpoint: String,
}

const COMMON: &[&str] = &[
    "config-file",
    "endpoint",
    "grpc-endpoint",
    "insecure",
    "enable-authz",
    "key",
    "cert",
    "client-cert",
    "force-client-cert",
    "store-type",
    "enable-watch",
    "store-failure-grace-period",
    "drop-condition-tokens",
    "asserter-endpoint",
    "asserter-client-key",
    "asserter-client-cert",
    "asserter-ca-cert",
    "asserter-client-timeout",
    "asserter-insecure-skip-verify",
];
const LOG_KEYS: &[&str] = &[
    "level",
    "formatter",
    "reportcaller",
    "filename",
    "maxsize",
    "maxage",
    "maxbackups",
    "localtime",
    "compress",
];

pub fn command(params: &[StoreParam]) -> Result<Command> {
    let mut cmd=Command::new("speedle").version(env!("CARGO_PKG_VERSION"))
        .args_override_self(true)
        .after_help("Precedence: command line, SPDL_<FLAG> environment, --config-file, defaults. Replace hyphens with underscores and uppercase the flag name.");
    for &name in COMMON {
        let mut arg = Arg::new(name).long(name);
        if let Some(short) = match name {
            "config-file" => Some('k'),
            "client-cert" => Some('c'),
            "force-client-cert" => Some('f'),
            _ => None,
        } {
            arg = arg.short(short);
        }
        if matches!(
            name,
            "insecure"
                | "force-client-cert"
                | "enable-watch"
                | "enable-authz"
                | "drop-condition-tokens"
                | "asserter-insecure-skip-verify"
        ) {
            arg = arg.num_args(0..=1).default_missing_value("true");
        }
        cmd = cmd.arg(arg);
    }
    for prefix in ["log", "auditlog"] {
        for key in LOG_KEYS {
            let name = format!("{prefix}-{key}");
            let mut arg = Arg::new(name.clone()).long(name);
            if matches!(*key, "reportcaller" | "localtime" | "compress") {
                arg = arg.num_args(0..=1).default_missing_value("true");
            }
            cmd = cmd.arg(arg);
        }
    }
    for p in params {
        if p.flag.is_empty()
            || matches!(p.flag, "help" | "version")
            || cmd.get_arguments().any(|a| a.get_long() == Some(p.flag))
        {
            return Err(config_error(format!(
                "invalid or duplicate store flag {:?}",
                p.flag
            )));
        }
        let mut arg = Arg::new(p.flag).long(p.flag).help(p.key);
        if p.boolean {
            arg = arg.num_args(0..=1).default_missing_value("true");
        }
        cmd = cmd.arg(arg);
    }
    Ok(cmd)
}

struct Values<F> {
    args: ArgMatches,
    env: F,
}
impl<F: Fn(&str) -> Option<String>> Values<F> {
    fn get(&self, name: &str) -> Option<String> {
        self.args
            .get_one::<String>(name)
            .cloned()
            .or_else(|| (self.env)(&flag_to_env(name)).filter(|s| !s.is_empty()))
    }
    fn string(&self, name: &str, file: &str, default: &str) -> String {
        self.get(name).unwrap_or_else(|| {
            if file.is_empty() {
                default.to_owned()
            } else {
                file.to_owned()
            }
        })
    }
    fn bool(&self, name: &str, file: bool) -> Result<bool> {
        self.get(name).map_or(Ok(file), |s| boolean(name, &s))
    }
    fn number<T: std::str::FromStr>(&self, name: &str, file: T) -> Result<T> {
        self.get(name).map_or(Ok(file), |s| {
            s.parse()
                .map_err(|_| config_error(format!("invalid integer for {name}")))
        })
    }
    fn log(&self, prefix: &str, file: Option<LogConfig>) -> Result<LogConfig> {
        let audit = prefix == "auditlog";
        let key = |k: &str| format!("{prefix}-{k}");
        let log = file.unwrap_or_default();
        let r = log.rotation_config.unwrap_or_else(|| RotationConfig {
            max_size: if audit { 10 } else { 0 },
            max_backups: if audit { 5 } else { 0 },
            ..Default::default()
        });
        let filename = self.string(&key("filename"), &r.filename, "");
        Ok(LogConfig {
            level: self.string(&key("level"), &log.level, if audit { "info" } else { "" }),
            formatter: self.string(
                &key("formatter"),
                &log.formatter,
                if audit { "json" } else { "" },
            ),
            set_report_caller: self.bool(&key("reportcaller"), log.set_report_caller)?,
            rotation_config: if filename.is_empty() {
                None
            } else {
                Some(RotationConfig {
                    filename,
                    max_size: self.number(&key("maxsize"), r.max_size)?,
                    max_age: self.number(&key("maxage"), r.max_age)?,
                    max_backups: self.number(&key("maxbackups"), r.max_backups)?,
                    local_time: self.bool(&key("localtime"), r.local_time)?,
                    compress: self.bool(&key("compress"), r.compress)?,
                })
            },
        })
    }
    fn store(&self, mut store: StoreConfig, params: &[StoreParam]) -> Result<StoreConfig> {
        store.store_type = self.string("store-type", &store.store_type, "file");
        for p in params {
            let value = match self.get(p.flag) {
                Some(s) => s,
                None => match store.store_props.get(p.key) {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Bool(b)) => b.to_string(),
                    Some(Value::Array(a)) if !p.boolean => a
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(|| config_error(format!("expected strings for {}", p.key)))?
                        .join(","),
                    None | Some(Value::Null) => p.default.into(),
                    _ => return Err(config_error(format!("unsupported value for {}", p.key))),
                },
            };
            let value = if p.boolean {
                boolean(p.flag, &value)?.to_string()
            } else {
                value
            };
            store.store_props.insert(p.key.into(), Value::String(value));
        }
        Ok(store)
    }
}

/// Resolve with the process environment and all built-in store flags.
/// Server credentials are validated separately by `Parameters::validate_flags`.
pub fn parse_flags<I, T>(argv: I, default_endpoint: &str) -> Result<Parameters>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    parse_flags_with_env(argv, default_endpoint, STORE_PARAMS, |name| {
        std::env::var(name).ok()
    })
}

pub fn parse_flags_with_env<I, T, F>(
    argv: I,
    default_endpoint: &str,
    params: &[StoreParam],
    env: F,
) -> Result<Parameters>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    F: Fn(&str) -> Option<String>,
{
    let args = command(params)?
        .try_get_matches_from(argv)
        .map_err(|e| speedle_api::SpeedleError::by_error(speedle_api::ErrorCode::ConfigError, e))?;
    let v = Values { args, env };
    let config_file = v.get("config-file").unwrap_or_default();
    // Go uses the zero value of enableWatch whenever a file is supplied.
    let mut config = if config_file.is_empty() {
        Config {
            enable_watch: true,
            ..Default::default()
        }
    } else {
        load_config_from_file(&config_file)?
    };
    let s = config.server_config.take().unwrap_or_default();
    let server = ServerConfig {
        endpoint: v.string("endpoint", &s.endpoint, default_endpoint),
        insecure: v.string("insecure", &s.insecure, "false"),
        enable_authz: v.string("enable-authz", &s.enable_authz, "false"),
        key_path: v.string("key", &s.key_path, ""),
        cert_path: v.string("cert", &s.cert_path, ""),
        client_cert_path: v.string("client-cert", &s.client_cert_path, ""),
        force_client_cert: v.bool("force-client-cert", s.force_client_cert)?,
    };
    server.is_insecure()?;
    boolean("enable-authz", &server.enable_authz)?;
    config.server_config = Some(server);
    config.store_config = Some(v.store(config.store_config.take().unwrap_or_default(), params)?);
    config.enable_watch = v.bool("enable-watch", config.enable_watch)?;
    config.drop_condition_tokens = v.bool("drop-condition-tokens", config.drop_condition_tokens)?;
    config.store_failure_grace_period = v.string(
        "store-failure-grace-period",
        &config.store_failure_grace_period,
        "0s",
    );
    parse_grace_period(&config.store_failure_grace_period)?;
    config.log_config = Some(v.log("log", config.log_config.take())?);
    config.audit_log_config = Some(v.log("auditlog", config.audit_log_config.take())?);
    let a = config
        .asserter_webhook_config
        .take()
        .unwrap_or_else(|| AsserterConfig {
            http_timeout: 5,
            ..Default::default()
        });
    let endpoint = v.string("asserter-endpoint", &a.endpoint, "");
    if !endpoint.is_empty() {
        config.asserter_webhook_config = Some(AsserterConfig {
            endpoint,
            ca_cert: v.string("asserter-ca-cert", &a.ca_cert, ""),
            client_cert: v.string("asserter-client-cert", &a.client_cert, ""),
            client_key: v.string("asserter-client-key", &a.client_key, ""),
            http_timeout: v.number("asserter-client-timeout", a.http_timeout)?,
            insecure_skip_verify: v
                .bool("asserter-insecure-skip-verify", a.insecure_skip_verify)?,
        });
    }
    Ok(Parameters {
        config,
        config_file,
        grpc_endpoint: v.get("grpc-endpoint").unwrap_or_default(),
    })
}

impl ServerConfig {
    pub fn is_insecure(&self) -> Result<bool> {
        if self.insecure.is_empty() {
            Ok(false)
        } else {
            boolean("insecure", &self.insecure)
        }
    }
    pub fn validate(&self) -> Result<()> {
        if !self.enable_authz.is_empty() {
            boolean("enable-authz", &self.enable_authz)?;
        }
        if !self.is_insecure()? {
            if self.cert_path.is_empty() || self.key_path.is_empty() {
                return Err(config_error("In secure mode, key, cert should be passed."));
            }
            if self.force_client_cert && self.client_cert_path.is_empty() {
                return Err(config_error("force-client-cert requires client-cert"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub endpoint: String,
    pub tls: Option<std::sync::Arc<rustls::ServerConfig>>,
    pub read_header_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_header_bytes: usize,
    pub allowed_origins: &'static [&'static str],
    pub allowed_headers: &'static [&'static str],
    pub allowed_methods: &'static [&'static str],
}

impl Parameters {
    fn server(&self) -> Result<&ServerConfig> {
        self.config
            .server_config
            .as_ref()
            .ok_or_else(|| config_error("missing server configuration"))
    }
    pub fn validate_flags(&self) -> Result<()> {
        self.server()?.validate()
    }
    pub fn http_server_config(&self) -> Result<HttpServerConfig> {
        let s = self.server()?;
        Ok(HttpServerConfig {
            endpoint: s.endpoint.clone(),
            tls: build_server_config(s)?.map(std::sync::Arc::new),
            read_header_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(120),
            max_header_bytes: 1 << 20,
            allowed_origins: &["*"],
            allowed_headers: &["X-Requested-With", "Content-Type"],
            allowed_methods: &["GET", "HEAD", "POST", "DELETE", "OPTIONS"],
        })
    }
}

impl Config {
    pub fn evaluator_options(&self) -> Result<speedle_eval::EvaluatorOptions> {
        let mut opts = speedle_eval::EvaluatorOptions {
            enable_watch: self.enable_watch,
            drop_condition_tokens: self.drop_condition_tokens,
            funcsvc_endpoint: self.funcsvc_endpoint.clone(),
            store_failure_grace_period: parse_grace_period(&self.store_failure_grace_period)?,
            ..Default::default()
        };
        if let Some(a) = self
            .asserter_webhook_config
            .as_ref()
            .filter(|a| !a.endpoint.is_empty())
        {
            opts.token_asserter = Some(std::sync::Arc::new(
                crate::assertion::WebHookAsserter::new(a)?,
            ));
        }
        Ok(opts)
    }
}
