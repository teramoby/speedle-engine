//! JSON configuration. Missing sections remain absent until flag resolution.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use speedle_api::{ErrorCode, Result, SpeedleError};
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    pub store_config: Option<StoreConfig>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub enable_watch: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub store_failure_grace_period: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asserter_webhook_config: Option<AsserterConfig>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub funcsvc_endpoint: FuncSvcConfig,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub drop_condition_tokens: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_config: Option<ServerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_config: Option<LogConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_log_config: Option<AuditConfig>,
}

pub type AuditConfig = LogConfig;
/// The function service has just one setting, the JSON string `funcsvcEndpoint`.
pub type FuncSvcConfig = String;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct StoreConfig {
    pub store_type: String,
    #[serde(deserialize_with = "null_default")]
    pub store_props: BTreeMap<String, Value>,
}

// Store properties can contain credentials, including DSNs.
impl std::fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreConfig")
            .field("store_type", &self.store_type)
            .field("keys", &self.store_props.keys())
            .finish()
    }
}

pub(crate) fn null_default<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    d: D,
) -> std::result::Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ServerConfig {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub insecure: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub enable_authz: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cert_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_cert_path: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub force_client_cert: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AsserterConfig {
    pub endpoint: String,
    pub ca_cert: String,
    pub client_cert: String,
    pub client_key: String,
    pub http_timeout: i64,
    /// Explicit opt-in for private test endpoints. Never implied by server --insecure.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub insecure_skip_verify: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LogConfig {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub level: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub formatter: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub set_report_caller: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation_config: Option<RotationConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RotationConfig {
    #[serde(alias = "Filename")]
    pub filename: String,
    /// MiB, zero selects the 100 MiB default.
    #[serde(alias = "MaxSize", alias = "maxsize")]
    pub max_size: u64,
    #[serde(alias = "MaxBackups", alias = "maxbackups")]
    pub max_backups: usize,
    /// Days, zero disables expiry.
    #[serde(alias = "MaxAge", alias = "maxage")]
    pub max_age: u32,
    #[serde(rename = "LocalTime", alias = "localTime", alias = "localtime")]
    pub local_time: bool,
    #[serde(alias = "Compress")]
    pub compress: bool,
}

pub fn parse_config_json(input: impl AsRef<[u8]>) -> Result<Config> {
    serde_json::from_slice(input.as_ref()).map_err(|e| {
        SpeedleError::wrap(e, ErrorCode::ConfigError, "failed to decode configuration")
    })
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let data = fs::read(path).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::ConfigError,
            format!("failed to read configuration {}", path.display()),
        )
    })?;
    serde_json::from_slice(&data).map_err(|e| {
        SpeedleError::wrap(
            e,
            ErrorCode::ConfigError,
            format!("failed to decode configuration {}", path.display()),
        )
    })
}

pub fn load_config_from_file(path: impl AsRef<Path>) -> Result<Config> {
    load(path.as_ref())
}
pub fn load_store_config_from_file(path: impl AsRef<Path>) -> Result<StoreConfig> {
    load(path.as_ref())
}
