use crate::{config_error, store_builder::params};
use serde_json::Value;
use speedle_api::Result;
use std::collections::BTreeMap;

pub const DEFAULT_ENDPOINT: &str = "localhost:2379";
pub const DEFAULT_KEY_PREFIX: &str = "/speedle_ps/";

#[derive(Clone)]
pub struct EtcdConfig {
    pub endpoint: String,
    pub key_prefix: String,
    pub is_embedded: bool,
    pub embedded_data_dir: String,
    pub tls_cert_file: String,
    pub tls_key_file: String,
    pub tls_trusted_ca_file: String,
    pub tls_allowed_cn: String,
    pub tls_server_name: String,
    pub tls_crl_file: String,
    pub tls_insecure_skip_verify: bool,
}

impl Default for EtcdConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_ENDPOINT.into(),
            key_prefix: DEFAULT_KEY_PREFIX.into(),
            is_embedded: false,
            embedded_data_dir: String::new(),
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            tls_trusted_ca_file: String::new(),
            tls_allowed_cn: String::new(),
            tls_server_name: String::new(),
            tls_crl_file: String::new(),
            tls_insecure_skip_verify: false,
        }
    }
}

impl EtcdConfig {
    pub fn from_props(props: &BTreeMap<String, Value>) -> Result<Self> {
        let mut cfg = Self::default();
        for p in params() {
            let alias = p
                .flag
                .replace("-tls-", "-")
                .replace("embeddedDataDir", "embedded-datadir");
            let Some(value) = props
                .get(p.key)
                .or_else(|| props.get(p.flag))
                .or_else(|| props.get(&alias))
            else {
                continue;
            };
            let error = || config_error(format!("invalid value for {}", p.key));
            let boolean = || match value {
                Value::Bool(b) => Ok(*b),
                Value::String(s) => match s.as_str() {
                    "true" | "True" | "TRUE" | "t" | "T" | "1" => Ok(true),
                    "false" | "False" | "FALSE" | "f" | "F" | "0" => Ok(false),
                    _ => Err(error()),
                },
                _ => Err(error()),
            };
            let string = || value.as_str().map(str::to_owned).ok_or_else(error);
            match p.key {
                "IsEmbeddedEtcd" => cfg.is_embedded = boolean()?,
                "EmbeddedEtcdDataDir" => cfg.embedded_data_dir = string()?,
                "EtcdEndpoint" => cfg.endpoint = string()?,
                "EtcdKeyPrefix" => cfg.key_prefix = string()?,
                "EtcdTLSCertFile" => cfg.tls_cert_file = string()?,
                "EtcdTLSKeyFile" => cfg.tls_key_file = string()?,
                "EtcdTLSTrustedCAFile" => cfg.tls_trusted_ca_file = string()?,
                "EtcdTLSAllowedCN" => cfg.tls_allowed_cn = string()?,
                "EtcdTLSServerName" => cfg.tls_server_name = string()?,
                "EtcdTLSCRLFile" => cfg.tls_crl_file = string()?,
                "EtcdTLSInsecureSkipVerify" => cfg.tls_insecure_skip_verify = boolean()?,
                _ => return Err(error()),
            }
        }
        Ok(cfg)
    }

    pub(crate) fn endpoints(&self) -> Result<(Vec<String>, bool)> {
        let mut tls = self.tls_insecure_skip_verify
            || [
                &self.tls_cert_file,
                &self.tls_key_file,
                &self.tls_trusted_ca_file,
                &self.tls_server_name,
                &self.tls_allowed_cn,
                &self.tls_crl_file,
            ]
            .iter()
            .any(|s| !s.is_empty());
        let mut plain = false;
        let mut endpoints = vec![];
        for addr in self.endpoint.split(',').map(str::trim) {
            tls |= addr.starts_with("https://");
            plain |= addr.starts_with("http://");
            let addr = addr
                .strip_prefix("http://")
                .or_else(|| addr.strip_prefix("https://"))
                .unwrap_or(addr)
                .trim_end_matches('/');
            if addr.is_empty()
                || addr.contains(['/', '?', '#', '@'])
                || addr.contains(char::is_whitespace)
            {
                return Err(config_error("invalid etcd endpoint"));
            }
            let (host, port) = if addr.ends_with(']') || !addr.contains(':') {
                (addr, 2379)
            } else {
                let (name, port) = addr
                    .rsplit_once(':')
                    .ok_or_else(|| config_error("invalid endpoint"))?;
                (
                    name,
                    port.parse::<u16>()
                        .map_err(|_| config_error("invalid etcd port"))?,
                )
            };
            if host.is_empty() || port == 0 || (host.contains(':') && !host.starts_with('[')) {
                return Err(config_error("invalid etcd host or port"));
            }
            endpoints.push(format!("{host}:{port}"));
        }
        if tls && plain {
            return Err(config_error(
                "cannot combine plaintext etcd endpoints and TLS",
            ));
        }
        Ok((endpoints, tls))
    }
}
