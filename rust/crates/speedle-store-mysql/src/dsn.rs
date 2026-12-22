//! Parse connection strings without interpolating Go credentials into a URL.
use crate::error::config;
use speedle_api::{Result, SpeedleError};
use speedle_runtime::flags::parse_grace_period;
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlSslMode},
    ConnectOptions,
};
use std::time::Duration;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

fn invalid() -> SpeedleError {
    config("invalid MySQLDSN; an existing database is required")
}

pub(super) fn boolean(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "True" | "TRUE" => Some(true),
        "0" | "f" | "F" | "false" | "False" | "FALSE" => Some(false),
        _ => None,
    }
}

pub(super) struct Connection {
    pub options: MySqlConnectOptions,
    pub connect_timeout: Option<Duration>,
    pub io_timeout: Option<Duration>,
    pub binary_collation: bool,
}

pub(super) fn parse(dsn: &str) -> Result<Connection> {
    let (mut options, params) = if dsn.starts_with("mysql://") {
        let (base, params) = dsn.split_once('?').unwrap_or((dsn, ""));
        let url = Url::parse(base).map_err(|_| invalid())?;
        let parsed = url_options(&url);
        // Url owns another copy of the percent-encoded credentials.
        String::from(url).zeroize();
        let options = parsed?;
        (options, params)
    } else {
        go_options(dsn)?
    };

    let mut binary_collation = false;
    let mut connect_timeout = None;
    let mut io_timeout = None;
    for (key, value) in url::form_urlencoded::parse(params.as_bytes()) {
        let v = value.as_ref();
        match key.as_ref() {
            "tls" => {
                options = options.ssl_mode(match v {
                    "skip-verify" => MySqlSslMode::Required,
                    "preferred" => MySqlSslMode::Preferred,
                    _ if boolean(v).ok_or_else(invalid)? => MySqlSslMode::VerifyIdentity,
                    _ => MySqlSslMode::Disabled,
                });
            }
            "sslmode" | "ssl-mode" => options = options.ssl_mode(v.parse().map_err(|_| invalid())?),
            "sslca" | "ssl-ca" => options = options.ssl_ca(v),
            "sslcert" | "ssl-cert" => options = options.ssl_client_cert(v),
            "sslkey" | "ssl-key" => options = options.ssl_client_key(v),
            "socket" => options = options.socket(v),
            "charset" => {
                let charset = v.split(',').find(|s| !s.is_empty()).ok_or_else(invalid)?;
                options = options.charset(charset);
            }
            "collation" => {
                // This MySQL 8 collation has ID 309. The handshake has only
                // one byte for the ID, so select it after connecting.
                binary_collation = v.eq_ignore_ascii_case("utf8mb4_0900_bin");
                if !binary_collation {
                    options = options.collation(v);
                }
            }
            "parseTime"
            | "multiStatements"
            | "interpolateParams"
            | "clientFoundRows"
            | "allowNativePasswords"
            | "allowCleartextPasswords"
            | "rejectReadOnly"
            | "checkConnLiveness" => {
                // The store has no temporal fields and always binds parameters.
                boolean(v).ok_or_else(invalid)?;
            }
            "timeout" | "readTimeout" | "writeTimeout" => {
                if v.is_empty() {
                    return Err(invalid());
                }
                let d = parse_grace_period(v).map_err(|_| invalid())?;
                if !d.is_zero() {
                    if key == "timeout" {
                        connect_timeout = Some(d);
                    } else {
                        // SQLx exposes no separate read/write socket deadlines.
                        io_timeout = Some(d.min(io_timeout.unwrap_or(d)));
                    }
                }
            }
            // Do not forward arbitrary DSN values as session SQL.
            _ => {}
        }
    }
    Ok(Connection {
        options: options.disable_statement_logging(),
        connect_timeout,
        io_timeout,
        binary_collation,
    })
}

fn url_options(url: &Url) -> Result<MySqlConnectOptions> {
    if url.fragment().is_some() || url.path().trim_start_matches('/').is_empty() {
        return Err(invalid());
    }
    let mut options = MySqlConnectOptions::from_url(url).map_err(|_| invalid())?;
    if let Some(url::Host::Ipv6(addr)) = url.host() {
        options = options.host(&addr.to_string());
    }
    Ok(options)
}

fn go_options(dsn: &str) -> Result<(MySqlConnectOptions, &str)> {
    // Go passwords may contain ':', '/', '?', '@', and literal percent escapes.
    let (prefix, tail) = dsn.rsplit_once('/').ok_or_else(invalid)?;
    let (database, params) = tail.split_once('?').unwrap_or((tail, ""));
    if database.is_empty() {
        return Err(invalid());
    }
    let mut options = MySqlConnectOptions::new()
        .host("127.0.0.1")
        .username("")
        .ssl_mode(MySqlSslMode::Disabled)
        .database(&unescape_path(database)?);
    let network = if let Some((credentials, network)) = prefix.rsplit_once('@') {
        let (user, password) = credentials.split_once(':').unwrap_or((credentials, ""));
        options = options.username(user);
        if !password.is_empty() {
            let password = Zeroizing::new(password.to_owned());
            options = options.password(&password);
        }
        network
    } else {
        prefix
    };
    let (protocol, address) = match network.split_once('(') {
        Some((kind, addr)) => (kind, addr.strip_suffix(')').ok_or_else(invalid)?),
        None => (network, ""),
    };
    match protocol {
        "unix" => {
            options = options.socket(if address.is_empty() {
                "/tmp/mysql.sock"
            } else {
                address
            })
        }
        "" | "tcp" | "tcp4" | "tcp6" => {
            if !address.is_empty() {
                let (host, port) = if let Some(ip) = address.strip_prefix('[') {
                    let (ip, suffix) = ip.split_once(']').ok_or_else(invalid)?;
                    ip.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
                    (
                        ip,
                        if suffix.is_empty() {
                            "3306"
                        } else {
                            suffix.strip_prefix(':').ok_or_else(invalid)?
                        },
                    )
                } else {
                    address.split_once(':').unwrap_or((address, "3306"))
                };
                if host.contains(['(', ')', '/', '?', '@']) || host.chars().any(char::is_whitespace)
                {
                    return Err(invalid());
                }
                options = options
                    .host(if host.is_empty() { "127.0.0.1" } else { host })
                    .port(port.parse().map_err(|_| invalid())?);
            }
        }
        _ => return Err(invalid()),
    }
    Ok((options, params))
}

// Go uses PathUnescape for DBName, so '+' must remain a literal plus.
fn unescape_path(path: &str) -> Result<String> {
    let mut bytes = path.bytes();
    let mut out = Vec::with_capacity(path.len());
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or_else(invalid)
            };
            out.push((digit()? * 16 + digit()?) as u8);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|_| invalid())
}
