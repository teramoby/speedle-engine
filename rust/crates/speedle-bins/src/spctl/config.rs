//! Persistent spctl options and the two home-directory settings files.
use anyhow::{bail, ensure, Context, Result};
use clap::Args;
use speedle_runtime::flags::{parse_grace_period, DEFAULT_PMS_CONNECT_ENDPOINT};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
};

pub const LEGACY_FILE: &str = ".spctlconfig";
pub const CLOUD_FILE: &str = ".speedle";
pub type Settings = BTreeMap<String, String>;

#[derive(Args, Default)]
pub struct GlobalFlags {
    /// Policy management service endpoint
    #[arg(long, global = true)]
    pub pms_endpoint: Option<String>,
    /// API token for bearer authentication (prefer SPCTL_TOKEN)
    #[arg(long, global = true)]
    pub token: Option<String>,
    /// Timeout for running command (default 5s)
    #[arg(long, global = true, value_parser = parse_timeout, allow_negative_numbers = true)]
    pub timeout: Option<i64>,
    /// Client TLS certificate file
    #[arg(long, global = true)]
    pub cert: Option<String>,
    /// Client TLS private key file
    #[arg(long, global = true)]
    pub key: Option<String>,
    /// Trusted CA bundle
    #[arg(long, global = true)]
    pub cacert: Option<String>,
    /// Skip TLS verification (forbidden with a token over HTTPS)
    #[arg(
        long,
        global = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = crate::parse_bool
    )]
    pub skipverify: Option<bool>,
    #[arg(long, global = true, hide = true)]
    pub filestore_loc: Option<String>,
}

#[derive(Clone)]
pub struct Config {
    pub pms_endpoint: String,
    pub token: String,
    /// Signed Go duration in nanoseconds. Nonpositive values disable timeout.
    pub timeout: i64,
    pub cert: String,
    pub key: String,
    pub cacert: String,
    pub skipverify: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pms_endpoint: DEFAULT_PMS_CONNECT_ENDPOINT.into(),
            token: String::new(),
            timeout: 5_000_000_000,
            cert: String::new(),
            key: String::new(),
            cacert: String::new(),
            skipverify: false,
        }
    }
}

pub fn environment_flag_name(key: &str) -> String {
    format!("SPCTL_{}", key.replace('-', "_").to_ascii_uppercase())
}

pub fn parse_timeout(s: &str) -> Result<i64, String> {
    let err = || format!("time: invalid duration {s:?}");
    let unsigned = s.strip_prefix('-').unwrap_or(s);
    if unsigned.is_empty() || unsigned.starts_with('+') && s.starts_with('-') {
        return Err(err());
    }
    let nanos = parse_grace_period(unsigned).map_err(|_| err())?.as_nanos() as i64;
    Ok(if s.starts_with('-') { -nanos } else { nanos })
}

pub fn format_timeout(ns: i64) -> String {
    if ns == 0 {
        return "0s".into();
    }
    let n = ns.unsigned_abs();
    let mut result = if ns < 0 {
        String::from("-")
    } else {
        String::new()
    };
    let (unit, digits) = match n {
        0..1000 => ("ns", 0),
        1000..1_000_000 => ("µs", 3),
        1_000_000..1_000_000_000 => ("ms", 6),
        _ => ("s", 9),
    };
    let scale = 10u64.pow(digits);
    let mut whole = n / scale;
    if digits == 9 && whole >= 60 {
        if whole >= 3600 {
            result.push_str(&format!("{}h", whole / 3600));
        }
        result.push_str(&format!("{}m", whole / 60 % 60));
        whole %= 60;
    }
    result.push_str(&whole.to_string());
    let fraction = n % scale;
    if fraction != 0 {
        let decimal = format!("{fraction:0width$}", width = digits as usize);
        result.push('.');
        result.push_str(decimal.trim_end_matches('0'));
    }
    result.push_str(unit);
    result
}

impl Config {
    /// Apply typed CLI values over the environment, merged files and defaults.
    pub fn resolve(
        flags: GlobalFlags,
        files: &Settings,
        env: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let string = |key: &str, cli: Option<String>| {
            cli.or_else(|| env(&environment_flag_name(key)))
                .or_else(|| files.get(key).cloned())
        };
        let mut cfg = Self::default();
        if let Some(url) = string("pms-endpoint", flags.pms_endpoint) {
            cfg.pms_endpoint = url;
        }
        cfg.token = string("token", flags.token).unwrap_or_default();
        cfg.cert = string("cert", flags.cert).unwrap_or_default();
        cfg.key = string("key", flags.key).unwrap_or_default();
        cfg.cacert = string("cacert", flags.cacert).unwrap_or_default();
        cfg.timeout = typed(
            "timeout",
            flags.timeout,
            files,
            &env,
            parse_timeout,
            cfg.timeout,
        );
        cfg.skipverify = typed(
            "skipverify",
            flags.skipverify,
            files,
            &env,
            crate::parse_bool,
            false,
        );
        cfg
    }

    pub fn list(&self, mut out: impl Write) -> io::Result<()> {
        writeln!(out, "cacert = {}", self.cacert)?;
        writeln!(out, "cert = {}", self.cert)?;
        writeln!(out, "key = {}", self.key)?;
        writeln!(out, "pms-endpoint = {}", self.pms_endpoint)?;
        writeln!(out, "skipverify = {}", self.skipverify)?;
        writeln!(out, "timeout = {}", format_timeout(self.timeout))?;
        writeln!(
            out,
            "token = {}",
            if self.token.is_empty() {
                ""
            } else {
                "********"
            }
        )
    }
}

fn typed<T>(
    key: &str,
    cli: Option<T>,
    files: &Settings,
    env: impl Fn(&str) -> Option<String>,
    parse: fn(&str) -> Result<T, String>,
    default: T,
) -> T {
    let name = environment_flag_name(key);
    let value = env(&name).and_then(|s| {
        parse(&s)
            .map_err(|e| eprintln!("Ignoring invalid {name} setting: {e}"))
            .ok()
    });
    cli.or(value)
        .or_else(|| files.get(key).and_then(|s| parse(s).ok()))
        .unwrap_or(default)
}

pub fn read_config(home: &Path, name: &str) -> io::Result<Settings> {
    let path = home.join(name);
    let mut settings = Settings::new();
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(settings),
        Err(e) => return Err(e),
    };
    for line in BufReader::new(&file).lines() {
        if let Some((key, value)) = line?.split_once('=') {
            settings.insert(key.trim().into(), value.trim().into());
        }
    }
    #[cfg(unix)]
    if name == CLOUD_FILE && settings.get("token").is_some_and(|v| !v.is_empty()) {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!("warning: {} contains an API token and has mode {mode:04o}; restrict it with chmod 0600 {path:?}",path.display());
        }
    }
    Ok(settings)
}

pub fn read_files(home: &Path) -> io::Result<Settings> {
    let mut values = read_config(home, LEGACY_FILE)?;
    values.extend(read_config(home, CLOUD_FILE)?);
    Ok(values)
}

fn write_config(path: &Path, settings: &Settings) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.set_len(0)?;
    let mut out = io::BufWriter::new(&mut file);
    for (k, v) in settings {
        writeln!(out, "{k}={v}")?;
    }
    out.flush()
}

pub fn read_token_from_stdin(input: impl Read) -> Result<String> {
    let mut data = Vec::new();
    input.take(65537).read_to_end(&mut data)?;
    ensure!(data.len() <= 65536, "API token exceeds 65536 bytes");
    let token = std::str::from_utf8(&data)
        .context("invalid API token")?
        .trim();
    ensure!(!token.is_empty(), "API token is empty");
    ensure!(
        !token.contains(['\r', '\n']),
        "API token must be a single line"
    );
    Ok(token.into())
}

pub fn save(home: &Path, args: &[String]) -> Result<()> {
    let mut legacy = read_config(home, LEGACY_FILE)?;
    let mut cloud = read_config(home, CLOUD_FILE)?;
    let mut changed = false;
    let mut entries = args.iter();
    while let (Some(key), Some(value)) = (entries.next(), entries.next()) {
        if key == "token" {
            ensure!(
                !value.contains(['\r', '\n']),
                "API token must be a single line"
            );
            cloud.insert(key.clone(), value.clone());
            legacy.remove(key);
            changed = true;
        } else {
            if key.contains(['\r', '\n', '='])
                || key.trim() == "token"
                || value.contains(['\r', '\n'])
            {
                bail!("invalid configuration entry")
            }
            legacy.insert(key.clone(), value.clone());
            changed |= cloud.remove(key).is_some();
        }
    }
    write_config(&home.join(LEGACY_FILE), &legacy)?;
    if changed {
        write_config(&home.join(CLOUD_FILE), &cloud)?;
    }
    Ok(())
}
