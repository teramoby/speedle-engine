use super::{
    client::Client,
    config::{self, Config},
    Cli,
};
use anyhow::{ensure, Result};
use clap::{Args, CommandFactory, Subcommand};
use serde::{Deserialize, Serialize};
use speedle_api::{
    ads::RequestContext,
    pms::{Function, Service, ServiceManager, TYPE_APPLICATION},
};
use speedle_pdl::{parse_policy, parse_role_policy};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};

#[derive(Subcommand)]
pub enum Command {
    /// Create a service, policy, rolepolicy or function
    Create(Create),
    /// Get one or many services, policies, role policies or functions
    Get(Select),
    /// Delete one or many services, policies, role policies or functions
    Delete(Select),
    /// Discover requests or policies for services
    Discover(Discover),
    /// List or set global flags
    Config {
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            action = clap::ArgAction::Set,
            value_parser = crate::parse_bool,
            default_value = "false"
        )]
        list: bool,
        /// Read the API token from standard input
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            action = clap::ArgAction::Set,
            value_parser = crate::parse_bool,
            default_value = "false"
        )]
        stdin: bool,
        #[arg(value_name = "KEY VALUE")]
        args: Vec<String>,
    },
    /// Check policies or policy store files without connecting to PMS
    Check {
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        files: Vec<String>,
        #[arg(value_name = "policy|rolepolicy POLICY")]
        args: Vec<String>,
    },
    /// Print version information
    Version { args: Vec<String> },
}

#[derive(Args)]
pub struct Create {
    #[arg(value_name = "service|policy|rolepolicy|function [NAME]")]
    pub args: Vec<String>,
    #[arg(short = 't', long, default_value = TYPE_APPLICATION)]
    pub service_type: String,
    #[arg(short = 's', long, default_value = "")]
    pub service_name: String,
    #[arg(short = 'c', long, default_value = "")]
    pub pdl_command: String,
    #[arg(short = 'f', long, default_value = "")]
    pub json_file: String,
    #[arg(short = 'l', long, default_value = "")]
    pub pdl_file: String,
    #[arg(long, default_value = "")]
    pub func_url: String,
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set,
        value_parser = crate::parse_bool,
        default_value = "false"
    )]
    pub cachable: bool,
    #[arg(long, default_value_t = 0, allow_negative_numbers = true)]
    pub cache_ttl: i64,
}

#[derive(Args)]
pub struct Select {
    #[arg(value_name = "service|policy|rolepolicy|function [NAME|ID...]")]
    pub args: Vec<String>,
    #[arg(
        short = 'a',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set,
        value_parser = crate::parse_bool,
        default_value = "false"
    )]
    pub all: bool,
    #[arg(long, default_value = "")]
    pub service_name: String,
}

#[derive(Args)]
pub struct Discover {
    #[arg(value_name = "request|policy|reset")]
    pub args: Vec<String>,
    #[arg(
        short = 'l',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set,
        value_parser = crate::parse_bool,
        default_value = "false"
    )]
    pub last: bool,
    #[arg(
        short = 'f',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set,
        value_parser = crate::parse_bool,
        default_value = "false"
    )]
    pub force: bool,
    #[arg(short = 's', long, default_value = "")]
    pub service_name: String,
    #[arg(long, default_value = "")]
    pub principal_type: String,
    #[arg(long, default_value = "")]
    pub principal_name: String,
    #[arg(long = "principal-IDD", default_value = "")]
    pub principal_idd: String,
}

fn usage(name: &str, mut out: impl Write) -> Result<u8> {
    let mut root = Cli::command();
    root.build();
    if let Some(cmd) = root.find_subcommand_mut(name) {
        writeln!(out, "{}", cmd.render_help())?;
    }
    Ok(1)
}

impl Command {
    /// Run a parsed command with caller-supplied settings, home and console.
    pub async fn execute(
        &self,
        cfg: &Config,
        home: &Path,
        input: impl Read,
        mut out: impl Write,
    ) -> Result<u8> {
        match self {
            Self::Version { args } => {
                if !args.is_empty() {
                    writeln!(out, "Usage: spctl version")?;
                    return Ok(1);
                }
            }
            Self::Check { args, files } => {
                if args.is_empty() && files.is_empty() {
                    return usage("check", out);
                }
                return run_check(args, files, out);
            }
            Self::Config { list, stdin, args } => {
                if *list && !stdin {
                    cfg.list(out)?;
                    return Ok(0);
                }
                let result = if *stdin {
                    config_stdin(*list, args, home, input)
                } else {
                    config::save(home, args)
                };
                if let Err(e) = result {
                    writeln!(out, "Failed to set config, {e}")?;
                    return Ok(1);
                }
            }
            Self::Create(c) => return c.execute(cfg, out).await,
            Self::Get(s) => return s.execute(cfg, false, out).await,
            Self::Delete(s) => return s.execute(cfg, true, out).await,
            Self::Discover(d) => return d.execute(cfg, out).await,
        }
        Ok(0)
    }
}

fn config_stdin(list: bool, args: &[String], home: &Path, input: impl Read) -> Result<()> {
    ensure!(
        !list && args == ["token"],
        "--stdin requires exactly: config token --stdin"
    );
    config::save(
        home,
        &["token".into(), config::read_token_from_stdin(input)?],
    )
}

fn open_error(path: &str, err: io::Error) -> anyhow::Error {
    let reason = match err.kind() {
        io::ErrorKind::NotFound => "no such file or directory".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        _ => err.to_string(),
    };
    anyhow::anyhow!("open {path}: {reason}")
}

pub fn run_check(args: &[String], files: &[String], mut out: impl Write) -> Result<u8> {
    let mut failed = false;
    if let Some(kind) = args.first() {
        let line = args[1..].join(" ");
        let result = if args.len() < 2 {
            Err(format!("{kind}: give the policy to check after it"))
        } else if kind.eq_ignore_ascii_case("policy") {
            parse_policy(&line)
                .map(|_| ())
                .map_err(|e| e.message().to_string())
        } else if kind.eq_ignore_ascii_case("rolepolicy") {
            parse_role_policy(&line)
                .map(|_| ())
                .map_err(|e| e.message().to_string())
        } else {
            Err(format!("unknown kind {kind:?}: use policy or rolepolicy"))
        };
        match result {
            Ok(()) => writeln!(out, "{kind} OK")?,
            Err(e) => {
                writeln!(out, "{e}")?;
                failed = true;
            }
        }
    }
    for name in files {
        let file = match File::open(name) {
            Ok(f) => f,
            Err(e) => {
                writeln!(out, "{}", open_error(name, e))?;
                failed = true;
                continue;
            }
        };
        let (store, errors) = if name.ends_with(".spdl") {
            speedle_pdl::check_spdl(file, name)
        } else {
            let (store, errors) = speedle_pdl::check_json(file, name);
            (store.unwrap_or_default(), errors)
        };
        if errors.is_empty() {
            let services = &store.services;
            let policies: usize = services.iter().map(|s| s.policies.len()).sum();
            let roles: usize = services.iter().map(|s| s.role_policies.len()).sum();
            writeln!(
                out,
                "{name}: OK, {} service(s), {policies} policies, {roles} role policies",
                services.len()
            )?;
        } else {
            failed = true;
            for e in &errors {
                writeln!(out, "{e}")?;
            }
            writeln!(out, "{name}: {} error(s)", errors.len())?;
        }
    }
    Ok(failed.into())
}

fn collection<'a>(kind: &str, service: &'a str) -> Option<Vec<&'a str>> {
    match kind {
        "service" => Some(vec!["service"]),
        "function" => Some(vec!["function"]),
        "policy" if !service.is_empty() => Some(vec!["service", service, "policy"]),
        "rolepolicy" if !service.is_empty() => Some(vec!["service", service, "role-policy"]),
        _ => None,
    }
}

// encoding/json escapes these runes by default. The PDL encoder explicitly
// disables HTML escaping and terminates each policy with a newline.
fn escape_json(s: String) -> String {
    s.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}
fn marshal(value: &impl Serialize) -> Result<Vec<u8>> {
    Ok(escape_json(serde_json::to_string(value)?).into_bytes())
}

pub fn pretty(value: &impl Serialize) -> Result<String> {
    let mut output = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut output,
        formatter,
    ))?;
    Ok(escape_json(String::from_utf8(output)?))
}

impl Create {
    /// Construct the Go wire payload without contacting PMS. None indicates
    /// that the positional arguments and input flags require usage help.
    pub async fn payload(&self) -> Result<Option<Vec<u8>>> {
        let Some((kind, names)) = self.args.split_first() else {
            return Ok(None);
        };
        let kind = kind.to_ascii_lowercase();
        let body = match (kind.as_str(), names) {
            ("service", [name]) => {
                if name.is_empty() || self.service_type.is_empty() {
                    return Ok(None);
                }
                let service = if self.pdl_file.is_empty() {
                    Service {
                        name: name.clone(),
                        service_type: self.service_type.clone(),
                        ..Default::default()
                    }
                } else {
                    speedle_store_file::FileStore::new(&self.pdl_file)
                        .get_service(name)
                        .await?
                };
                marshal(&service)?
            }
            ("service", []) if self.json_file.is_empty() && !self.pdl_file.is_empty() => {
                let store = speedle_store_file::FileStore::new(&self.pdl_file);
                marshal(&store.list_all_services().await?)?
            }
            ("function", [name]) => marshal(&Function {
                name: name.clone(),
                func_url: self.func_url.clone(),
                result_cachable: self.cachable,
                result_ttl: self.cache_ttl,
                ..Default::default()
            })?,
            ("policy" | "rolepolicy", _) if !self.pdl_command.is_empty() => {
                let name = match names {
                    [name] => name.clone(),
                    _ => String::new(),
                };
                let parser_error =
                    |e: speedle_api::SpeedleError| anyhow::Error::msg(e.message().to_owned());
                let mut data = if kind == "policy" {
                    let mut p = parse_policy(&self.pdl_command).map_err(parser_error)?;
                    p.name = name;
                    serde_json::to_vec(&p)?
                } else {
                    let mut p = parse_role_policy(&self.pdl_command).map_err(parser_error)?;
                    p.name = name;
                    serde_json::to_vec(&p)?
                };
                data.push(b'\n');
                data
            }
            ("service" | "function" | "policy" | "rolepolicy", [])
                if !self.json_file.is_empty() =>
            {
                std::fs::read(&self.json_file).map_err(|e| open_error(&self.json_file, e))?
            }
            _ => return Ok(None),
        };
        Ok(Some(body))
    }

    async fn execute(&self, cfg: &Config, mut out: impl Write) -> Result<u8> {
        let Some(kind) = self.args.first() else {
            return usage("create", out);
        };
        let lower = kind.to_ascii_lowercase();
        let Some(paths) = collection(&lower, &self.service_name) else {
            return usage("create", out);
        };
        let client = Client::new(cfg)?;
        let Some(data) = self.payload().await? else {
            return usage("create", out);
        };
        let result = client.post(&paths, data).await?;
        writeln!(out, "{kind} created\n{result}")?;
        Ok(0)
    }
}

fn format_get(kind: &str, all: bool, data: &[u8]) -> Result<String> {
    // Go decodes policies through interface{}, so their keys sort as a map.
    match (kind, all) {
        ("service", true) => pretty(&serde_json::from_slice::<Option<Vec<Service>>>(data)?),
        ("service", false) => pretty(&serde_json::from_slice::<Service>(data)?),
        ("function", true) => pretty(&serde_json::from_slice::<Option<Vec<Function>>>(data)?),
        ("function", false) => pretty(&serde_json::from_slice::<Function>(data)?),
        _ => {
            // serde_json's preserve_order feature is enabled workspace-wide
            // (via bson), so sort explicitly to match Go map encoding.
            let mut value = serde_json::from_slice::<serde_json::Value>(data)?;
            value.sort_all_objects();
            pretty(&value)
        }
    }
}

impl Select {
    async fn execute(&self, cfg: &Config, delete: bool, mut out: impl Write) -> Result<u8> {
        let command = if delete { "delete" } else { "get" };
        let Some(kind) = self.args.first() else {
            return usage(command, out);
        };
        let kind = kind.to_ascii_lowercase();
        let Some(mut paths) = collection(&kind, &self.service_name) else {
            return usage(command, out);
        };
        if !self.all && self.args.len() == 1 {
            return usage(command, out);
        }
        let client = Client::new(cfg)?;
        let mut output = String::new();
        // One collection request for --all, otherwise one request per name.
        let targets: Vec<_> = if self.all {
            vec![None]
        } else {
            self.args[1..].iter().map(Some).collect()
        };
        for name in targets {
            if let Some(name) = name {
                paths.push(name);
            }
            if delete {
                client.delete(&paths).await?;
            } else {
                let body = client.get(&paths, &[]).await?;
                if let Ok(text) = format_get(&kind, self.all, &body) {
                    output.push_str(&text);
                    if !self.all {
                        output.push('\n');
                    }
                }
            }
            if !self.all {
                paths.pop();
            }
        }
        if delete {
            writeln!(out, "{} deleted.", self.args.join(" "))?;
        } else {
            writeln!(out, "{output}")?;
        }
        Ok(0)
    }
}

#[derive(Deserialize)]
struct Requests {
    requests: Option<Vec<RequestContext>>,
    #[serde(default)]
    revision: i64,
}
#[derive(Deserialize)]
struct Policies {
    services: Option<Vec<Service>>,
}

impl Discover {
    async fn execute(&self, cfg: &Config, mut out: impl Write) -> Result<u8> {
        if self.args.len() != 1 {
            return usage("discover", out);
        }
        let client = Client::new(cfg)?;
        let service = self.service_name.as_str();
        let paths = ["discover-request", service];
        match self.args[0].to_ascii_lowercase().as_str() {
            "reset" => {
                if service.is_empty() {
                    client.delete(&paths[..1]).await?;
                    writeln!(out, "All requests are deleted.")?;
                } else {
                    client.delete(&paths).await?;
                    writeln!(out, "Requests for service({service}) are deleted.")?;
                }
            }
            "policy" => {
                if service.is_empty() {
                    writeln!(out, "pls specify service name by --service-name=NAME")?;
                    return Ok(0);
                }
                let mut query = vec![
                    ("principalType", self.principal_type.as_str()),
                    ("principalName", self.principal_name.as_str()),
                    ("principalIDD", self.principal_idd.as_str()),
                ];
                query.retain(|(_, v)| !v.is_empty());
                let body = match client.get(&["discover-policy", service], &query).await {
                    Ok(body) => body,
                    Err(e) => {
                        writeln!(out, "fail to discover policy, {e}")?;
                        return Err(e);
                    }
                };
                let response: Policies = match serde_json::from_slice(&body) {
                    Ok(value) => value,
                    Err(e) => {
                        writeln!(out, "fail to unmarshal response, {e}")?;
                        return Err(e.into());
                    }
                };
                if let Some(svc) = response.services.unwrap_or_default().first() {
                    writeln!(out, "{}", pretty(svc)?)?;
                } else {
                    writeln!(out, "no policy discovered for the service")?;
                }
            }
            "request" if self.last => {
                let mut revision = 0;
                let mut initial = true;
                loop {
                    let body = if initial {
                        client.get(&paths, &[("last", "true")]).await?
                    } else {
                        client
                            .get(&paths, &[("revision", &revision.to_string())])
                            .await?
                    };
                    if let Ok(response) = serde_json::from_slice::<Requests>(&body) {
                        revision = response.revision;
                        for request in response.requests.unwrap_or_default() {
                            writeln!(out, "{}", pretty(&request)?)?;
                        }
                        out.flush()?;
                    }
                    if !self.force {
                        break;
                    }
                    if !initial {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    initial = false;
                }
            }
            "request" => {
                let body = client.get(&paths, &[]).await?;
                let response: Requests = serde_json::from_slice(&body)?;
                writeln!(out, "{}", pretty(&response.requests)?)?;
            }
            _ => return usage("discover", out),
        }
        Ok(0)
    }
}
