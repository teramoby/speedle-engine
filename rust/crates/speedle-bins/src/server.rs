//! The runtime owns config resolution, TLS and the store parameter table.
use anyhow::Result;
use clap::{Arg, Command};
use speedle_runtime::flags::{self, Parameters, STORE_PARAMS};
use std::{ffi::OsString, process::ExitCode};

#[derive(Clone, Copy)]
pub enum Server {
    Pms,
    Ads,
}

impl Server {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pms => "speedle-pms",
            Self::Ads => "speedle-ads",
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            Self::Pms => flags::DEFAULT_PMS_ENDPOINT,
            Self::Ads => flags::DEFAULT_ADS_ENDPOINT,
        }
    }

    pub fn command(self) -> Result<Command> {
        let runtime = flags::command(STORE_PARAMS)?;
        // pflag registers the common server options as strings. Only the two
        // etcd switches and help/version accept a missing value.
        let mut cmd = Command::new(self.name())
            .args_override_self(true)
            .disable_help_flag(true)
            .help_template("{usage-heading} {usage}\n\nFlags:\n{options}\n{after-help}")
            .override_usage(format!("{} [flags]", self.name()))
            .after_help("A flag not set on the command line is read from SPDL_<FLAG> (uppercase, dashes replaced by underscores, e.g. SPDL_LOG_LEVEL), then from --config-file.");
        for arg in runtime.get_arguments() {
            let Some(name) = arg.get_long() else { continue };
            if name == "asserter-insecure-skip-verify" {
                continue;
            }
            let mut arg = arg.clone();
            if STORE_PARAMS.iter().any(|p| p.flag == name && p.boolean) {
                arg = arg.require_equals(true);
            } else {
                arg = arg.num_args(1).default_missing_value(None::<&str>);
            }
            arg = match name {
                "endpoint" => arg.help(format!(
                    "REST listen address (default {})",
                    self.default_endpoint()
                )),
                "grpc-endpoint" => arg.help("gRPC listen address (disabled when empty)"),
                "config-file" => arg.help("JSON configuration file"),
                "store-type" => arg.help("Policy store type: file (default), etcd, mongodb, mysql"),
                "insecure" => arg.help("Disable transport security (default false)"),
                "cert" => arg.help("Server certificate file"),
                "key" => arg.help("Server private key file"),
                "client-cert" => arg.help("Client CA certificate file"),
                "force-client-cert" => arg.help("Require client certificates"),
                "enable-watch" => arg.help("Watch for policy store changes (default true)"),
                "store-failure-grace-period" => arg.help(
                    "Time to use a complete cached snapshot after store failure (default 0s)",
                ),
                "drop-condition-tokens" => arg.help("Release condition tokens after planning"),
                _ => arg,
            };
            cmd = cmd.arg(arg);
        }
        for name in ["help", "version"] {
            let mut arg = Arg::new(name)
                .long(name)
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("true")
                .value_parser(crate::parse_bool);
            if name == "help" {
                arg = arg.short('h');
            }
            cmd = cmd.arg(arg);
        }
        Ok(cmd)
    }

    pub fn parse_with_env<I, T>(
        self,
        argv: I,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Parameters>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let matches = self.command()?.try_get_matches_from(argv)?;
        self.resolve(&matches, env)
    }

    fn resolve(
        self,
        matches: &clap::ArgMatches,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Parameters> {
        let mut args = vec![self.name().to_owned()];
        for id in matches.ids().map(|id| id.as_str()) {
            if !matches!(id, "help" | "version") {
                if let Some(value) = matches.get_one::<String>(id) {
                    args.push(format!("--{id}={value}"));
                }
            }
        }
        Ok(flags::parse_flags_with_env(
            args,
            self.default_endpoint(),
            STORE_PARAMS,
            |key| {
                // The Go webhook config has no verification bypass, including in JSON.
                if key == "SPDL_ASSERTER_INSECURE_SKIP_VERIFY" {
                    Some("false".to_owned())
                } else {
                    env(key)
                }
            },
        )?)
    }

    pub async fn run(self, argv: impl IntoIterator<Item = OsString>) -> Result<ExitCode> {
        let mut cmd = self.command()?;
        let mut args: Vec<_> = argv.into_iter().collect();
        if args.len() == 2 && args[1] == "version" {
            args[1] = "--version".into();
        }
        let matches = match cmd.try_get_matches_from_mut(args) {
            Ok(m) => m,
            Err(e) => {
                e.print()?;
                return Ok(ExitCode::from(2));
            }
        };
        if matches.get_one("help") == Some(&true) {
            eprintln!("{}", cmd.render_help());
            return Ok(ExitCode::SUCCESS);
        }
        if matches.get_one("version") == Some(&true) {
            print!("{}", crate::version::format_version(self.name()));
            return Ok(ExitCode::SUCCESS);
        }
        let params = self
            .resolve(&matches, |k| std::env::var(k).ok())
            .and_then(|p| {
                p.validate_flags()?;
                Ok(p)
            });
        let params = match params {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}\n{}", cmd.render_help());
                return Ok(ExitCode::FAILURE);
            }
        };
        let stop = shutdown_signal()?;
        match self {
            Self::Pms => speedle_svcs::start_pms_server(&params, stop).await?,
            Self::Ads => speedle_svcs::start_ads_server(&params, stop).await?,
        }
        Ok(ExitCode::SUCCESS)
    }
}

// Register before opening stores/listeners, including during slow startup.
#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => (),
            _ = terminate.recv() => (),
        }
    })
}

#[cfg(not(unix))]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}
