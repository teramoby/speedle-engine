//! spctl argument parsing, settings, offline checks and PMS operations.
pub mod client;
pub mod commands;
pub mod config;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use commands::Command;
use config::{Config, GlobalFlags};
use std::{ffi::OsString, io, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "spctl",
    about = "A command line interface for speedle",
    args_override_self = true
)]
pub struct Cli {
    #[command(flatten)]
    pub flags: GlobalFlags,
    #[command(subcommand)]
    pub command: Option<Command>,
}

pub fn parse_args<I, T>(argv: I) -> clap::error::Result<Cli>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    Cli::try_parse_from(argv)
}

pub async fn run(argv: impl IntoIterator<Item = OsString>) -> Result<ExitCode> {
    let args: Vec<_> = argv.into_iter().collect();
    if args.len() == 2 && args[1] == "version" {
        print!("{}", crate::version::format_version("spxctl"));
        return Ok(ExitCode::SUCCESS);
    }
    let cli = match parse_args(args) {
        Ok(cli) => cli,
        Err(e) if e.kind() == clap::error::ErrorKind::DisplayHelp => {
            e.print()?;
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => {
            if e.kind() == clap::error::ErrorKind::InvalidSubcommand {
                eprintln!("unknown command for \"spctl\"");
            }
            e.print()?;
            return Ok(ExitCode::FAILURE);
        }
    };
    let Some(command) = cli.command else {
        Cli::command().print_help()?;
        return Ok(ExitCode::SUCCESS);
    };
    let home = dirs::home_dir().context("home directory is not defined")?;
    let files = config::read_files(&home).unwrap_or_default();
    let cfg = Config::resolve(cli.flags, &files, |name| std::env::var(name).ok());
    let status = command
        .execute(&cfg, &home, io::stdin(), io::stdout())
        .await?;
    Ok(ExitCode::from(status))
}
