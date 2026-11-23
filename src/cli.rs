//! Command-line interface definitions.

use crate::net::targets::AddressFamily;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

const ABOUT: &str = "SYNTRIX — network reconnaissance and security assessment framework.\n\
Only use against systems you own or are explicitly authorized to test.";

const SCOPE_HELP: &str = "\
SCOPE CONTROL:
  Every target is checked against an engagement scope before any packet is sent.
  Without a scope file only loopback addresses (127.0.0.0/8, ::1) are allowed.
  Create one with `syntrix scope init` and pass it with --scope, or place
  syntrix-scope.toml in the current directory.";

#[derive(Debug, Parser)]
#[command(name = "syntrix", version, about = ABOUT, after_help = SCOPE_HELP)]
pub struct Cli {
    /// Engagement scope file (default: ./syntrix-scope.toml if present).
    #[arg(long, global = true, env = "SYNTRIX_SCOPE", value_name = "FILE")]
    pub scope: Option<PathBuf>,

    /// Audit log path (default: ~/.local/share/syntrix/audit.log).
    #[arg(long, global = true, env = "SYNTRIX_AUDIT_LOG", value_name = "FILE")]
    pub audit_log: Option<PathBuf>,

    /// Increase log verbosity (-v info, -vv debug, -vvv trace).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Log output format (logs go to stderr).
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    pub log_format: LogFormat,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage and validate the engagement scope.
    #[command(subcommand)]
    Scope(ScopeCommand),
}

#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// Write a scope template to edit.
    Init {
        /// Output path.
        #[arg(default_value = crate::paths::DEFAULT_SCOPE_FILE)]
        path: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Show the active scope rules.
    Show,
    /// Resolve targets and report which are in scope, without sending probes.
    Check(TargetArgs),
}

/// Target selection shared by commands.
#[derive(Debug, Clone, Args)]
pub struct TargetArgs {
    /// Targets: IP, CIDR, IPv4 range (10.0.0.1-50) or hostname. Comma-separated lists allowed.
    #[arg(required = true, value_name = "TARGET")]
    pub targets: Vec<String>,

    /// Address family to use for hostnames.
    #[arg(long, value_enum, default_value_t = AddressFamily::Auto)]
    pub family: AddressFamily,

    /// Refuse target lists larger than this many addresses.
    #[arg(long, default_value_t = 65_536, value_name = "N")]
    pub max_hosts: usize,
}
