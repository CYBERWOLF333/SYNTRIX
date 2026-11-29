//! Command-line interface definitions.

use crate::config::Profile;
use crate::fingerprint::ProbeHint;
use crate::intel::model::Source;
use crate::net::targets::AddressFamily;
use chrono::NaiveDate;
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
    /// Scan targets for open ports.
    #[command(
        after_help = "EXAMPLES:\n  syntrix scan 127.0.0.1\n  syntrix scan 192.168.56.10 --ports 1-10000\n  syntrix scan 192.168.56.10 --udp --udp-ports 53,123,161\n  syntrix scan 192.168.56.0/24 --profile safe -o report.json -o report.md"
    )]
    Scan(ScanArgs),
    /// Print the SYNTRIX version and exit (same as --version).
    Version,
    /// Discover live hosts (ICMP echo, TCP ping, ARP neighbour table) without port scanning.
    #[command(
        after_help = "EXAMPLES:\n  syntrix discover 192.168.56.0/24\n  syntrix discover 192.168.56.0/24 --profile safe -o hosts.json"
    )]
    Discover(DiscoverArgs),
    /// Assess a saved SYNTRIX scan report offline, without probing hosts.
    Assess(AssessArgs),
    /// Refresh official advisory metadata or query the SQLite cache offline.
    Intel(IntelArgs),
    /// Prioritize remediation from a saved assessment, without network access.
    Risk(RiskArgs),
    /// Run a read-only Linux posture audit on this machine only.
    Audit(LocalAuditArgs),
    /// Inventory protocol metadata from a saved scan; no new probes.
    Enumerate(EnumerateArgs),
    /// Export a saved scan and optional supplemental assessment documents.
    Report(ReportArgs),
    /// Browse saved evidence and scan history in an interactive terminal.
    Dashboard(DashboardArgs),
    /// Manage and validate the engagement scope.
    #[command(subcommand)]
    Scope(ScopeCommand),
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    #[command(flatten)]
    pub target: TargetArgs,

    /// TCP ports: list/ranges/profiles, e.g. `22,80,443`, `1-10000`, `top100`, `common`, `all`.
    /// Default: `top100` for the safe profile, `common` otherwise.
    #[arg(short = 'p', long, value_name = "SPEC")]
    pub ports: Option<String>,

    /// Timing/concurrency profile.
    #[arg(long, value_enum, default_value_t = Profile::Balanced)]
    pub profile: Profile,

    /// Maximum concurrent probes (capped by the scope file).
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,

    /// Initial per-probe timeout in milliseconds (adapts to measured RTT).
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Maximum probes per second (capped by the scope file).
    #[arg(long, value_name = "PPS")]
    pub rate: Option<u32>,

    /// Extra attempts for unanswered probes.
    #[arg(long, value_name = "N")]
    pub retries: Option<u8>,

    /// Also scan UDP (default UDP ports: `common-udp`).
    #[arg(short = 'U', long)]
    pub udp: bool,

    /// UDP ports to scan (implies --udp), e.g. `53,123,161` or `common-udp`.
    #[arg(long, value_name = "SPEC")]
    pub udp_ports: Option<String>,

    /// Skip host discovery and port-scan every target (like nmap -Pn).
    #[arg(long, visible_alias = "Pn")]
    pub skip_discovery: bool,

    /// Identify services on open ports with read-only protocol probes.
    #[arg(long)]
    pub fingerprint: bool,

    /// Prefer a protocol probe on a selected port, e.g. 15432:postgresql (repeatable).
    #[arg(
        long = "fingerprint-hint",
        value_name = "PORT:PROTOCOL",
        requires = "fingerprint"
    )]
    pub fingerprint_hints: Vec<ProbeHint>,

    /// Include closed, filtered and open|filtered ports in detailed output.
    #[arg(long)]
    pub show_closed: bool,

    /// Show live host and port progress in an interactive terminal.
    #[arg(long,conflicts_with_all=["quiet","json"])]
    pub dashboard: bool,

    #[command(flatten)]
    pub common: CommonRunArgs,
}

/// Options shared by every probing command.
#[derive(Debug, Args)]
pub struct CommonRunArgs {
    /// Skip reverse-DNS lookups.
    #[arg(long)]
    pub no_dns: bool,

    /// Write report to FILE; format from extension (.json, .md). Repeatable.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub outputs: Vec<PathBuf>,

    /// Print the JSON report to stdout instead of the terminal report.
    #[arg(long)]
    pub json: bool,

    /// No progress bar or live output.
    #[arg(short, long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct DiscoverArgs {
    #[command(flatten)]
    pub target: TargetArgs,

    /// Timing/concurrency profile.
    #[arg(long, value_enum, default_value_t = Profile::Balanced)]
    pub profile: Profile,

    /// Maximum probes per second (capped by the scope file).
    #[arg(long, value_name = "PPS")]
    pub rate: Option<u32>,

    /// Discovery timeout per probe in milliseconds.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    #[command(flatten)]
    pub common: CommonRunArgs,
}

#[derive(Debug, Args)]
pub struct AssessArgs {
    /// Saved JSON scan report (use scan --fingerprint to collect service evidence).
    #[arg(value_name = "SCAN.json")]
    pub report: PathBuf,

    /// Local normalized advisory catalog; replaces the bundled starter catalog.
    #[arg(long, value_name = "CATALOG.json")]
    pub signatures: Option<PathBuf>,

    /// Supplement findings with a local intelligence cache (no downloads).
    #[arg(long, value_name = "SQLITE")]
    pub intel_db: Option<PathBuf>,

    /// Write JSON findings to a new file instead of stdout.
    #[arg(short, long, value_name = "FINDINGS.json")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct EnumerateArgs {
    /// Saved scan JSON with recorded service fingerprints.
    pub scan: PathBuf,
    /// Create a new JSON file instead of printing to stdout.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct BundleArgs {
    /// Saved SYNTRIX scan JSON.
    pub scan: PathBuf,
    /// Supply a saved inventory from `enumerate` (otherwise derived offline).
    #[arg(long)]
    pub inventory: Option<PathBuf>,
    /// Attach JSON findings from `assess`.
    #[arg(long)]
    pub findings: Option<PathBuf>,
    /// Attach JSON priorities from `risk`.
    #[arg(long)]
    pub risk: Option<PathBuf>,
    /// Optional separate local posture audit JSON.
    #[arg(long)]
    pub local_audit: Option<PathBuf>,
}

impl BundleArgs {
    pub(crate) fn inputs(&self) -> impl Iterator<Item = &std::path::Path> {
        std::iter::once(self.scan.as_path()).chain(
            [
                self.inventory.as_deref(),
                self.findings.as_deref(),
                self.risk.as_deref(),
                self.local_audit.as_deref(),
            ]
            .into_iter()
            .flatten(),
        )
    }
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    #[command(flatten)]
    pub bundle: BundleArgs,
    /// Export format.
    #[arg(long, value_enum, default_value = "html")]
    pub format: crate::report::bundle::Format,
    /// Create a new file instead of printing to stdout.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DashboardArgs {
    #[command(flatten)]
    pub bundle: BundleArgs,
    /// Inspect saved scans from this directory in the History panel.
    #[arg(long)]
    pub history_dir: Option<PathBuf>,
    /// Prefill the dashboard export dialog with this path; format follows the extension.
    #[arg(long, value_name = "PATH")]
    pub export: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AuditTarget {
    Localhost,
}

#[derive(Debug, Args)]
pub struct LocalAuditArgs {
    /// This machine only; no remote sessions are supported.
    #[arg(value_enum)]
    pub target: AuditTarget,

    /// Exact engagement reference from the required explicit --scope file.
    #[arg(long, value_name = "ENGAGEMENT_REFERENCE")]
    pub authorize: String,

    /// Optional read-only vendor cache for Ubuntu package revision checks.
    #[arg(long, value_name = "SQLITE")]
    pub intel_db: Option<PathBuf>,

    /// Write JSON evidence to a new file instead of stdout.
    #[arg(short, long, value_name = "AUDIT.json")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RiskArgs {
    /// Saved assessment JSON from `syntrix assess`.
    #[arg(value_name = "ASSESSMENT.json")]
    pub report: PathBuf,

    /// Optional JSON policy with operator-declared asset exposure, importance and fix status.
    #[arg(long, value_name = "POLICY.json")]
    pub policy: Option<PathBuf>,

    /// Write JSON priorities to a new file instead of stdout.
    #[arg(short, long, value_name = "RISK.json")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct IntelArgs {
    /// SQLite cache file (default: SYNTRIX data directory/intelligence.sqlite3).
    #[arg(long, global = true, value_name = "SQLITE")]
    pub db: Option<PathBuf>,

    #[command(subcommand)]
    pub command: IntelCommand,
}

#[derive(Debug, Subcommand)]
pub enum IntelCommand {
    /// Refresh selected sources; respect existing checkpoints and cache freshness.
    Update(IntelUpdateArgs),
    /// Find a CVE and its attributions in the local cache.
    Search { cve: String },
    /// List cached records for an exact product, vendor:product or ecosystem:package.
    Lookup {
        product: String,
        #[command(flatten)]
        page: IntelPage,
    },
    /// List the cached CISA KEV catalogue.
    Kev(IntelPage),
    /// Report cache coverage, source checkpoints and last failures.
    Status,
}

#[derive(Debug, Args)]
pub struct IntelUpdateArgs {
    /// Select providers, repeatable (default: all supported sources).
    #[arg(long, value_enum)]
    pub source: Vec<Source>,

    /// Refresh one CVE; with OSV alone, accepts an exact OSV ID.
    #[arg(long, visible_alias = "cve", conflicts_with = "since")]
    pub id: Option<String>,

    /// Start the modified-date window here instead of using its checkpoint (UTC).
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub since: Option<NaiveDate>,

    /// Maximum days per NVD and GitHub modified-date window.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=120))]
    pub window_days: u32,

    /// Number of stale/unchecked cached IDs per CVE Program and OSV refresh.
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..=100))]
    pub enrich_limit: u32,

    /// Bypass freshness timers; still use conditional HTTP validators when possible.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct IntelPage {
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
    pub limit: u32,
    #[arg(long, default_value_t = 0)]
    pub offset: u32,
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
