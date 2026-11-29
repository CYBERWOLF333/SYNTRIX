//! Command dispatch.

use crate::assess::{
    self,
    catalog::{AdvisorySource, OfflineSource},
};
use crate::audit::AuditLog;
use crate::cli::{
    AssessArgs, Cli, Command, CommonRunArgs, DiscoverArgs, ScanArgs, ScopeCommand, TargetArgs,
};
use crate::config::Profile;
use crate::document;
use crate::fingerprint::FingerprintOptions;
use crate::intel;
use crate::net::targets::{Target, expand_targets};
use crate::pipeline::{ScanOptions, run_scan};
use crate::report;
use crate::scan::ports::parse_ports;
use crate::scope::{Authorization, SCOPE_TEMPLATE, Scope};
use anyhow::{Result, bail, ensure};
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;
use tokio_util::sync::CancellationToken;

/// Shared state for one CLI invocation.
pub struct Context {
    pub scope: Scope,
    pub audit: AuditLog,
    pub command_line: String,
}

pub async fn run(cli: Cli) -> Result<ExitCode> {
    // `version` needs no scope, audit log or network.
    if matches!(cli.command, Command::Version) {
        println!("syntrix {}", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }
    // `scope init` must work before any scope exists.
    if let Command::Scope(ScopeCommand::Init { path, force }) = &cli.command {
        if path.exists() && !force {
            bail!(
                "{} already exists (use --force to overwrite)",
                path.display()
            );
        }
        std::fs::write(path, SCOPE_TEMPLATE)?;
        println!(
            "Wrote scope template to {}. Edit it before scanning.",
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let audit_path = cli.audit_log.clone().unwrap_or_else(AuditLog::default_path);
    if let Command::Intel(args) = cli.command {
        let path = args.db.unwrap_or_else(intel::default_path);
        ensure!(
            !same_file(&audit_path, &path),
            "audit log must not point to the intelligence database"
        );
        let audit = AuditLog::open(&audit_path)?;
        audit.event("invocation", json!({"mode":"intelligence"}));
        return intel::run(&path, args.command, &audit).await;
    }
    if let Command::Enumerate(args) = &cli.command {
        let audit = offline_log(&audit_path, [args.scan.as_path()], "enumerate-saved")?;
        let inventory = crate::enumerate::collect(&assess::read_scan_report(&args.scan)?)?;
        document::output_json(args.output.as_deref(), &inventory)?;
        audit.event(
            "enumerate_finish",
            json!({"report_id":inventory.scan_id,"entries":inventory.entries.len()}),
        );
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Report(args) = &cli.command {
        let audit = offline_log(&audit_path, args.bundle.inputs(), "report")?;
        let data = report::bundle::load(&args.bundle)?;
        document::output(args.output.as_deref(), |out| {
            report::bundle::write(out, &data, args.format)
        })?;
        audit.event(
            "report_finish",
            json!({"report_id":data.scan_id,"rows":data.rows.len()}),
        );
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Dashboard(args) = &cli.command {
        let _audit = offline_log(&audit_path, args.bundle.inputs(), "dashboard-saved")?;
        let data = report::bundle::load(&args.bundle)?;
        crate::dashboard::browse(args, cli.scope.as_deref(), data)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Audit(args) = &cli.command {
        let Some(path) = cli.scope.as_deref() else {
            bail!("local audit requires an explicit --scope file");
        };
        let scope = Scope::from_file(path)?;
        crate::audit_local::authorize(&scope, &args.authorize)?;
        let audit = offline_log(
            &audit_path,
            std::iter::once(path).chain(args.intel_db.as_deref()),
            "local-audit",
        )?;
        let cache = args
            .intel_db
            .as_deref()
            .map(intel::store::Store::open_read_only)
            .transpose()?;
        let report = crate::audit_local::collect(&scope, &args.authorize, cache.as_ref())?;
        document::output_json(args.output.as_deref(), &report)?;
        audit.event("local_audit_finish",json!({"report_id":report.id,"checks":report.checks.len(),"findings":report.findings.len()}));
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Risk(args) = &cli.command {
        let audit = offline_log(
            &audit_path,
            std::iter::once(args.report.as_path()).chain(args.policy.as_deref()),
            "risk",
        )?;
        let assessment = document::read_json(&args.report, document::MAX_DOCUMENT_BYTES)?;
        let policy = args
            .policy
            .as_ref()
            .map(|p| document::read_json(p, 1024 * 1024))
            .transpose()?
            .unwrap_or_default();
        let priorities = crate::risk::prioritize(assessment, &policy)?;
        document::output_json(args.output.as_deref(), &priorities)?;
        audit.event(
            "risk_finish",
            json!({"report_id":priorities.scan.report_id,"items":priorities.items.len()}),
        );
        return Ok(ExitCode::SUCCESS);
    }
    let command_line = report::bundle::Redactor::new().text(
        &std::env::args_os()
            .map(|v| v.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" "),
        8192,
    );
    if let Command::Assess(args) = &cli.command {
        return assess_saved(args, &audit_path, &command_line);
    }
    let scope_path = cli
        .scope
        .as_deref()
        .unwrap_or_else(|| Path::new(crate::paths::DEFAULT_SCOPE_FILE));
    ensure!(
        !same_file(&audit_path, scope_path),
        "audit log must not point to the scope file"
    );
    let scope = Scope::load(cli.scope.as_deref())?;
    let audit = AuditLog::open(&audit_path)?;
    audit.event(
        "invocation",
        json!({"command_line": command_line, "scope": scope.engagement, "scope_source": scope.source}),
    );
    let ctx = Context {
        scope,
        audit,
        command_line,
    };

    match cli.command {
        Command::Scope(ScopeCommand::Init { .. }) => unreachable!("handled above"),
        Command::Version => unreachable!("handled above"),
        Command::Scope(ScopeCommand::Show) => {
            print!("{}", ctx.scope.describe());
            Ok(ExitCode::SUCCESS)
        }
        Command::Scope(ScopeCommand::Check(args)) => scope_check(&ctx, &args).await,
        Command::Scan(args) => scan(&ctx, args).await,
        Command::Discover(args) => discover(&ctx, args).await,
        Command::Assess(_)
        | Command::Intel(_)
        | Command::Risk(_)
        | Command::Audit(_)
        | Command::Enumerate(_)
        | Command::Report(_)
        | Command::Dashboard(_) => {
            unreachable!("handled before scan scope loading")
        }
    }
}

fn assess_saved(args: &AssessArgs, audit_path: &Path, command_line: &str) -> Result<ExitCode> {
    // Output is create-new; also prevent the append-only log from aliasing an input.
    for input in std::iter::once(args.report.as_path())
        .chain(args.signatures.as_deref())
        .chain(args.intel_db.as_deref())
    {
        ensure!(
            !same_file(audit_path, input),
            "audit log must not point to an assessment input file"
        );
    }
    let audit = AuditLog::open(audit_path)?;
    audit.event(
        "invocation",
        json!({"command_line": command_line, "mode": "offline-assessment"}),
    );
    let report = assess::read_scan_report(&args.report)?;
    let catalog = args
        .signatures
        .as_deref()
        .map_or(OfflineSource::Bundled, OfflineSource::File)
        .load()?;
    let assessment = if let Some(path) = &args.intel_db {
        let store = intel::store::Store::open_read_only(path)?;
        assess::evaluate_with_intelligence(&report, &catalog, &store)?
    } else {
        assess::evaluate(&report, &catalog)?
    };
    document::output_json(args.output.as_deref(), &assessment)?;
    audit.event(
        "assessment_finish",
        json!({
            "report_id": assessment.scan.report_id, "scan_completed": assessment.scan.completed,
            "catalog": assessment.catalog, "coverage": assessment.coverage,
        }),
    );
    Ok(ExitCode::SUCCESS)
}

fn offline_log<'a>(
    path: &Path,
    inputs: impl IntoIterator<Item = &'a Path>,
    mode: &str,
) -> Result<AuditLog> {
    for input in inputs {
        ensure!(
            !same_file(path, input),
            "audit log must not point to an input document"
        );
    }
    let audit = AuditLog::open(path)?;
    audit.event("invocation", json!({"mode":mode}));
    Ok(audit)
}

fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(a)
            .ok()
            .zip(std::fs::metadata(b).ok())
            .is_some_and(|(a, b)| (a.dev(), a.ino()) == (b.dev(), b.ino()))
    }
    #[cfg(not(unix))]
    {
        std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(a, b)| a == b)
    }
}

async fn scan(ctx: &Context, args: ScanArgs) -> Result<ExitCode> {
    validate_scan_outputs(ctx, &args.common.outputs)?;
    let port_spec = args.ports.clone().unwrap_or_else(|| match args.profile {
        Profile::Safe => "top100".into(),
        _ => "common".into(),
    });
    let tcp_ports = parse_ports(&port_spec)?;
    let udp_ports = match (&args.udp_ports, args.udp) {
        (Some(spec), _) => parse_ports(spec)?,
        (None, true) => parse_ports("common-udp")?,
        (None, false) => Vec::new(),
    };
    let fingerprint = args
        .fingerprint
        .then(|| FingerprintOptions::new(&args.fingerprint_hints, &tcp_ports, &udp_ports))
        .transpose()?;
    let tuning = args.profile.tuning().apply_overrides(
        args.concurrency,
        args.timeout_ms,
        args.rate,
        args.retries,
        ctx.scope.limits.max_rate,
        ctx.scope.limits.max_concurrency,
    );
    let (targets, rejected) = authorized_targets(ctx, &args.target).await?;
    require_targets(ctx, &targets, rejected)?;
    if !args.common.quiet {
        eprintln!(
            "SYNTRIX: {} host(s) | {} TCP + {} UDP port(s) | discovery {} | profile {} | {} probes/s max | scope '{}'{}",
            targets.len(),
            tcp_ports.len(),
            udp_ports.len(),
            if args.skip_discovery { "off" } else { "on" },
            args.profile.name(),
            tuning.rate_per_sec,
            ctx.scope.engagement,
            rejected_note(rejected)
        );
    }
    let opts = ScanOptions {
        targets,
        target_specs: args.target.targets.clone(),
        tcp_ports,
        udp_ports,
        fingerprint,
        profile: args.profile,
        tuning,
        discovery: !args.skip_discovery,
        reverse_dns: !args.common.no_dns,
        show_closed: args.show_closed,
        quiet: args.common.quiet || args.dashboard,
    };
    execute(ctx, opts, &args.common, args.dashboard).await
}

async fn discover(ctx: &Context, args: DiscoverArgs) -> Result<ExitCode> {
    validate_scan_outputs(ctx, &args.common.outputs)?;
    let mut tuning = args.profile.tuning().apply_overrides(
        None,
        None,
        args.rate,
        None,
        ctx.scope.limits.max_rate,
        ctx.scope.limits.max_concurrency,
    );
    if let Some(ms) = args.timeout_ms {
        tuning.host_discovery_timeout = std::time::Duration::from_millis(ms.max(1));
    }
    let (targets, rejected) = authorized_targets(ctx, &args.target).await?;
    require_targets(ctx, &targets, rejected)?;
    if !args.common.quiet {
        eprintln!(
            "SYNTRIX: host discovery on {} address(es) | profile {} | {} probes/s max | scope '{}'{}",
            targets.len(),
            args.profile.name(),
            tuning.rate_per_sec,
            ctx.scope.engagement,
            rejected_note(rejected)
        );
    }
    let opts = ScanOptions {
        targets,
        target_specs: args.target.targets.clone(),
        tcp_ports: Vec::new(),
        udp_ports: Vec::new(),
        fingerprint: None,
        profile: args.profile,
        tuning,
        discovery: true,
        reverse_dns: !args.common.no_dns,
        show_closed: false,
        quiet: args.common.quiet,
    };
    execute(ctx, opts, &args.common, false).await
}

fn validate_scan_outputs(ctx: &Context, paths: &[std::path::PathBuf]) -> Result<()> {
    report::validate_output_paths(paths)?;
    for path in paths {
        ensure!(
            !same_file(path, ctx.audit.path()) && !same_file(path, Path::new(&ctx.scope.source)),
            "scan output must not point to the scope file or audit log"
        );
    }
    Ok(())
}

fn require_targets(ctx: &Context, targets: &[Target], rejected: usize) -> Result<()> {
    if targets.is_empty() {
        bail!(
            "no targets are within the authorized scope '{}' ({rejected} rejected). \
             Define the engagement with `syntrix scope init` and --scope.",
            ctx.scope.engagement
        );
    }
    Ok(())
}

fn rejected_note(rejected: usize) -> String {
    if rejected > 0 {
        format!(" | {rejected} out-of-scope target(s) skipped")
    } else {
        String::new()
    }
}

/// Run the pipeline with Ctrl-C handling, then emit reports.
async fn execute(
    ctx: &Context,
    opts: ScanOptions,
    common: &CommonRunArgs,
    dashboard: bool,
) -> Result<ExitCode> {
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    let quiet = common.quiet || dashboard;
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            if !quiet {
                eprintln!(
                    "\nInterrupt received: finishing in-flight probes and writing partial results..."
                );
            }
            c2.cancel();
        }
    });
    let result = if dashboard {
        let monitor = std::sync::Arc::new(crate::progress::Monitor::new());
        let job = crate::pipeline::run_observed(ctx, opts, cancel.clone(), Some(monitor.clone()));
        crate::dashboard::live(job, &monitor, &cancel).await
    } else {
        Ok(run_scan(ctx, opts, cancel.clone()).await)
    };
    signal_task.abort();
    let rep = result?;

    report::write_outputs(&rep, &common.outputs)?;
    if common.json {
        document::output_json(None, &rep)?;
    } else {
        print!("{}", report::terminal::render(&rep));
    }
    if !common.quiet {
        for p in &common.outputs {
            eprintln!("Report written: {}", p.display());
        }
    }
    Ok(if rep.completed {
        ExitCode::SUCCESS
    } else if cancel.is_cancelled() {
        ExitCode::from(130)
    } else {
        ExitCode::from(2)
    })
}

/// Expand targets and split them by scope. Rejected targets are logged and audited.
pub async fn authorized_targets(ctx: &Context, args: &TargetArgs) -> Result<(Vec<Target>, usize)> {
    let targets = expand_targets(&args.targets, args.family, args.max_hosts).await?;
    let (ok, bad) = ctx.scope.filter(targets);
    for (t, why) in &bad {
        tracing::warn!("skipping {}: {why}", t.ip);
        ctx.audit.event(
            "target_rejected",
            json!({"ip": t.ip, "hostnames": t.hostnames, "reason": why.to_string()}),
        );
    }
    Ok((ok.into_iter().map(|(t, _)| t).collect(), bad.len()))
}

async fn scope_check(ctx: &Context, args: &TargetArgs) -> Result<ExitCode> {
    let targets = expand_targets(&args.targets, args.family, args.max_hosts).await?;
    let (ok, bad) = ctx.scope.filter(targets);
    println!("Scope: {} ({})", ctx.scope.engagement, ctx.scope.source);
    for (t, a) in &ok {
        let how = match a {
            Authorization::ByAddress => "address rule".to_string(),
            Authorization::ByHostname(h) => format!("hostname rule ({h})"),
        };
        println!("  ALLOWED   {:<40} via {how}", label(t));
    }
    for (t, why) in &bad {
        println!("  REJECTED  {:<40} {why}", label(t));
    }
    println!("{} allowed, {} rejected", ok.len(), bad.len());
    ctx.audit.event(
        "scope_check",
        json!({"allowed": ok.len(), "rejected": bad.len()}),
    );
    Ok(if bad.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn label(t: &Target) -> String {
    if t.hostnames.is_empty() {
        t.ip.to_string()
    } else {
        format!("{} ({})", t.ip, t.hostnames.join(","))
    }
}
