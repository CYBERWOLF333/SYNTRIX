//! Command dispatch.

use crate::audit::AuditLog;
use crate::cli::{Cli, Command, ScanArgs, ScopeCommand, TargetArgs};
use crate::config::Profile;
use crate::net::targets::{Target, expand_targets};
use crate::pipeline::{ScanOptions, run_scan};
use crate::report;
use crate::scan::ports::parse_ports;
use crate::scope::{Authorization, SCOPE_TEMPLATE, Scope};
use anyhow::{Result, bail};
use serde_json::json;
use std::process::ExitCode;
use tokio_util::sync::CancellationToken;

/// Shared state for one CLI invocation.
pub struct Context {
    pub scope: Scope,
    pub audit: AuditLog,
    pub command_line: String,
}

pub async fn run(cli: Cli) -> Result<ExitCode> {
    // `scope init` must work before any scope exists.
    if let Command::Scope(ScopeCommand::Init { path, force }) = &cli.command {
        if path.exists() && !force {
            bail!("{} already exists (use --force to overwrite)", path.display());
        }
        std::fs::write(path, SCOPE_TEMPLATE)?;
        println!("Wrote scope template to {}. Edit it before scanning.", path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let scope = Scope::load(cli.scope.as_deref())?;
    let audit_path = cli.audit_log.clone().unwrap_or_else(AuditLog::default_path);
    let audit = AuditLog::open(&audit_path)?;
    let command_line = std::env::args().collect::<Vec<_>>().join(" ");
    audit.event(
        "invocation",
        json!({"command_line": command_line, "scope": scope.engagement, "scope_source": scope.source}),
    );
    let ctx = Context { scope, audit, command_line };

    match cli.command {
        Command::Scope(ScopeCommand::Init { .. }) => unreachable!("handled above"),
        Command::Scope(ScopeCommand::Show) => {
            print!("{}", ctx.scope.describe());
            Ok(ExitCode::SUCCESS)
        }
        Command::Scope(ScopeCommand::Check(args)) => scope_check(&ctx, &args).await,
        Command::Scan(args) => scan(&ctx, args).await,
    }
}

async fn scan(ctx: &Context, args: ScanArgs) -> Result<ExitCode> {
    report::validate_output_paths(&args.outputs)?;
    let port_spec = args.ports.clone().unwrap_or_else(|| match args.profile {
        Profile::Safe => "top100".into(),
        _ => "common".into(),
    });
    let tcp_ports = parse_ports(&port_spec)?;
    let tuning = args.profile.tuning().apply_overrides(
        args.concurrency,
        args.timeout_ms,
        args.rate,
        args.retries,
        ctx.scope.limits.max_rate,
        ctx.scope.limits.max_concurrency,
    );

    let (targets, rejected) = authorized_targets(ctx, &args.target).await?;
    if targets.is_empty() {
        bail!(
            "no targets are within the authorized scope '{}' ({rejected} rejected). \
             Define the engagement with `syntrix scope init` and --scope.",
            ctx.scope.engagement
        );
    }
    if !args.quiet {
        eprintln!(
            "SYNTRIX: scanning {} host(s) x {} TCP port(s) | profile {} | {} probes/s max | scope '{}'{}",
            targets.len(),
            tcp_ports.len(),
            args.profile.name(),
            tuning.rate_per_sec,
            ctx.scope.engagement,
            if rejected > 0 { format!(" | {rejected} out-of-scope target(s) skipped") } else { String::new() }
        );
    }

    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    let quiet = args.quiet;
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            if !quiet {
                eprintln!("\nInterrupt received: finishing in-flight probes and writing partial results...");
            }
            c2.cancel();
        }
    });

    let opts = ScanOptions {
        targets,
        target_specs: args.target.targets.clone(),
        tcp_ports,
        profile: args.profile,
        tuning,
        show_closed: args.show_closed,
        quiet: args.quiet,
    };
    let rep = run_scan(ctx, opts, cancel).await;

    report::write_outputs(&rep, &args.outputs)?;
    if args.json {
        println!("{}", report::to_json(&rep)?);
    } else {
        print!("{}", report::terminal::render(&rep));
    }
    for p in &args.outputs {
        if !args.quiet {
            eprintln!("Report written: {}", p.display());
        }
    }
    Ok(if rep.completed { ExitCode::SUCCESS } else { ExitCode::from(130) })
}

/// Expand targets and split them by scope. Rejected targets are logged and audited.
pub async fn authorized_targets(ctx: &Context, args: &TargetArgs) -> Result<(Vec<Target>, usize)> {
    let targets = expand_targets(&args.targets, args.family, args.max_hosts).await?;
    let (ok, bad) = ctx.scope.filter(targets);
    for (t, why) in &bad {
        tracing::warn!("skipping {}: {why}", t.ip);
        ctx.audit.event("target_rejected", json!({"ip": t.ip, "hostnames": t.hostnames, "reason": why.to_string()}));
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
    ctx.audit.event("scope_check", json!({"allowed": ok.len(), "rejected": bad.len()}));
    Ok(if bad.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn label(t: &Target) -> String {
    if t.hostnames.is_empty() { t.ip.to_string() } else { format!("{} ({})", t.ip, t.hostnames.join(",")) }
}
