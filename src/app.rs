//! Command dispatch.

use crate::audit::AuditLog;
use crate::cli::{Cli, Command, ScopeCommand, TargetArgs};
use crate::net::targets::{Target, expand_targets};
use crate::scope::{Authorization, SCOPE_TEMPLATE, Scope};
use anyhow::{Result, bail};
use serde_json::json;
use std::process::ExitCode;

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
    }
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
