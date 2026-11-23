//! Reconnaissance orchestrator: runs engines in order and records provenance
//! for every check performed or skipped. It never progresses into exploitation.

use crate::app::Context;
use crate::config::{Profile, Tuning};
use crate::model::{CheckRecord, CheckStatus, DiscoveryEvidence, HostResult, HostStatus, PortResult, PortState, ScanReport};
use crate::net::targets::Target;
use crate::scan::{ResultSink, ScanEngine};
use chrono::Utc;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio_util::sync::CancellationToken;

pub struct ScanOptions {
    pub targets: Vec<Target>,
    pub target_specs: Vec<String>,
    pub tcp_ports: Vec<u16>,
    pub profile: Profile,
    pub tuning: Tuning,
    pub show_closed: bool,
    pub quiet: bool,
}

pub async fn run_scan(ctx: &Context, opts: ScanOptions, cancel: CancellationToken) -> ScanReport {
    let started = Instant::now();
    let mut report = ScanReport::new(
        ctx.command_line.clone(),
        opts.profile.name().into(),
        ctx.scope.summary(),
        opts.target_specs.clone(),
    );
    let mut hosts: BTreeMap<IpAddr, HostResult> =
        opts.targets.iter().map(|t| (t.ip, HostResult::new(t.ip, t.hostnames.clone()))).collect();
    let ips: Vec<IpAddr> = hosts.keys().copied().collect();

    ctx.audit.event(
        "scan_start",
        json!({
            "report_id": report.id, "hosts": ips.len(), "tcp_ports": opts.tcp_ports.len(),
            "profile": opts.profile.name(), "rate_per_sec": opts.tuning.rate_per_sec,
            "max_concurrency": opts.tuning.max_concurrency,
        }),
    );
    report.record(CheckRecord::new(
        "scope",
        "authorization",
        CheckStatus::Performed,
        format!("{} target address(es) authorized under '{}'", ips.len(), ctx.scope.engagement),
    ));

    let engine = ScanEngine::new(opts.tuning.clone(), cancel.clone());

    // ---- TCP port scan -------------------------------------------------
    if !opts.tcp_ports.is_empty() && !cancel.is_cancelled() {
        let total = (ips.len() * opts.tcp_ports.len()) as u64;
        let pb = progress_bar(total, opts.quiet, "tcp");
        let pb2 = pb.clone();
        let sink: ResultSink = Arc::new(move |ip: IpAddr, r: &PortResult| {
            pb2.inc(1);
            if r.state == PortState::Open {
                pb2.println(format!("  open  {ip}:{}/tcp", r.port));
            }
        });
        let results = engine.tcp_scan(&ips, &opts.tcp_ports, sink).await;
        pb.finish_and_clear();
        let n = results.len();
        merge_results(&mut hosts, results, opts.show_closed);
        let status = if cancel.is_cancelled() { CheckStatus::Failed } else { CheckStatus::Performed };
        report.record(CheckRecord::new(
            "port-scan",
            "tcp-connect",
            status,
            format!(
                "{n}/{total} probes completed; {} ports per host; initial timeout {:?}",
                opts.tcp_ports.len(),
                opts.tuning.initial_timeout
            ),
        ));
    } else {
        report.record(CheckRecord::new("port-scan", "tcp-connect", CheckStatus::Skipped, "no TCP ports selected"));
    }

    // ---- Host status derived from port responses -------------------------
    for h in hosts.values_mut() {
        let responsive = h.port_counts.open + h.port_counts.closed;
        if responsive > 0 {
            h.status = HostStatus::Up;
            h.discovery.push(DiscoveryEvidence {
                method: "port-scan".into(),
                detail: format!("{responsive} port(s) answered (open or closed)"),
                rtt_ms: None,
            });
        }
    }

    report.hosts = hosts.into_values().collect();
    report.completed = !cancel.is_cancelled();
    report.finished_at = Some(Utc::now());
    report.stats.probes_sent = engine.probes_sent.load(std::sync::atomic::Ordering::Relaxed);
    report.recompute_stats();
    report.stats.duration_secs = started.elapsed().as_secs_f64();

    ctx.audit.event(
        "scan_finish",
        json!({
            "report_id": report.id, "completed": report.completed, "probes": report.stats.probes_sent,
            "open_ports": report.stats.ports_open, "duration_secs": report.stats.duration_secs,
        }),
    );
    report
}

fn merge_results(hosts: &mut BTreeMap<IpAddr, HostResult>, results: Vec<(IpAddr, PortResult)>, show_closed: bool) {
    for (ip, r) in results {
        if let Some(h) = hosts.get_mut(&ip) {
            h.port_counts.add(r.state);
            let keep = matches!(r.state, PortState::Open | PortState::OpenFiltered) || show_closed;
            if keep {
                h.ports.push(r);
            }
        }
    }
    for h in hosts.values_mut() {
        h.ports.sort_by_key(|p| (p.transport, p.port));
    }
}

fn progress_bar(total: u64, quiet: bool, label: &str) -> ProgressBar {
    let pb = if quiet { ProgressBar::hidden() } else { ProgressBar::with_draw_target(Some(total), ProgressDrawTarget::stderr()) };
    pb.set_style(
        ProgressStyle::with_template("{prefix:>4} [{bar:40.cyan/blue}] {pos}/{len} probes  {per_sec}  eta {eta}")
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("=> "),
    );
    pb.set_prefix(label.to_string());
    pb
}
