//! Reconnaissance orchestrator: runs engines in order and records provenance
//! for every check performed or skipped. It never progresses into exploitation.

use crate::app::Context;
use crate::config::{Profile, Tuning};
use crate::discovery;
use crate::fingerprint::{self, FingerprintOptions};
use crate::model::{
    CheckRecord, CheckStatus, DiscoveryEvidence, HostResult, HostStatus, PortResult, PortState,
    ScanReport, Transport,
};
use crate::net::targets::Target;
use crate::progress::Monitor;
use crate::scan::{ResultSink, ScanEngine};
use chrono::Utc;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub struct ScanOptions {
    pub targets: Vec<Target>,
    pub target_specs: Vec<String>,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub fingerprint: Option<FingerprintOptions>,
    pub profile: Profile,
    pub tuning: Tuning,
    /// Run host discovery and only port-scan hosts that answered.
    pub discovery: bool,
    pub reverse_dns: bool,
    pub show_closed: bool,
    pub quiet: bool,
}

pub async fn run_scan(ctx: &Context, opts: ScanOptions, cancel: CancellationToken) -> ScanReport {
    run_observed(ctx, opts, cancel, None).await
}

pub(crate) async fn run_observed(
    ctx: &Context,
    opts: ScanOptions,
    cancel: CancellationToken,
    monitor: Option<Arc<Monitor>>,
) -> ScanReport {
    let started = Instant::now();
    let mut report = ScanReport::new(
        ctx.command_line.clone(),
        opts.profile.name().into(),
        ctx.scope.summary(),
        opts.target_specs.clone(),
    );
    let mut hosts: BTreeMap<IpAddr, HostResult> = opts
        .targets
        .iter()
        .map(|t| (t.ip, HostResult::new(t.ip, t.hostnames.clone())))
        .collect();
    let all_ips: Vec<IpAddr> = hosts.keys().copied().collect();

    ctx.audit.event(
        "scan_start",
        json!({
            "report_id": report.id, "hosts": all_ips.len(), "tcp_ports": opts.tcp_ports.len(),
            "udp_ports": opts.udp_ports.len(), "discovery": opts.discovery,
            "fingerprint": opts.fingerprint.is_some(),
            "profile": opts.profile.name(), "rate_per_sec": opts.tuning.rate_per_sec,
            "max_concurrency": opts.tuning.max_concurrency,
        }),
    );
    report.record(CheckRecord::new(
        "scope",
        "authorization",
        CheckStatus::Performed,
        format!(
            "{} target address(es) authorized under '{}'",
            all_ips.len(),
            ctx.scope.engagement
        ),
    ));

    let engine = ScanEngine::new(opts.tuning.clone(), cancel.clone());

    // ---- 1. Host discovery -------------------------------------------------
    let scan_ips: Vec<IpAddr> = if opts.discovery {
        if let Some(m) = &monitor {
            m.phase("Host discovery", 0);
        }
        let spinner = spinner(
            opts.quiet,
            &format!("discovering {} host(s)", all_ips.len()),
        );
        let d = discovery::discover(&engine, &all_ips).await;
        spinner.finish_and_clear();
        for (ip, ev) in d.evidence {
            if let Some(h) = hosts.get_mut(&ip) {
                h.discovery.extend(ev);
            }
        }
        for (ip, mac) in d.macs {
            if let Some(h) = hosts.get_mut(&ip) {
                h.mac_address = Some(mac);
            }
        }
        report.checks.extend(d.checks);
        let mut up = Vec::new();
        for h in hosts.values_mut() {
            if h.discovery.is_empty() {
                h.status = HostStatus::NoResponse;
            } else {
                h.status = HostStatus::Up;
                up.push(h.ip);
                if !opts.quiet {
                    eprintln!("  up    {}", h.ip);
                }
            }
        }
        if let Some(m) = &monitor {
            m.discovered(up.len(), &up);
        }
        let skipped = all_ips.len() - up.len();
        if skipped > 0 && (!opts.tcp_ports.is_empty() || !opts.udp_ports.is_empty()) {
            report.record(CheckRecord::new(
                "port-scan",
                "host-selection",
                CheckStatus::Skipped,
                format!("{skipped} host(s) gave no discovery response and were not port-scanned (use --skip-discovery to scan them anyway)"),
            ));
        }
        up
    } else {
        report.record(CheckRecord::new(
            "discovery",
            "host-discovery",
            CheckStatus::Skipped,
            "disabled by --skip-discovery; all targets port-scanned",
        ));
        all_ips.clone()
    };

    // ---- 2. TCP port scan ----------------------------------------------------
    if opts.tcp_ports.is_empty() {
        report.record(CheckRecord::new(
            "port-scan",
            "tcp-connect",
            CheckStatus::Skipped,
            "no TCP ports selected",
        ));
    } else if scan_ips.is_empty() || cancel.is_cancelled() {
        report.record(CheckRecord::new(
            "port-scan",
            "tcp-connect",
            CheckStatus::Skipped,
            "no live hosts to scan or scan cancelled",
        ));
    } else {
        let total = (scan_ips.len() * opts.tcp_ports.len()) as u64;
        if let Some(m) = &monitor {
            m.phase("TCP scan", total);
        }
        let pb = progress_bar(total, opts.quiet, "tcp");
        let results = engine
            .tcp_scan(
                &scan_ips,
                &opts.tcp_ports,
                live_sink(&pb, "tcp", monitor.clone()),
            )
            .await;
        pb.finish_and_clear();
        let n = results.len();
        merge_results(&mut hosts, results, opts.show_closed);
        report.record(CheckRecord::new(
            "port-scan",
            "tcp-connect",
            if cancel.is_cancelled() {
                CheckStatus::Failed
            } else {
                CheckStatus::Performed
            },
            format!(
                "{n}/{total} probes completed; {} port(s) per host on {} host(s)",
                opts.tcp_ports.len(),
                scan_ips.len()
            ),
        ));
    }

    // ---- 3. UDP port scan ----------------------------------------------------
    if opts.udp_ports.is_empty() {
        report.record(CheckRecord::new(
            "port-scan",
            "udp",
            CheckStatus::Skipped,
            "UDP scanning not requested (--udp)",
        ));
    } else if scan_ips.is_empty() || cancel.is_cancelled() {
        report.record(CheckRecord::new(
            "port-scan",
            "udp",
            CheckStatus::Skipped,
            "no live hosts to scan or scan cancelled",
        ));
    } else {
        let total = (scan_ips.len() * opts.udp_ports.len()) as u64;
        if let Some(m) = &monitor {
            m.phase("UDP scan", total);
        }
        let pb = progress_bar(total, opts.quiet, "udp");
        let results = engine
            .udp_scan_with_detection(
                &scan_ips,
                &opts.udp_ports,
                live_sink(&pb, "udp", monitor.clone()),
                opts.fingerprint.as_ref(),
            )
            .await;
        pb.finish_and_clear();
        let n = results.len();
        merge_results(&mut hosts, results, opts.show_closed);
        report.record(CheckRecord::new(
            "port-scan",
            "udp",
            if cancel.is_cancelled() { CheckStatus::Failed } else { CheckStatus::Performed },
            format!("{n}/{total} probes completed; protocol payloads for known services; silence reported as open|filtered"),
        ));
    }

    // ---- 4. Service fingerprinting ------------------------------------------
    if let Some(options) = &opts.fingerprint {
        if let Some(m) = &monitor {
            m.phase("Service fingerprinting", 0);
        }
        let pb = spinner(opts.quiet, "identifying services on open ports");
        let tcp = fingerprint::tcp_services(&engine, &ctx.scope, &mut hosts, options).await;
        pb.finish_and_clear();
        let (mut udp_checked, mut udp_identified) = (0, 0);
        for port in hosts.values().flat_map(HostResult::open_ports) {
            if port.transport == Transport::Udp && options.udp_dns(port.port) {
                udp_checked += 1;
                udp_identified += usize::from(port.service.is_some());
            }
        }
        let (status, detail) = if cancel.is_cancelled() {
            (
                CheckStatus::Failed,
                "scan cancelled; partial results retained",
            )
        } else if tcp.checked + udp_checked == 0 {
            (
                CheckStatus::Skipped,
                "no open TCP ports or DNS datagram responses to identify",
            )
        } else {
            (
                CheckStatus::Performed,
                "missing or unrecognized replies leave service unknown",
            )
        };
        report.record(CheckRecord::new(
            "fingerprint", "service-identification", status,
            format!("{}/{} TCP services and {udp_identified}/{udp_checked} UDP DNS replies identified; {detail}", tcp.identified, tcp.checked),
        ));
    } else if !opts.tcp_ports.is_empty() || !opts.udp_ports.is_empty() {
        report.record(CheckRecord::new(
            "fingerprint",
            "service-identification",
            CheckStatus::Skipped,
            "opt in with --fingerprint",
        ));
    }

    // ---- 5. Host status from port responses ---------------------------------
    for h in hosts.values_mut() {
        let responsive = h.port_counts.open + h.port_counts.closed;
        if responsive > 0 {
            h.status = HostStatus::Up;
            if h.discovery.iter().all(|d| d.method != "port-scan") {
                h.discovery.push(DiscoveryEvidence {
                    method: "port-scan".into(),
                    detail: format!("{responsive} port(s) answered (open or closed)"),
                    rtt_ms: None,
                });
            }
        }
    }

    // ---- 6. Reverse DNS ------------------------------------------------------
    if opts.reverse_dns && !cancel.is_cancelled() {
        if let Some(m) = &monitor {
            m.phase("Reverse DNS", 0);
        }
        let lookup: Vec<IpAddr> = hosts
            .values()
            .filter(|h| h.status != HostStatus::NoResponse)
            .map(|h| h.ip)
            .collect();
        let names = discovery::reverse_dns(&lookup, Duration::from_secs(3)).await;
        let n = names.len();
        for (ip, name) in names {
            if let Some(h) = hosts.get_mut(&ip) {
                h.reverse_dns = Some(name);
            }
        }
        report.record(CheckRecord::new(
            "discovery",
            "reverse-dns",
            CheckStatus::Performed,
            format!("{} lookup(s), {n} PTR name(s) found", lookup.len()),
        ));
    } else {
        report.record(CheckRecord::new(
            "discovery",
            "reverse-dns",
            CheckStatus::Skipped,
            "disabled (--no-dns) or scan cancelled",
        ));
    }

    report.hosts = hosts.into_values().collect();
    report.completed = !cancel.is_cancelled();
    report.finished_at = Some(Utc::now());
    report.stats.probes_sent = engine
        .probes_sent
        .load(std::sync::atomic::Ordering::Relaxed);
    report.recompute_stats();
    report.stats.duration_secs = started.elapsed().as_secs_f64();

    ctx.audit.event(
        "scan_finish",
        json!({
            "report_id": report.id, "completed": report.completed, "probes": report.stats.probes_sent,
            "hosts_up": report.stats.hosts_up, "open_ports": report.stats.ports_open,
            "duration_secs": report.stats.duration_secs,
        }),
    );
    report
}

fn live_sink(pb: &ProgressBar, proto: &'static str, monitor: Option<Arc<Monitor>>) -> ResultSink {
    let pb = pb.clone();
    Arc::new(move |ip: IpAddr, r: &PortResult| {
        if let Some(m) = &monitor {
            m.probe(ip, r);
        }
        pb.inc(1);
        if r.state == PortState::Open {
            pb.println(format!("  open  {ip}:{}/{proto}", r.port));
        }
    })
}

fn merge_results(
    hosts: &mut BTreeMap<IpAddr, HostResult>,
    results: Vec<(IpAddr, PortResult)>,
    show_closed: bool,
) {
    for (ip, r) in results {
        if let Some(h) = hosts.get_mut(&ip) {
            h.port_counts.add(r.state);
            if r.state == PortState::Open || show_closed {
                h.ports.push(r);
            }
        }
    }
    for h in hosts.values_mut() {
        h.ports.sort_by_key(|p| (p.transport, p.port));
    }
}

fn progress_bar(total: u64, quiet: bool, label: &str) -> ProgressBar {
    let pb = if quiet {
        ProgressBar::hidden()
    } else {
        ProgressBar::with_draw_target(Some(total), ProgressDrawTarget::stderr())
    };
    pb.set_style(
        ProgressStyle::with_template(
            "{prefix:>4} [{bar:40.cyan/blue}] {pos}/{len} probes  {per_sec}  eta {eta}",
        )
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("=> "),
    );
    pb.set_prefix(label.to_string());
    pb
}

fn spinner(quiet: bool, msg: &str) -> ProgressBar {
    let pb = if quiet {
        ProgressBar::hidden()
    } else {
        ProgressBar::new_spinner()
    };
    pb.set_message(msg.to_string());
    pb.enable_steady_tick(Duration::from_millis(120));
    pb
}
