//! Host discovery engine.
//!
//! Methods, in order:
//! 1. ICMP echo (unprivileged ping sockets) — skipped and recorded if unavailable.
//! 2. TCP "ping": connect to a few common ports; open *or* closed proves liveness.
//! 3. ARP neighbour table — on-link hosts resolved during 1–2 (with MAC address).
//!
//! A host without positive evidence is reported as `no_response`, never as
//! "down": firewalls can drop every discovery probe.

pub mod arp;
pub mod icmp;

use crate::model::{CheckRecord, CheckStatus, DiscoveryEvidence};
use crate::scan::ScanEngine;
use crate::scan::tcp::{self, ProbeOutcome};
use futures::stream::{self, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Ports used for TCP ping (web, SSH, SMB, RDP, alt-web).
pub const TCP_PING_PORTS: &[u16] = &[80, 443, 22, 445, 3389, 8080];

#[derive(Debug, Default)]
pub struct DiscoveryOutcome {
    pub evidence: HashMap<IpAddr, Vec<DiscoveryEvidence>>,
    pub macs: HashMap<IpAddr, String>,
    pub checks: Vec<CheckRecord>,
}

impl DiscoveryOutcome {
    pub fn is_up(&self, ip: &IpAddr) -> bool {
        self.evidence.get(ip).is_some_and(|v| !v.is_empty())
    }
}

pub async fn discover(engine: &ScanEngine, hosts: &[IpAddr]) -> DiscoveryOutcome {
    let mut out = DiscoveryOutcome::default();
    let timeout = engine.tuning.host_discovery_timeout;
    let conc = engine.tuning.max_concurrency.clamp(1, 256);

    // ---- 1. ICMP echo ------------------------------------------------------
    let want_v4 = hosts.iter().any(IpAddr::is_ipv4);
    let want_v6 = hosts.iter().any(IpAddr::is_ipv6);
    let v4_ok = !want_v4 || icmp::available(false).is_ok();
    let v6_ok = !want_v6 || icmp::available(true).is_ok();
    let icmp_targets: Vec<IpAddr> = hosts
        .iter()
        .copied()
        .filter(|ip| if ip.is_ipv4() { v4_ok } else { v6_ok })
        .collect();
    if !v4_ok || !v6_ok {
        out.checks.push(CheckRecord::new(
            "discovery",
            "icmp-echo",
            CheckStatus::Skipped,
            format!(
                "unprivileged ICMP sockets unavailable for {} (check net.ipv4.ping_group_range or run with CAP_NET_RAW)",
                match (v4_ok, v6_ok) {
                    (false, false) => "IPv4 and IPv6",
                    (false, true) => "IPv4",
                    _ => "IPv6",
                }
            ),
        ));
    }
    if !icmp_targets.is_empty() {
        let mut results = stream::iter(icmp_targets.iter().copied())
            .map(|ip| async move { (ip, icmp::echo_paced(ip, timeout, 2, engine).await) })
            .buffer_unordered(conc);
        let mut replies = 0;
        let mut errors = 0;
        let mut finished = 0;
        loop {
            let next = tokio::select! {biased;_ = engine.cancel.cancelled()=>break, item=results.next()=>item};
            let Some((ip, r)) = next else { break };
            finished += 1;
            match r {
                Ok(icmp::EchoResult::Reply(rtt)) => {
                    replies += 1;
                    out.evidence.entry(ip).or_default().push(DiscoveryEvidence {
                        method: "icmp-echo".into(),
                        detail: "echo reply received".into(),
                        rtt_ms: Some(rtt.as_secs_f64() * 1000.0),
                    });
                }
                Ok(icmp::EchoResult::Unreachable(e)) => {
                    tracing::debug!("{ip}: ICMP unreachable: {e}")
                }
                Ok(icmp::EchoResult::NoReply) => {}
                Err(e) => {
                    errors += 1;
                    tracing::debug!("{ip}: ICMP error: {e}");
                }
            }
        }
        out.checks.push(CheckRecord::new(
            "discovery",
            "icmp-echo",
            if engine.cancel.is_cancelled() {
                CheckStatus::Failed
            } else {
                CheckStatus::Performed
            },
            format!(
                "{finished}/{} hosts completed; {replies} replied, {errors} local error(s)",
                icmp_targets.len()
            ),
        ));
    }

    // ---- 2. TCP ping (hosts not yet confirmed) ------------------------------
    let pending: Vec<IpAddr> = hosts.iter().copied().filter(|ip| !out.is_up(ip)).collect();
    if pending.is_empty() {
        out.checks.push(CheckRecord::new(
            "discovery",
            "tcp-ping",
            CheckStatus::Skipped,
            "all targets already confirmed by ICMP echo",
        ));
    } else if engine.cancel.is_cancelled() {
        out.checks.push(CheckRecord::new(
            "discovery",
            "tcp-ping",
            CheckStatus::Skipped,
            "scan cancelled",
        ));
    } else {
        let pairs = TCP_PING_PORTS
            .iter()
            .flat_map(|&port| pending.iter().map(move |&ip| (ip, port)));
        let graceful = engine.tuning.graceful_close;
        let mut results = stream::iter(pairs)
            .map(|(ip, port)| async move {
                if !engine.paced().await {
                    return None;
                }
                engine.probes_sent.fetch_add(1, Ordering::Relaxed);
                Some((
                    ip,
                    port,
                    tcp::probe(SocketAddr::new(ip, port), timeout, graceful).await,
                ))
            })
            .buffer_unordered(conc);
        let mut found = 0;
        let mut finished = 0;
        loop {
            let row = tokio::select! {biased;_=engine.cancel.cancelled()=>break,item=results.next()=>item};
            let Some(row) = row else { break };
            let Some((ip, port, r)) = row else { continue };
            finished += 1;
            let (detail, rtt) = match r {
                ProbeOutcome::Open { rtt } => (format!("tcp/{port} accepted connection"), rtt),
                ProbeOutcome::Closed { rtt } => (format!("tcp/{port} answered with RST"), rtt),
                _ => continue,
            };
            let ev = out.evidence.entry(ip).or_default();
            if ev.iter().all(|e| e.method != "tcp-ping") {
                found += 1;
                ev.push(DiscoveryEvidence {
                    method: "tcp-ping".into(),
                    detail,
                    rtt_ms: Some(rtt.as_secs_f64() * 1000.0),
                });
            }
        }
        out.checks.push(CheckRecord::new(
            "discovery",
            "tcp-ping",
            if engine.cancel.is_cancelled() {
                CheckStatus::Failed
            } else {
                CheckStatus::Performed
            },
            format!(
                "{finished} TCP checks completed across {} candidate hosts; {found} answered",
                pending.len()
            ),
        ));
    }

    // ---- 3. ARP neighbour table ---------------------------------------------
    match arp::read_table() {
        Ok(table) => {
            let mut found = 0;
            for ip in hosts {
                let IpAddr::V4(v4) = ip else { continue };
                if let Some(n) = table.get(v4) {
                    found += 1;
                    out.macs.insert(*ip, n.mac.clone());
                    out.evidence
                        .entry(*ip)
                        .or_default()
                        .push(DiscoveryEvidence {
                            method: "arp-neighbor".into(),
                            detail: format!("complete ARP entry {} on {}", n.mac, n.device),
                            rtt_ms: None,
                        });
                }
            }
            out.checks.push(CheckRecord::new(
                "discovery",
                "arp-neighbor-table",
                CheckStatus::Performed,
                format!("{found} target(s) present in kernel ARP table (IPv4 on-link only)"),
            ));
        }
        Err(e) => out.checks.push(CheckRecord::new(
            "discovery",
            "arp-neighbor-table",
            CheckStatus::Skipped,
            format!("/proc/net/arp unreadable: {e}"),
        )),
    }

    // Loopback addresses are local by definition.
    for ip in hosts.iter().filter(|ip| ip.is_loopback()) {
        if !out.is_up(ip) {
            out.evidence
                .entry(*ip)
                .or_default()
                .push(DiscoveryEvidence {
                    method: "local".into(),
                    detail: "loopback address".into(),
                    rtt_ms: None,
                });
        }
    }
    out
}

/// Reverse-DNS lookups for many hosts with bounded concurrency.
pub async fn reverse_dns(hosts: &[IpAddr], timeout: Duration) -> HashMap<IpAddr, String> {
    stream::iter(hosts.to_vec())
        .map(|ip| async move { (ip, crate::net::dns::reverse(ip, timeout).await) })
        .buffer_unordered(32)
        .filter_map(|(ip, n)| async move { n.map(|n| (ip, n)) })
        .collect()
        .await
}
