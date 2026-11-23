//! Plain-text terminal report.

use super::{host_label, not_shown, service_label};
use crate::model::{HostStatus, ScanReport};
use std::fmt::Write;

pub fn render(r: &ScanReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "\nSYNTRIX {} report  id={}", r.version, r.id);
    let _ = writeln!(
        o,
        "Scope: {}  |  Profile: {}",
        r.scope.engagement, r.profile
    );
    if !r.completed {
        let _ = writeln!(o, "!! Scan was interrupted: results are INCOMPLETE");
    }
    for h in &r.hosts {
        let status = match h.status {
            HostStatus::Up => "up",
            HostStatus::NoResponse => "no response",
            HostStatus::NotChecked => "not checked",
        };
        let evidence: Vec<&str> = h.discovery.iter().map(|d| d.method.as_str()).collect();
        let _ = write!(o, "\nHost {}  [{status}", host_label(h));
        if !evidence.is_empty() {
            let _ = write!(o, " via {}", evidence.join(", "));
        }
        let _ = writeln!(o, "]");
        if let Some(mac) = &h.mac_address {
            let _ = writeln!(o, "  MAC: {mac}");
        }
        if h.port_counts.total() == 0 {
            continue;
        }
        if h.ports.is_empty() {
            let _ = writeln!(
                o,
                "  No open ports among {} scanned.",
                h.port_counts.total()
            );
        } else {
            let _ = writeln!(
                o,
                "  {:<11} {:<14} {:<18} {:>9}  CERTAINTY",
                "PORT", "STATE", "REASON", "RTT"
            );
            for p in &h.ports {
                let rtt = p
                    .rtt_ms
                    .map(|v| format!("{v:.1}ms"))
                    .unwrap_or_else(|| "-".into());
                let _ = writeln!(
                    o,
                    "  {:<11} {:<14} {:<18} {:>9}  {:?}",
                    format!("{}/{}", p.port, p.transport),
                    p.state.as_str(),
                    p.reason,
                    rtt,
                    p.certainty
                );
                if let Some(prev) = &p.response_preview {
                    let _ = writeln!(o, "  {:>11} response: {prev}", "");
                }
                if let Some(service) = &p.service {
                    let _ = writeln!(
                        o,
                        "  {:>11} service: {} — {}",
                        "",
                        service_label(service),
                        service.evidence
                    );
                }
            }
        }
        if let Some(ns) = not_shown(h) {
            let _ = writeln!(o, "  Not shown: {ns}");
        }
    }
    let s = &r.stats;
    let _ = writeln!(
        o,
        "\nSummary: {}/{} hosts up, {} open, {} closed, {} filtered, {} open|filtered; {} probes in {:.2}s",
        s.hosts_up,
        s.hosts_targeted,
        s.ports_open,
        s.ports_closed,
        s.ports_filtered,
        s.ports_open_filtered,
        s.probes_sent,
        s.duration_secs
    );
    o
}
