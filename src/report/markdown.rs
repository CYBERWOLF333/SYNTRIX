//! Markdown report.

use super::{host_label, not_shown, service_label};
use crate::model::{CheckStatus, ScanReport};
use std::fmt::Write;

pub fn render(r: &ScanReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# SYNTRIX Assessment Report\n");
    let _ = writeln!(o, "| Field | Value |\n|---|---|");
    let _ = writeln!(o, "| Report ID | `{}` |", r.id);
    let _ = writeln!(o, "| Engagement | {} |", esc(&r.scope.engagement));
    if let Some(a) = &r.scope.authorized_by {
        let _ = writeln!(o, "| Authorized by | {} |", esc(a));
    }
    if let Some(x) = &r.scope.reference {
        let _ = writeln!(o, "| Reference | {} |", esc(x));
    }
    let _ = writeln!(o, "| Started | {} |", r.started_at.to_rfc3339());
    if let Some(f) = r.finished_at {
        let _ = writeln!(o, "| Finished | {} |", f.to_rfc3339());
    }
    let _ = writeln!(
        o,
        "| Completed | {} |",
        if r.completed {
            "yes"
        } else {
            "**NO – interrupted, results partial**"
        }
    );
    let _ = writeln!(o, "| Profile | {} |", r.profile);
    let _ = writeln!(o, "| Targets | {} |", esc(&r.targets.join(", ")));
    let _ = writeln!(o, "| Tool | syntrix {} |\n", r.version);

    let s = &r.stats;
    let _ = writeln!(o, "## Summary\n");
    let _ = writeln!(
        o,
        "- Hosts up: **{}** / {}\n- Open ports: **{}**\n- Closed: {} · Filtered: {} · Open|filtered: {}\n- Probes sent: {} in {:.2}s\n",
        s.hosts_up,
        s.hosts_targeted,
        s.ports_open,
        s.ports_closed,
        s.ports_filtered,
        s.ports_open_filtered,
        s.probes_sent,
        s.duration_secs
    );

    let _ = writeln!(o, "## Hosts\n");
    for h in &r.hosts {
        let _ = writeln!(o, "### {}\n", esc(&host_label(h)));
        let _ = writeln!(o, "- Status: `{:?}`", h.status);
        for d in &h.discovery {
            let _ = writeln!(o, "- Evidence: `{}` – {}", d.method, esc(&d.detail));
        }
        if let Some(m) = &h.mac_address {
            let _ = writeln!(o, "- MAC: `{m}`");
        }
        if !h.ports.is_empty() {
            let _ = writeln!(
                o,
                "\n| Port | State | Reason | RTT | Certainty |\n|---|---|---|---|---|"
            );
            for p in &h.ports {
                let rtt = p
                    .rtt_ms
                    .map(|v| format!("{v:.1} ms"))
                    .unwrap_or_else(|| "–".into());
                let _ = writeln!(
                    o,
                    "| {}/{} | {} | {} | {} | {:?} |",
                    p.port,
                    p.transport,
                    p.state.as_str().replace('|', "\\|"),
                    esc(&p.reason),
                    rtt,
                    p.certainty
                );
            }
        }
        if h.ports.iter().any(|p| p.service.is_some()) {
            let _ = writeln!(
                o,
                "\n| Service endpoint | Identification | Evidence |\n|---|---|---|"
            );
            for p in &h.ports {
                if let Some(service) = &p.service {
                    let _ = writeln!(
                        o,
                        "| {}/{} | {} | {} |",
                        p.port,
                        p.transport,
                        service_cell(&service_label(service)),
                        service_cell(&service.evidence)
                    );
                }
            }
        }
        if let Some(ns) = not_shown(h) {
            let _ = writeln!(o, "\nNot shown: {}", ns.replace('|', "\\|"));
        }
        let _ = writeln!(o);
    }

    let _ = writeln!(o, "## Assessment Timeline and Check Provenance\n");
    let _ = writeln!(
        o,
        "| Time (UTC) | Engine | Check | Status | Detail |\n|---|---|---|---|---|"
    );
    for c in &r.checks {
        let st = match c.status {
            CheckStatus::Performed => "performed",
            CheckStatus::Skipped => "skipped",
            CheckStatus::Failed => "failed",
        };
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} |",
            c.at.format("%H:%M:%S"),
            c.engine,
            c.check,
            st,
            esc(&c.detail)
        );
    }
    o
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn service_cell(s: &str) -> String {
    // Peer-controlled banners, headers and certificate names are literal text,
    // never Markdown, HTML, images, or table delimiters.
    let mut cell = String::new();
    for c in s.chars() {
        match c {
            '<' | '>' | '&' | '|' | '`' | '[' | ']' | '!' | '\\' | '*' | '_' | '~' => {
                let _ = write!(cell, "&#{};", c as u32);
            }
            c if c.is_control() => cell.push(' '),
            _ => cell.push(c),
        }
    }
    cell
}
