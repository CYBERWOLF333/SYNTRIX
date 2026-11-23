//! Reporting engine. Output format is selected by file extension.

pub mod bundle;
pub mod markdown;
pub mod terminal;

use crate::model::{ScanReport, ServiceFingerprint};
use anyhow::{Context, Result, bail};
use std::fmt::Write;
use std::path::Path;

pub(crate) fn service_label(s: &ServiceFingerprint) -> String {
    let mut label = format!("{} (confidence {}/100)", s.protocol, s.confidence);
    if let Some(http) = &s.http {
        let _ = write!(label, " · {} {}", http.version, http.status_code);
        if let Some(server) = http.headers.get("server").and_then(|v| v.first()) {
            let _ = write!(label, " · Server: {server}");
        }
    }
    if let Some(tls) = &s.tls {
        let _ = write!(label, " · {}", tls.version);
        if let Some(cert) = &tls.certificate {
            let _ = write!(label, " · Subject: {}", cert.subject);
        }
    }
    if let Some(version) = &s.version {
        let _ = write!(label, " · {version}");
    }
    if let Some(banner) = &s.banner {
        let _ = write!(label, " · {banner}");
    }
    label
}

pub fn to_json(report: &ScanReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Write the report to every requested path (`.json`, `.md`/`.markdown`).
pub fn write_outputs(report: &ScanReport, paths: &[std::path::PathBuf]) -> Result<()> {
    for p in paths {
        let body = match ext(p).as_deref() {
            Some("json") => to_json(report)?,
            Some("md" | "markdown") => markdown::render(report),
            other => bail!(
                "unsupported output format {:?} for {} (use .json or .md)",
                other.unwrap_or(""),
                p.display()
            ),
        };
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(p, body).with_context(|| format!("writing {}", p.display()))?;
    }
    Ok(())
}

/// Validate output paths before a scan starts, so a long scan does not fail at the end.
pub fn validate_output_paths(paths: &[std::path::PathBuf]) -> Result<()> {
    for p in paths {
        match ext(p).as_deref() {
            Some("json" | "md" | "markdown") => {}
            _ => bail!(
                "unsupported output format for {} (use .json or .md)",
                p.display()
            ),
        }
    }
    Ok(())
}

fn ext(p: &Path) -> Option<String> {
    p.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
}

pub(crate) fn host_label(h: &crate::model::HostResult) -> String {
    let mut s = h.ip.to_string();
    let mut names: Vec<&str> = h.hostnames.iter().map(String::as_str).collect();
    if let Some(r) = &h.reverse_dns
        && !names.contains(&r.as_str())
    {
        names.push(r);
    }
    if !names.is_empty() {
        s += &format!(" ({})", names.join(", "));
    }
    s
}

pub(crate) fn not_shown(h: &crate::model::HostResult) -> Option<String> {
    use crate::model::PortState::*;
    let shown = |st| h.ports.iter().filter(|p| p.state == st).count();
    let parts: Vec<String> = [
        (h.port_counts.closed.saturating_sub(shown(Closed)), "closed"),
        (
            h.port_counts.filtered.saturating_sub(shown(Filtered)),
            "filtered",
        ),
        (
            h.port_counts
                .open_filtered
                .saturating_sub(shown(OpenFiltered)),
            "open|filtered",
        ),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, l)| format!("{n} {l}"))
    .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}
