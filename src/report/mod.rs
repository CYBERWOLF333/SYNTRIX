//! Reporting engine. Output format is selected by file extension.

pub mod bundle;
pub mod markdown;
pub mod terminal;

use crate::model::{ScanReport, ServiceFingerprint};
use anyhow::{Context, Result, bail};
use std::fmt::Write;
use std::io::Write as _;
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
    validate_output_paths(paths)?;
    for path in paths {
        // Keep the previous report until an entire new snapshot has been
        // written. Renaming does not truncate another file aliased by a link.
        let parent = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(".syntrix-{}.tmp", uuid::Uuid::new_v4()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&temporary)
            .with_context(|| format!("creating temporary report for {}", path.display()))?;
        let result = (|| -> Result<()> {
            let mut writer = std::io::BufWriter::new(file);
            if ext(path).as_deref() == Some("json") {
                serde_json::to_writer_pretty(&mut writer, report)?;
            } else {
                writer.write_all(markdown::render(report).as_bytes())?;
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
            std::fs::rename(&temporary, path)
                .with_context(|| format!("publishing {}", path.display()))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result?;
    }
    Ok(())
}

/// Validate output paths before a scan starts, so a long scan does not fail at the end.
pub fn validate_output_paths(paths: &[std::path::PathBuf]) -> Result<()> {
    for p in paths {
        match std::fs::symlink_metadata(p) {
            Ok(m) if !m.is_file() => bail!("output path {} is not a regular file", p.display()),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("checking output {}", p.display()));
            }
            _ => {}
        }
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
