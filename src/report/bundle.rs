//! Offline projections for report exports and the dashboard. Raw report input
//! is not copied wholesale: no command lines, bodies, raw UDP bytes, or cookies.

use crate::assess::model::{AssessmentReport, Evidence, Finding, ScanSnapshot};
use crate::cli::BundleArgs;
use crate::document::{self, MAX_DOCUMENT_BYTES};
use crate::{assess, audit_local, enumerate, risk};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Overview,
    Hosts,
    Ports,
    Inventory,
    Findings,
    Priorities,
    Audit,
    Checks,
}

impl Section {
    pub const ALL: [Self; 8] = [
        Self::Overview,
        Self::Hosts,
        Self::Ports,
        Self::Inventory,
        Self::Findings,
        Self::Priorities,
        Self::Audit,
        Self::Checks,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Hosts => "Hosts",
            Self::Ports => "Ports",
            Self::Inventory => "Inventory",
            Self::Findings => "Findings",
            Self::Priorities => "Priorities",
            Self::Audit => "Local audit",
            Self::Checks => "Checks",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Row {
    pub section: Section,
    pub subject: String,
    pub result: String,
    pub evidence: String,
    pub action: String,
}

#[derive(Debug, Serialize)]
pub struct View {
    pub schema_version: u32,
    pub scan_id: Uuid,
    pub start: DateTime<Utc>,
    pub finish: Option<DateTime<Utc>>,
    pub completed: bool,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Format {
    Json,
    Csv,
    Markdown,
    Html,
}

pub(crate) fn load(args: &BundleArgs) -> Result<View> {
    let scan = assess::read_scan_report(&args.scan)?;
    ensure!(scan.tool == "syntrix", "expected a saved SYNTRIX scan");
    let read = |path: &Path| document::read_json::<AssessmentReport>(path, MAX_DOCUMENT_BYTES);
    let assessment = args.findings.as_deref().map(read).transpose()?;
    let priorities: Option<risk::Report> = args
        .risk
        .as_deref()
        .map(|p| document::read_json(p, MAX_DOCUMENT_BYTES))
        .transpose()?;
    let audit: Option<audit_local::Report> = args
        .local_audit
        .as_deref()
        .map(|p| document::read_json(p, MAX_DOCUMENT_BYTES))
        .transpose()?;
    let inventory = enumerate::collect(&scan)?;
    if let Some(path) = &args.inventory {
        let supplied: enumerate::Report = document::read_json(path, MAX_DOCUMENT_BYTES)?;
        ensure!(
            supplied == inventory,
            "supplied inventory does not match recorded scan evidence"
        );
    }
    let same =
        |snap: &ScanSnapshot| snap.report_id == scan.id && snap.started_at == scan.started_at;
    ensure!(
        assessment
            .as_ref()
            .is_none_or(|r| assess::supported_schema(r.schema_version) && same(&r.scan)),
        "findings belong to a different scan or schema"
    );
    ensure!(
        priorities.as_ref().is_none_or(|r| r.schema_version == 1
            && same(&r.scan)
            && assessment
                .as_ref()
                .is_none_or(|a| a.assessed_at == r.assessed_at)),
        "priorities belong to a different scan, assessment or schema"
    );
    ensure!(
        audit.as_ref().is_none_or(|r| r.schema_version == 1),
        "unsupported local audit schema"
    );
    let redactor = Redactor::new();
    let mut view = View {
        schema_version: 1,
        scan_id: scan.id,
        start: scan.started_at,
        finish: scan.finished_at,
        completed: scan.completed,
        rows: vec![],
    };
    let mut push =
        |section, subject: &str, result: &str, evidence: &str, action: &str| -> Result<()> {
            ensure!(
                view.rows.len() < 200_000,
                "report exceeds the 200000-row export limit; split the assessment"
            );
            view.rows.push(Row {
                section,
                subject: redactor.text(subject, 256),
                result: redactor.text(result, 512),
                evidence: redactor.text(evidence, 4096),
                action: redactor.text(action, 1024),
            });
            Ok(())
        };
    push(
        Section::Overview,
        "Engagement",
        &scan.scope.engagement,
        &format!(
            "Authorization: {}; reference: {}; scope source: {}",
            scan.scope
                .authorized_by
                .as_deref()
                .unwrap_or("not recorded"),
            scan.scope.reference.as_deref().unwrap_or("not recorded"),
            scan.scope.source
        ),
        "",
    )?;
    push(
        Section::Overview,
        "Snapshot",
        if scan.completed {
            "Complete"
        } else {
            "Partial"
        },
        &format!(
            "{} • started {} • finished {} • {} hosts • {} open ports",
            scan.id,
            scan.started_at,
            scan.finished_at
                .map_or("not recorded".into(), |t| t.to_rfc3339()),
            scan.stats.hosts_targeted,
            scan.stats.ports_open
        ),
        "",
    )?;
    for host in &scan.hosts {
        let methods = host
            .discovery
            .iter()
            .map(|e| e.method.as_str())
            .take(32)
            .collect::<Vec<_>>()
            .join(", ");
        push(
            Section::Hosts,
            &host.ip.to_string(),
            &format!("{:?}", host.status),
            &format!(
                "Discovery: {methods}; open ports: {}; closed: {}; filtered: {}; UDP open|filtered: {}",
                host.port_counts.open,
                host.port_counts.closed,
                host.port_counts.filtered,
                host.port_counts.open_filtered
            ),
            "",
        )?;
        for port in &host.ports {
            let service = port
                .service
                .as_ref()
                .map(|s| {
                    format!(
                        "{} ({}% identification confidence)",
                        s.protocol, s.confidence
                    )
                })
                .unwrap_or_else(|| "unidentified".into());
            push(
                Section::Ports,
                &format!("{}/{}:{}", host.ip, port.transport, port.port),
                port.state.as_str(),
                &format!("{service}; {:?}; {}", port.certainty, port.reason),
                "",
            )?;
        }
    }
    push(
        Section::Inventory,
        "Coverage",
        &format!(
            "{}/{} recorded open endpoints decoded",
            inventory.entries.len(),
            inventory.coverage.open_endpoints
        ),
        &format!(
            "{} missing fingerprints; {} unsupported fingerprints",
            inventory.coverage.missing_fingerprints, inventory.coverage.unsupported_fingerprints
        ),
        "",
    )?;
    for entry in &inventory.entries {
        let detail = entry
            .facts
            .iter()
            .take(64)
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("; ");
        push(
            Section::Inventory,
            &format!("{}/{}:{}", entry.ip, entry.transport, entry.port),
            &format!(
                "{} ({}% identification confidence)",
                entry.protocol, entry.confidence
            ),
            &detail,
            "",
        )?;
    }
    if let Some(r) = &assessment {
        push(
            Section::Overview,
            "Offline assessment",
            &r.assessed_at.to_rfc3339(),
            &format!(
                "Catalog {}@{} ({} advisories); {} confirmed, {} probable, {} potential, {} informational",
                r.catalog.id,
                r.catalog.revision,
                r.catalog.advisory_count,
                r.coverage.confirmed,
                r.coverage.probable,
                r.coverage.potential,
                r.coverage.informational
            ),
            "",
        )?;
        for f in &r.findings {
            finding_row(f, &mut push)?;
        }
    } else if priorities.is_none() {
        push(
            Section::Findings,
            "Vulnerability assessment",
            "Not supplied",
            "No absence-of-vulnerability conclusion can be drawn.",
            "",
        )?;
    }
    if let Some(priorities) = &priorities {
        let distribution = priorities
            .distribution
            .iter()
            .map(|(p, n)| format!("{p:?}: {n}"))
            .collect::<Vec<_>>()
            .join(" · ");
        push(
            Section::Priorities,
            "Distribution",
            &distribution,
            &format!(
                "{} prioritized findings across {} assets; computed {}",
                priorities.items.len(),
                priorities.assets.len(),
                priorities.generated_at
            ),
            "",
        )?;
        for item in &priorities.items {
            let f = item
                .observations
                .first()
                .ok_or_else(|| anyhow::anyhow!("risk item has no observations"))?;
            if assessment.is_none() {
                for f in &item.observations {
                    finding_row(f, &mut push)?;
                }
            }
            let factors = item
                .factors
                .iter()
                .take(32)
                .map(|f| format!("{} ({:+})", f.reason, f.points))
                .collect::<Vec<_>>()
                .join("; ");
            push(
                Section::Priorities,
                &format!(
                    "{} · {} {}:{}",
                    item.id, f.endpoint.ip, f.endpoint.transport, f.endpoint.port
                ),
                &format!(
                    "{:?} {}/100 — {:?} fix status",
                    item.priority, item.score, item.fix
                ),
                &factors,
                &item.next_step,
            )?;
        }
    }
    if let Some(audit) = &audit {
        push(
            Section::Audit,
            "Separate local audit",
            &audit.scope.engagement,
            &format!(
                "{} on {}; {}–{}",
                audit.id, audit.target, audit.started_at, audit.finished_at
            ),
            "",
        )?;
        for check in &audit.checks {
            push(
                Section::Audit,
                &check.id,
                &format!("{:?}", check.status),
                &format!("{} · {}", check.at, check.source),
                "",
            )?;
        }
        for f in &audit.findings {
            push(
                Section::Audit,
                &f.check,
                &format!("{:?} / {:?}", f.status, f.severity),
                &f.title,
                &f.remediation,
            )?;
        }
    }
    for check in &scan.checks {
        push(
            Section::Checks,
            &format!("{}/{}", check.engine, check.check),
            &format!("{:?}", check.status),
            &format!("{} · {}", check.at, check.detail),
            "",
        )?;
    }
    Ok(view)
}

fn finding_row(
    f: &Finding,
    push: &mut impl FnMut(Section, &str, &str, &str, &str) -> Result<()>,
) -> Result<()> {
    let mut evidence = match &f.evidence {
        Evidence::CertificateValidity {
            sha256,
            not_before,
            not_after,
        } => format!("Certificate SHA-256 {sha256}; valid {not_before}–{not_after}"),
        Evidence::NegotiatedTls {
            version,
            cipher_suite,
        } => format!("Negotiated TLS version {version}, cipher {cipher_suite}"),
        Evidence::SshIdentification { announcement } => format!(
            "SSH identification protocol: {}",
            announcement.split('-').nth(1).unwrap_or("unknown")
        ),
        Evidence::PlainHttp {
            http_version,
            status_code,
        } => format!("Cleartext {http_version} status {status_code}"),
        Evidence::AdvertisedRelease {
            source,
            observed_cpe,
            affected,
            applicability_note,
            ..
        } => format!(
            "{source:?}; observed {observed_cpe}; criteria {} {}; {}",
            affected.cpe,
            serde_json::to_string(&affected.version_range)?,
            applicability_note
                .as_deref()
                .unwrap_or("version-only inference")
        ),
    };
    if let Some(url) = f.reference.as_deref().and_then(reference) {
        evidence.push_str(&format!("; advisory: {url}"));
    }
    if let Some(intel) = &f.intelligence {
        evidence.push_str(match intel.in_cached_kev {
            Some(true) => "; CISA KEV: listed",
            Some(false) => "; CISA KEV: not listed in cache",
            None => "; CISA KEV: unknown",
        });
        for c in intel.citations.iter().take(16) {
            evidence.push_str(&format!("; {:?} {}", c.source, c.record_id));
            if let Some(url) = reference(&c.url) {
                evidence.push_str(&format!(" {url}"));
            }
            if let Some(score) = &c.cvss {
                evidence.push_str(&format!(
                    " CVSS {} baseline {}",
                    score.version,
                    score.base_score.map_or("unknown".into(), |n| n.to_string())
                ));
            }
        }
    } else {
        evidence.push_str("; CISA KEV: unknown");
    }
    push(
        Section::Findings,
        &format!(
            "{} · {} {}:{}",
            f.id, f.endpoint.ip, f.endpoint.transport, f.endpoint.port
        ),
        &format!(
            "{:?} / {:?}, confidence {}/100 — {}",
            f.status, f.severity, f.confidence, f.title
        ),
        &evidence,
        &f.remediation,
    )
}

fn reference(raw: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(raw).ok()?;
    let host = url.host_str()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || host.contains("exploit-db")
    {
        return None;
    }
    let cve = if matches!(host, "www.cve.org" | "cve.org") && url.path() == "/CVERecord" {
        url.query_pairs()
            .find(|(key, _)| key == "id")
            .and_then(|(_, v)| crate::intel::model::normalize_cve(&v))
    } else {
        None
    };
    url.set_query(None);
    url.set_fragment(None);
    if let Some(cve) = cve {
        url.query_pairs_mut().append_pair("id", &cve);
    }
    Some(url.to_string())
}

pub(crate) struct Redactor(Vec<String>);
impl Redactor {
    pub fn new() -> Self {
        Self(
            ["NVD_API_KEY", "GITHUB_TOKEN"]
                .into_iter()
                .filter_map(|k| std::env::var(k).ok())
                .filter(|v| !v.is_empty())
                .collect(),
        )
    }
    pub fn text(&self, text: &str, max: usize) -> String {
        let mut s = text.to_owned();
        for known in &self.0 {
            s = s.replace(known, "[redacted]");
        }
        let lower = s.to_ascii_lowercase();
        if [
            "authorization:",
            "bearer ",
            "set-cookie:",
            "password=",
            "token=",
            "api_key=",
            "apikey=",
            "begin private key",
            "github_pat_",
            "ghp_",
        ]
        .iter()
        .any(|key| lower.contains(key))
        {
            return "[redacted credential-like text]".into();
        }
        let mut chars = s.chars();
        let mut out: String = chars
            .by_ref()
            .take(max)
            .map(|c| {
                if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        if chars.next().is_some() {
            out.push('…');
        }
        out
    }
}

pub fn write(out: &mut dyn Write, view: &View, format: Format) -> Result<()> {
    match format {
        Format::Json => {
            serde_json::to_writer_pretty(&mut *out, view)?;
            writeln!(out)?;
        }
        Format::Csv => {
            writeln!(out, "section,subject,result,evidence,action\r")?;
            for row in &view.rows {
                writeln!(out, "{}\r", cells(row).map(csv).join(","))?;
            }
        }
        Format::Markdown => {
            writeln!(
                out,
                "# SYNTRIX assessment\n\nScan `{}`{}\n",
                view.scan_id,
                if view.completed { "" } else { " (partial)" }
            )?;
            for section in Section::ALL {
                if !view.rows.iter().any(|r| r.section == section) {
                    continue;
                }
                writeln!(
                    out,
                    "## {}\n\n| Subject | Result | Evidence | Recommended action |\n|---|---|---|---|",
                    section.name()
                )?;
                for row in view.rows.iter().filter(|r| r.section == section) {
                    let [_, a, b, c, d] = cells(row).map(markdown);
                    writeln!(out, "| {a} | {b} | {c} | {d} |")?;
                }
                writeln!(out)?;
            }
        }
        Format::Html => {
            writeln!(
                out,
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>SYNTRIX assessment</title><style>body{{font:16px system-ui,sans-serif;max-width:90rem;margin:2rem auto;padding:0 1rem;color:#172132;background:#f6f8fb}}table{{width:100%;border-collapse:collapse;background:white;overflow-wrap:anywhere}}td,th{{padding:.55rem;text-align:left;border:1px solid #c9d3e0;vertical-align:top}}th{{background:#183b64;color:white}}h2{{margin-top:2rem}}tr:nth-child(even){{background:#eef3fa}}</style></head><body><main><h1>SYNTRIX assessment</h1><p>Scan {}{}</p>",
                view.scan_id,
                if view.completed { "" } else { " — partial" }
            )?;
            for section in Section::ALL {
                if !view.rows.iter().any(|r| r.section == section) {
                    continue;
                }
                writeln!(
                    out,
                    "<section><h2>{}</h2><table><thead><tr><th>Subject</th><th>Result</th><th>Evidence</th><th>Recommended action</th></tr></thead><tbody>",
                    section.name()
                )?;
                for row in view.rows.iter().filter(|r| r.section == section) {
                    let [_, a, b, c, d] = cells(row).map(html);
                    writeln!(
                        out,
                        "<tr><td>{a}</td><td>{b}</td><td>{c}</td><td>{d}</td></tr>"
                    )?;
                }
                writeln!(out, "</tbody></table></section>")?;
            }
            writeln!(out, "</main></body></html>")?;
        }
    }
    Ok(())
}

fn cells(row: &Row) -> [&str; 5] {
    [
        row.section.name(),
        &row.subject,
        &row.result,
        &row.evidence,
        &row.action,
    ]
}
fn csv(s: &str) -> String {
    let prefix = if s.trim_start().starts_with(['=', '+', '-', '@']) {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", s.replace('"', "\"\""))
}
fn markdown(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_punctuation() && c != '.' {
                format!("&#{};", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}
fn html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_cells_cannot_be_html_markup_or_spreadsheet_formulae() {
        assert_eq!(html("<img>&"), "&lt;img&gt;&amp;");
        assert_eq!(csv("  =2+2"), "\"'  =2+2\"");
        assert!(!markdown("|<script>").contains('|'));
        assert!(reference("https://user:secret@example.org/?token=secret").is_none());
        assert_eq!(
            reference("https://example.org/advisory?token=secret").as_deref(),
            Some("https://example.org/advisory")
        );
        assert_eq!(
            Redactor(vec!["test-private".into()]).text("from test-private", 100),
            "from [redacted]"
        );
    }
}
