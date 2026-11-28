//! Offline, evidence-based assessment of a saved scan. No network access or
//! active verification. Version correlations are never "confirmed": an
//! upstream banner yields a *probable* match and a distribution build (which
//! may carry backported fixes) yields a *potential* match.

pub mod catalog;
mod identity;
mod intelligence;
pub mod links;
pub mod model;
mod policy;
pub mod version;

use self::catalog::Catalog;
use self::identity::Release;
use self::model::{
    AssessmentReport, Build, Coverage, Endpoint, Evidence, Finding, FindingStatus,
    IdentifiedRelease, ScanSnapshot,
};
use crate::document::{MAX_DOCUMENT_BYTES, read_local_file};
use crate::model::{Certainty, ScanReport, Transport};
use crate::net::preview_bytes;
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use std::collections::BTreeSet;
use std::path::Path;

const MIN_FINGERPRINT_CONFIDENCE: u8 = 90;
const MAX_FINDINGS: usize = 25_000;
/// Assessment schema written by this build. Version 2 added the
/// probable/potential tiers, explanations, fixed versions and release inventory.
pub const SCHEMA_VERSION: u32 = 2;

/// Whether an assessment document schema can be read by this build.
pub fn supported_schema(version: u32) -> bool {
    matches!(version, 1 | 2)
}

/// Classify a version-range match by the strength of the release identity.
pub(crate) fn release_status(build: &Build) -> FindingStatus {
    match build {
        Build::Upstream => FindingStatus::Probable,
        Build::Distribution(_) => FindingStatus::Potential,
    }
}

/// Confidence for a version match: the fingerprint, capped by how strongly the
/// banner identifies the product, and further capped for vendor builds.
fn release_confidence(observed: u8, release: &Release<'_>) -> u8 {
    let ceiling = match release.build {
        Build::Upstream => release.confidence_ceiling,
        Build::Distribution(_) => release.confidence_ceiling.min(40),
    };
    observed.min(ceiling)
}

fn explain(release: &Release<'_>, criterion: &str, source: &str) -> String {
    let build = match &release.build {
        Build::Upstream => "no distribution marker (upstream version semantics)".to_owned(),
        Build::Distribution(label) => format!(
            "distribution build '{label}' — the vendor may have backported the fix without changing the upstream version"
        ),
    };
    format!(
        "Observed {:?} '{}' → product {} version {}; {build}. {source} lists {criterion} as affected. \
         This is a version-only correlation: required modules, configuration and installed patches were not verified.",
        release.source,
        preview_bytes(release.advertisement.as_bytes(), 120),
        release.product_key,
        release.version_text,
    )
}

struct Observation<'a> {
    endpoint: Endpoint,
    service: &'a crate::model::ServiceFingerprint,
    scan: &'a ScanSnapshot,
}

/// Check only recorded observations; detector modules do not receive a scanner
/// or an active target context.
trait Detector {
    fn check(&self, observation: &Observation<'_>, out: &mut Vec<Finding>);
}

pub fn evaluate(report: &ScanReport, catalog: &Catalog) -> Result<AssessmentReport> {
    evaluate_inner(report, catalog, None)
}

pub fn evaluate_with_intelligence(
    report: &ScanReport,
    catalog: &Catalog,
    store: &crate::intel::store::Store,
) -> Result<AssessmentReport> {
    store.snapshot(|| {
        evaluate_inner(
            report,
            catalog,
            Some(intelligence::Intelligence::new(store)),
        )
    })
}

fn evaluate_inner(
    report: &ScanReport,
    catalog: &Catalog,
    mut intel: Option<intelligence::Intelligence<'_>>,
) -> Result<AssessmentReport> {
    ensure!(
        report.tool == "syntrix",
        "expected a saved SYNTRIX scan report"
    );
    ensure!(
        report
            .finished_at
            .is_none_or(|end| end >= report.started_at),
        "invalid scan time window"
    );
    let scan = ScanSnapshot {
        report_id: report.id,
        scope: report.scope.clone(),
        started_at: report.started_at,
        finished_at: report.finished_at,
        completed: report.completed,
    };
    let mut findings = Vec::new();
    let mut coverage = Coverage::default();
    let mut endpoints = BTreeSet::new();
    let detectors: [&dyn Detector; 2] = [&policy::TlsPolicy, &policy::ProtocolPolicy];
    for host in &report.hosts {
        for port in host.open_ports() {
            ensure!(
                port.port != 0 && endpoints.insert((host.ip, port.transport, port.port)),
                "duplicate or invalid open endpoint in scan report: {}:{}/{}",
                host.ip,
                port.port,
                port.transport
            );
            coverage.open_endpoints += 1;
            let Some(service) = &port.service else {
                continue;
            };
            if port.transport != Transport::Tcp
                || port.certainty != Certainty::Confirmed
                || !(MIN_FINGERPRINT_CONFIDENCE..=100).contains(&service.confidence)
            {
                continue;
            }
            coverage.fingerprints_assessed += 1;
            let observation = Observation {
                endpoint: Endpoint {
                    ip: host.ip,
                    port: port.port,
                    transport: port.transport,
                    protocol: service.protocol,
                },
                service,
                scan: &scan,
            };
            for detector in detectors {
                detector.check(&observation, &mut findings);
            }
            ensure!(
                findings.len() <= MAX_FINDINGS,
                "assessment exceeds {MAX_FINDINGS} findings; split the input report or narrow the catalog"
            );
            if let Some(release) = identity::release(service) {
                coverage.endpoints_with_comparable_release += 1;
                let start = findings.len();
                match_advisories(catalog, &release, &observation, &mut findings)?;
                if let Some(intel) = &mut intel {
                    intel.correlate(&release, &observation, &mut findings, start)?;
                }
                coverage.identified_releases.push(IdentifiedRelease {
                    endpoint: observation.endpoint,
                    cpe: release.cpe(),
                    product: release.product_key.to_owned(),
                    version: release.version_text.to_owned(),
                    build: release.build.clone(),
                    advertisement: preview_bytes(release.advertisement.as_bytes(), 255),
                    advisories_matched: findings.len() - start,
                });
            }
        }
    }
    if let Some(intel) = &mut intel {
        intel.annotate(&mut findings)?;
    }
    findings.sort_unstable_by(|a, b| {
        (a.endpoint.ip, a.endpoint.transport, a.endpoint.port, &a.id).cmp(&(
            b.endpoint.ip,
            b.endpoint.transport,
            b.endpoint.port,
            &b.id,
        ))
    });
    for finding in &findings {
        match finding.status {
            FindingStatus::Confirmed => coverage.confirmed += 1,
            FindingStatus::Probable => coverage.probable += 1,
            FindingStatus::Potential => coverage.potential += 1,
            FindingStatus::Informational => coverage.informational += 1,
        }
    }
    Ok(AssessmentReport {
        schema_version: SCHEMA_VERSION,
        assessed_at: Utc::now(),
        scan,
        catalog: catalog.summary.clone(),
        coverage,
        findings,
    })
}

fn match_advisories(
    catalog: &Catalog,
    release: &Release<'_>,
    observation: &Observation<'_>,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for (advisory, affected) in
        catalog.matches(release.product_key, release.scheme, release.version)
    {
        // A CVE can list overlapping alternatives. Retain the first matching
        // criterion in catalog order, not two findings for the same endpoint.
        if !seen.insert(&advisory.cve) {
            continue;
        }
        ensure!(
            findings.len() < MAX_FINDINGS,
            "assessment exceeds {MAX_FINDINGS} findings; split the input report or narrow the catalog"
        );
        let criterion = describe_criterion(affected);
        findings.push(Finding {
            id: advisory.cve.clone(),
            title: advisory.title.clone(),
            endpoint: observation.endpoint,
            status: release_status(&release.build),
            severity: advisory.severity,
            confidence: release_confidence(observation.service.confidence, release),
            evidence: Evidence::AdvertisedRelease {
                source: release.source,
                advertisement: preview_bytes(release.advertisement.as_bytes(), 255),
                observed_cpe: release.cpe(),
                affected: Box::new(affected.clone()),
                applicability_note: advisory.applicability_note.clone(),
            },
            remediation: advisory.remediation.clone(),
            reference: advisory.reference.clone(),
            intelligence: None,
            explanation: Some(explain(
                release,
                &criterion,
                &format!("Catalog advisory {}", advisory.cve),
            )),
            fixed_version: advisory.fixed_version.clone(),
            catalog_facts: Some(model::CatalogFacts {
                cvss: advisory.cvss.clone(),
                vendor_severity: advisory.vendor_severity.clone(),
                cisa_kev_date_added: advisory.cisa_kev_date_added,
                verified_on: advisory.verification.as_ref().map(|v| v.verified_on),
            }),
        });
    }
    Ok(())
}

/// `apache:http_server 2.4.49 ≤ v ≤ 2.4.50` style text for an affected entry.
pub(crate) fn describe_criterion(affected: &catalog::AffectedRelease) -> String {
    let fields: Vec<&str> = affected.cpe.split(':').collect();
    let product = format!(
        "{}:{}",
        fields.get(3).unwrap_or(&"?"),
        fields.get(4).unwrap_or(&"?")
    );
    let Some(r) = &affected.version_range else {
        let version = fields.get(5).unwrap_or(&"?");
        let update = fields.get(6).filter(|u| **u != "*").copied().unwrap_or("");
        return format!("{product} {version}{update} exactly");
    };
    let mut parts = Vec::new();
    if let Some(v) = &r.start_including {
        parts.push(format!("{v} ≤"));
    } else if let Some(v) = &r.start_excluding {
        parts.push(format!("{v} <"));
    }
    parts.push("v".into());
    if let Some(v) = &r.end_including {
        parts.push(format!("≤ {v}"));
    } else if let Some(v) = &r.end_excluding {
        parts.push(format!("< {v}"));
    }
    format!("{product} {}", parts.join(" "))
}

pub(crate) fn read_scan_report(path: &Path) -> Result<ScanReport> {
    let json = read_local_file(path, MAX_DOCUMENT_BYTES)?;
    serde_json::from_slice(&json).with_context(|| format!("invalid scan report {}", path.display()))
}

#[cfg(test)]
mod tests;
