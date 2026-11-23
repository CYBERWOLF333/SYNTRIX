//! Offline, evidence-based assessment of a saved scan. No network access or
//! active verification: version correlations are always suspected findings.

pub mod catalog;
mod identity;
mod intelligence;
pub mod model;
mod policy;
pub mod version;

use self::catalog::Catalog;
use self::identity::Release;
use self::model::{
    AssessmentReport, Coverage, Endpoint, Evidence, Finding, FindingStatus, ScanSnapshot,
};
use crate::model::{Certainty, ScanReport, Transport};
use crate::net::preview_bytes;
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MIN_FINGERPRINT_CONFIDENCE: u8 = 90;
const MAX_FINDINGS: usize = 25_000;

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
            FindingStatus::Suspected => coverage.suspected += 1,
            FindingStatus::Informational => coverage.informational += 1,
        }
    }
    Ok(AssessmentReport {
        schema_version: 1,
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
        findings.push(Finding {
            id: advisory.cve.clone(),
            title: advisory.title.clone(),
            endpoint: observation.endpoint,
            status: FindingStatus::Suspected,
            severity: advisory.severity,
            confidence: observation
                .service
                .confidence
                .min(release.confidence_ceiling),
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
        });
    }
    Ok(())
}

pub(crate) fn read_scan_report(path: &Path) -> Result<ScanReport> {
    const MAX_REPORT_BYTES: usize = 64 * 1024 * 1024;
    let json = read_local_file(path, MAX_REPORT_BYTES)?;
    serde_json::from_slice(&json).with_context(|| format!("invalid scan report {}", path.display()))
}

fn read_local_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        meta.len() <= limit as u64,
        "{} exceeds {limit} bytes",
        path.display()
    );
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take((limit + 1) as u64).read_to_end(&mut bytes))
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests;
