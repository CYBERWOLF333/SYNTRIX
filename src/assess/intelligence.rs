//! Correlate validated upstream application versions with a read-only cache.

use super::Observation;
use super::catalog::AffectedRelease;
use super::identity::Release;
use super::model::{CachedCitation, Evidence, Finding, IntelligenceEvidence, Severity};
use super::version::{Interval, VersionScheme};
use crate::intel::model::{Cvss, Product, Record, RecordStatus, Source, normalize_cve};
use crate::intel::store::Store;
use crate::net::preview_bytes;
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Intelligence<'a> {
    store: &'a Store,
    products: BTreeMap<&'static str, Vec<Candidate>>,
    cves: BTreeMap<String, AdvisoryContext>,
}

struct AdvisoryContext {
    rejected: bool,
    evidence: IntelligenceEvidence,
}

struct Candidate {
    cve: String,
    title: Option<String>,
    severity: Severity,
    reference: String,
    affected: AffectedRelease,
    interval: Interval,
    /// An exclusive upper bound in NVD data is the first fixed release.
    fixed: Option<String>,
}

impl<'a> Intelligence<'a> {
    pub(super) fn new(store: &'a Store) -> Self {
        Self {
            store,
            products: BTreeMap::new(),
            cves: BTreeMap::new(),
        }
    }

    pub(super) fn correlate(
        &mut self,
        release: &Release<'_>,
        observation: &Observation<'_>,
        findings: &mut Vec<Finding>,
        start: usize,
    ) -> Result<()> {
        let candidates = match self.products.entry(release.product_key) {
            std::collections::btree_map::Entry::Occupied(found) => found.into_mut(),
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(compiled(self.store, release.product_key, release.scheme)?)
            }
        };
        let mut seen: BTreeSet<String> = findings[start..].iter().map(|f| f.id.clone()).collect();
        for candidate in candidates
            .iter()
            .filter(|c| c.interval.contains(release.version))
        {
            if !seen.insert(candidate.cve.clone()) {
                continue;
            }
            let context = context(self.store, &mut self.cves, &candidate.cve)?;
            if context.rejected {
                continue;
            }
            ensure!(
                findings.len() < super::MAX_FINDINGS,
                "assessment exceeds {} findings; split the input report",
                super::MAX_FINDINGS
            );
            let criterion = super::describe_criterion(&candidate.affected);
            findings.push(Finding {
                id:candidate.cve.clone(),
                title:candidate.title.clone().unwrap_or_else(||"Version match to a cached NVD advisory".into()),
                endpoint:observation.endpoint,status:super::release_status(&release.build),severity:candidate.severity,
                confidence:super::release_confidence(observation.service.confidence, release),
                evidence:Evidence::AdvertisedRelease {
                    source:release.source, advertisement:preview_bytes(release.advertisement.as_bytes(),255),observed_cpe:release.cpe(),
                    affected:Box::new(candidate.affected.clone()),
                    applicability_note:Some("Cached NVD CPE and version evidence only; installed fixes and runtime prerequisites are unverified.".into()),
                },
                remediation:"Verify the installed product, vendor backports and advisory applicability. Follow the vendor's security guidance and install a supported fixed package if affected.".into(),
                reference:Some(candidate.reference.clone()),
                intelligence:None,
                explanation:Some(super::explain(release,&criterion,&format!("Cached NVD record {}",candidate.cve))),
                fixed_version:candidate.fixed.clone(),
                catalog_facts:None,
            });
        }
        Ok(())
    }

    pub(super) fn annotate(&mut self, findings: &mut [Finding]) -> Result<()> {
        for finding in findings {
            if let Some(cve) = normalize_cve(&finding.id) {
                let data = &context(self.store, &mut self.cves, &cve)?.evidence;
                if data.in_cached_kev.is_some() || !data.citations.is_empty() {
                    finding.intelligence = Some(data.clone());
                }
            }
        }
        Ok(())
    }
}

fn context<'a>(
    store: &Store,
    entries: &'a mut BTreeMap<String, AdvisoryContext>,
    cve: &str,
) -> Result<&'a AdvisoryContext> {
    Ok(match entries.entry(cve.to_owned()) {
        std::collections::btree_map::Entry::Occupied(found) => found.into_mut(),
        std::collections::btree_map::Entry::Vacant(slot) => {
            let records = store.search(cve)?;
            let rejected = records.iter().any(|r| {
                matches!(r.source, Source::Cve | Source::Nvd)
                    && r.id == cve
                    && r.status == RecordStatus::Rejected
            });
            let citations = records
                .iter()
                .take(16)
                .map(|r| CachedCitation {
                    source: r.source,
                    record_id: r.id.clone(),
                    url: r.url.clone(),
                    status: r.status,
                    modified: r.modified,
                    cvss: best_score(r).cloned(),
                })
                .collect();
            let evidence = IntelligenceEvidence {
                in_cached_kev: store.known_exploited(cve)?,
                citations,
                citations_truncated: records.len() > 16,
            };
            slot.insert(AdvisoryContext { rejected, evidence })
        }
    })
}

fn compiled(store: &Store, product: &str, scheme: VersionScheme) -> Result<Vec<Candidate>> {
    let mut candidates = Vec::new();
    for record in store.candidates(product)? {
        if record.status != RecordStatus::Active
            || record.source != Source::Nvd
            || normalize_cve(&record.id).as_deref() != Some(record.id.as_str())
        {
            continue;
        }
        let severity = best_score(&record)
            .and_then(Cvss::severity)
            .or(record.severity)
            .unwrap_or(Severity::Unknown);
        for target in record.affected.iter().filter(|t| t.service_candidate) {
            let Product::Cpe { criteria, .. } = &target.product else {
                continue;
            };
            let version_range = match target.versions.ranges.as_slice() {
                [] => None,
                [only] => Some(only.clone()),
                _ => continue,
            };
            let affected = AffectedRelease {
                cpe: criteria.clone(),
                version_scheme: scheme,
                version_range,
            };
            // This rejects platform attributes, wildcard-only and mismatched
            // criteria, ambiguous qualifiers, and unsupported version syntax.
            let Ok((key, interval)) = affected.compile() else {
                continue;
            };
            if key == product {
                let fixed = affected
                    .version_range
                    .as_ref()
                    .and_then(|r| r.end_excluding.clone());
                candidates.push(Candidate {
                    fixed,
                    cve: record.id.clone(),
                    title: record.title.clone(),
                    severity,
                    reference: record.url.clone(),
                    affected,
                    interval,
                });
            }
        }
    }
    Ok(candidates)
}

fn best_score(record: &Record) -> Option<&Cvss> {
    record.cvss.iter().max_by_key(|s| {
        (
            s.base_score.is_some(),
            s.primary,
            match s.version.as_str() {
                "4.0" => 4,
                "3.1" => 3,
                "3.0" => 2,
                _ => 1,
            },
        )
    })
}
