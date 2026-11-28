//! Validate declarative advisory data before it can be used for matching.

use super::model::{CatalogSummary, Severity};
use super::read_local_file;
use super::version::{Interval, VersionRange, VersionScheme};
use crate::intel::model::Cvss;
use anyhow::{Context, Result, ensure};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_BYTES: usize = 16 * 1024 * 1024;

/// Adapter boundary for advisory sources. The engine consumes only validated
/// metadata; it has no source-specific transport, scripts or executable rules.
pub trait AdvisorySource {
    fn load(&self) -> Result<Catalog>;
}

pub enum OfflineSource<'a> {
    Bundled,
    File(&'a Path),
}

impl AdvisorySource for OfflineSource<'_> {
    fn load(&self) -> Result<Catalog> {
        match self {
            Self::Bundled => Catalog::from_json(include_bytes!("../../data/advisories.json"))
                .context("bundled advisory catalog"),
            Self::File(path) => Catalog::from_json(&read_local_file(path, MAX_BYTES)?)
                .with_context(|| format!("advisory catalog {}", path.display())),
        }
    }
}

/// Normalized interchange document, also usable by future advisory adapters.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogDocument {
    pub schema_version: u32,
    pub id: String,
    pub revision: String,
    pub advisories: Vec<AdvisoryDocument>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryDocument {
    pub cve: String,
    pub title: String,
    pub severity: Severity,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Service-side prerequisites that the fingerprint does not verify.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicability_note: Option<String>,
    /// Any one of these alternatives may match. Not a Boolean NVD configuration tree.
    pub affected: Vec<AffectedRelease>,
    /// First upstream release containing the fix, as stated by the vendor advisory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    /// Additional authoritative HTTPS references (vendor advisories, CVE record).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// CVSS v3.x metric copied from NVD at verification time. When present,
    /// `severity` must equal the qualitative rating of this base score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// The vendor's own rating (e.g. Apache "important"), which may differ from CVSS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_severity: Option<String>,
    /// Date the CVE was added to the CISA KEV catalog, as recorded by NVD at verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cisa_kev_date_added: Option<NaiveDate>,
    /// Where and when the entry was checked against authoritative sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub verified_on: NaiveDate,
    /// Authoritative sources consulted (HTTPS URLs).
    pub sources: Vec<String>,
    /// Disagreements between sources or other caveats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedRelease {
    /// CPE 2.3 formatted application name, with literal vendor/product fields.
    pub cpe: String,
    pub version_scheme: VersionScheme,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_range: Option<VersionRange>,
}

pub struct Catalog {
    pub(super) summary: CatalogSummary,
    advisories: Vec<AdvisoryDocument>,
    by_product: BTreeMap<String, Vec<IndexedRelease>>,
}

struct IndexedRelease {
    advisory: usize,
    target: usize,
    interval: Interval,
}

impl Catalog {
    pub fn from_json(json: &[u8]) -> Result<Self> {
        ensure!(json.len() <= MAX_BYTES, "catalog exceeds {MAX_BYTES} bytes");
        Self::compile(serde_json::from_slice(json).context("invalid normalized catalog JSON")?)
    }

    pub fn compile(document: CatalogDocument) -> Result<Self> {
        ensure!(
            document.schema_version == 1,
            "unsupported advisory catalog schema version"
        );
        ensure!(
            token(&document.id) && token(&document.revision),
            "invalid catalog id or revision"
        );
        ensure!(
            document.advisories.len() <= 50_000,
            "catalog has too many advisories"
        );
        let mut cves = BTreeSet::new();
        let mut by_product: BTreeMap<String, Vec<IndexedRelease>> = BTreeMap::new();
        for (idx, advisory) in document.advisories.iter().enumerate() {
            ensure!(valid_cve(&advisory.cve), "invalid CVE ID at advisory {idx}");
            ensure!(
                cves.insert(&advisory.cve),
                "duplicate advisory {}",
                advisory.cve
            );
            ensure!(
                !matches!(
                    advisory.severity,
                    Severity::Informational | Severity::Unknown
                ),
                "{} requires an advisory severity",
                advisory.cve
            );
            ensure!(
                valid_text(&advisory.title, 256)
                    && valid_text(&advisory.remediation, 2048)
                    && advisory
                        .applicability_note
                        .as_ref()
                        .is_none_or(|s| valid_text(s, 2048)),
                "{} requires bounded title/remediation text without control characters",
                advisory.cve
            );
            ensure!(
                advisory.references.len() <= 16,
                "{} has too many references",
                advisory.cve
            );
            for url in advisory.reference.iter().chain(&advisory.references) {
                ensure!(
                    url.len() <= 1024
                        && url.strip_prefix("https://").is_some_and(|s| !s.is_empty())
                        && !url.chars().any(|c| c.is_whitespace() || c.is_control()),
                    "{} has an invalid HTTPS advisory reference",
                    advisory.cve
                );
            }
            if let Some(cvss) = &advisory.cvss {
                ensure!(
                    matches!(cvss.version.as_str(), "3.0" | "3.1")
                        && cvss.vector.starts_with(&format!("CVSS:{}/", cvss.version))
                        && cvss.vector.len() <= 128
                        && cvss.base_score.is_some_and(|s| (0.0..=10.0).contains(&s)),
                    "{} has an invalid CVSS v3 metric",
                    advisory.cve
                );
                ensure!(
                    cvss.severity() == Some(advisory.severity),
                    "{} severity {:?} disagrees with its CVSS base score",
                    advisory.cve,
                    advisory.severity
                );
            }
            ensure!(
                advisory
                    .vendor_severity
                    .as_ref()
                    .is_none_or(|v| valid_text(v, 32)),
                "{} has an invalid vendor severity",
                advisory.cve
            );
            if let Some(v) = &advisory.verification {
                ensure!(
                    !v.sources.is_empty()
                        && v.sources.len() <= 16
                        && v.sources
                            .iter()
                            .all(|u| u.starts_with("https://") && u.len() <= 1024)
                        && v.notes.as_ref().is_none_or(|n| valid_text(n, 2048)),
                    "{} has invalid verification metadata",
                    advisory.cve
                );
            }
            ensure!(
                advisory
                    .fixed_version
                    .as_ref()
                    .is_none_or(|v| v.len() <= 40 && token(v)),
                "{} has an invalid fixed_version",
                advisory.cve
            );
            ensure!(
                (1..=64).contains(&advisory.affected.len()),
                "{} must have 1–64 affected releases/ranges",
                advisory.cve
            );
            for (target, affected) in advisory.affected.iter().enumerate() {
                let (product, interval) = affected
                    .compile()
                    .with_context(|| format!("{} affected entry {}", advisory.cve, target + 1))?;
                by_product.entry(product).or_default().push(IndexedRelease {
                    advisory: idx,
                    target,
                    interval,
                });
            }
        }
        Ok(Self {
            summary: CatalogSummary {
                id: document.id,
                revision: document.revision,
                advisory_count: document.advisories.len(),
            },
            advisories: document.advisories,
            by_product,
        })
    }

    pub(super) fn matches(
        &self,
        key: &str,
        scheme: VersionScheme,
        version: super::version::Version,
    ) -> impl Iterator<Item = (&AdvisoryDocument, &AffectedRelease)> {
        self.by_product
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(move |entry| {
                let advisory = &self.advisories[entry.advisory];
                let affected = &advisory.affected[entry.target];
                (affected.version_scheme == scheme && entry.interval.contains(version))
                    .then_some((advisory, affected))
            })
    }
}

impl AffectedRelease {
    pub(super) fn compile(&self) -> Result<(String, Interval)> {
        ensure!(self.cpe.len() <= 256, "CPE is too long");
        let fields: Vec<_> = self.cpe.split(':').collect();
        let [
            "cpe",
            "2.3",
            "a",
            vendor,
            product,
            version,
            update,
            "*",
            "*",
            "*",
            "*",
            "*",
            "*",
        ] = fields.as_slice()
        else {
            anyhow::bail!(
                "expected a CPE 2.3 application name with unconstrained edition/platform fields"
            );
        };
        ensure!(
            token(vendor) && token(product),
            "CPE vendor and product must be literal names"
        );
        let interval = match (*version, *update, &self.version_range) {
            ("*", "*", Some(range)) => range.compile(self.version_scheme)?,
            ("*", "*", None) => anyhow::bail!("wildcard version must have an explicit bound"),
            (_, _, Some(_)) => anyhow::bail!("range requires wildcard CPE version and update"),
            (exact, update, None) => Interval::exact(
                self.version_scheme
                    .exact_cpe(exact, update)
                    .context("invalid or unsupported exact CPE version/update")?,
            ),
        };
        Ok((format!("{vendor}:{product}").to_ascii_lowercase(), interval))
    }
}

fn token(s: &str) -> bool {
    s.len() <= 96
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

fn valid_cve(cve: &str) -> bool {
    let Some((year, id)) = cve.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=16).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.bytes().any(|b| b != b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> CatalogDocument {
        serde_json::from_slice(include_bytes!("../../data/advisories.json")).unwrap()
    }

    #[test]
    fn validates_the_bundled_catalog_and_checks_cpe_vendor_and_boundaries() {
        let c = OfflineSource::Bundled.load().unwrap();
        let scheme = VersionScheme::DottedTriplet;
        let lookup = |key, version| {
            c.matches(key, scheme, scheme.parse(version).unwrap())
                .map(|(e, _)| e.cve.as_str())
                .collect::<Vec<_>>()
        };
        assert!(lookup("apache:http_server", "2.4.17").contains(&"CVE-2025-53020"));
        assert!(!lookup("apache:http_server", "2.4.17").contains(&"CVE-2025-55753"));
        assert_eq!(
            lookup("apache:http_server", "2.4.63"),
            ["CVE-2025-55753", "CVE-2025-53020"]
        );
        assert_eq!(lookup("apache:http_server", "2.4.64"), ["CVE-2025-55753"]);
        assert!(lookup("apache:http_server", "2.4.66").is_empty());
        let mut v49 = lookup("apache:http_server", "2.4.49");
        v49.sort_unstable();
        assert!(v49.contains(&"CVE-2021-41773") && v49.contains(&"CVE-2021-42013"));
        assert!(!lookup("apache:http_server", "2.4.51").contains(&"CVE-2021-42013"));
        let ssh = |v| {
            c.matches(
                "openbsd:openssh",
                VersionScheme::OpensshPortable,
                VersionScheme::OpensshPortable.parse(v).unwrap(),
            )
            .map(|(e, _)| e.cve.as_str())
            .collect::<Vec<_>>()
        };
        assert!(ssh("9.6p1").contains(&"CVE-2024-6387"));
        assert!(!ssh("9.8p1").contains(&"CVE-2024-6387"));
        assert!(!ssh("8.4p1").contains(&"CVE-2024-6387"));
        assert!(ssh("4.3p2").contains(&"CVE-2024-6387"));
        let exim = c
            .matches(
                "exim:exim",
                VersionScheme::DottedRelease,
                VersionScheme::DottedRelease.parse("4.91").unwrap(),
            )
            .count();
        assert_eq!(exim, 1);
        assert!(lookup("another:apache_http_server", "2.4.63").is_empty());
    }

    #[test]
    fn rejects_unsupported_cpe_qualifiers_and_conflicting_versions() {
        for invalid in [
            "cpe:/a:apache:http_server:*",
            "cpe:2.3:o:apache:http_server:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:*:http_server:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:http*:*:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:http_server:*:*:*:*:*:windows:*:*",
            "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:-",
            "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
        ] {
            let mut document = doc();
            document.advisories[0].affected[0].cpe = invalid.into();
            assert!(Catalog::compile(document).is_err(), "{invalid}");
        }
    }

    #[test]
    fn rejects_unknown_conditions_bad_schema_and_duplicate_ids() {
        let json = include_str!("../../data/advisories.json");
        assert!(
            Catalog::from_json(
                json.replace("\"schema_version\": 1", "\"schema_version\": 2")
                    .as_bytes()
            )
            .is_err()
        );
        let unknown = json.replacen(
            "\"affected\": [",
            "\"only_on_this_os\": true, \"affected\": [",
            1,
        );
        assert!(Catalog::from_json(unknown.as_bytes()).is_err());
        let mut document = doc();
        document.advisories[1].cve = document.advisories[0].cve.clone();
        assert!(Catalog::compile(document).is_err());
        let mut document = doc();
        document.advisories[0].references = vec!["http://insecure.example/".into()];
        assert!(
            Catalog::compile(document).is_err(),
            "references must be HTTPS"
        );
        let mut document = doc();
        document.advisories[0].fixed_version = Some("2.4.66; rm".into());
        assert!(
            Catalog::compile(document).is_err(),
            "fixed_version is a token"
        );
        assert!(doc().advisories.iter().all(|a| {
            a.references
                .iter()
                .all(|r| r.starts_with("https://nvd.nist.gov/"))
        }));
        assert!(!valid_cve("CVE-2025-00"));
        assert!(!valid_cve("CVE-2025-0000"));
        assert!(!valid_cve("CVE-2025-1234-garbage"));
    }
}
