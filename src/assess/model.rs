//! Versioned JSON output, independent of the scan report format.

use super::catalog::AffectedRelease;
use crate::intel::model::{Cvss, RecordStatus, Source};
use crate::model::{ScopeSummary, ServiceProtocol, Transport};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentReport {
    pub schema_version: u32,
    pub assessed_at: DateTime<Utc>,
    pub scan: ScanSnapshot,
    pub catalog: CatalogSummary,
    pub coverage: Coverage,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub report_id: Uuid,
    pub scope: ScopeSummary,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSummary {
    pub id: String,
    pub revision: String,
    pub advisory_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub open_endpoints: usize,
    pub fingerprints_assessed: usize,
    pub endpoints_with_comparable_release: usize,
    pub confirmed: usize,
    /// Version-range matches against an upstream (unmodified) release banner.
    #[serde(alias = "suspected")]
    pub probable: usize,
    /// Matches against distribution builds or otherwise incomplete identity.
    #[serde(default)]
    pub potential: usize,
    pub informational: usize,
    /// Software releases identified from protocol evidence, with match counts.
    /// Explains "no CVE matched" as well as positive matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identified_releases: Vec<IdentifiedRelease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentifiedRelease {
    pub endpoint: Endpoint,
    /// Observed CPE 2.3 name, e.g. `cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*`.
    pub cpe: String,
    pub product: String,
    pub version: String,
    pub build: Build,
    pub advertisement: String,
    pub advisories_matched: usize,
}

/// Whether the advertised release is an upstream build or a vendor package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "label", rename_all = "snake_case")]
pub enum Build {
    /// No distribution marker; upstream version semantics apply.
    Upstream,
    /// A distribution marker such as `Ubuntu` or `Debian-5+deb12u1`. Vendors
    /// routinely backport fixes without changing the upstream version.
    Distribution(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// The input snapshot directly shows this property. This is not exploit confirmation.
    Confirmed,
    /// An upstream release banner falls inside an advisory's affected range.
    /// Module/configuration prerequisites are not established.
    #[serde(alias = "suspected")]
    Probable,
    /// The release falls inside an affected range but identity is incomplete,
    /// e.g. a distribution build that may carry backported fixes.
    Potential,
    /// Useful inventory or policy context, not a vulnerability claim.
    Informational,
}

impl FindingStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::Probable => "Probable",
            Self::Potential => "Potential",
            Self::Informational => "Informational",
        }
    }
    /// Evidence strength order, strongest first when sorted descending.
    pub fn rank(self) -> u8 {
        match self {
            Self::Confirmed => 3,
            Self::Probable => 2,
            Self::Potential => 1,
            Self::Informational => 0,
        }
    }
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Informational => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
    pub fn rank(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Unknown,
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
    pub transport: Transport,
    pub protocol: ServiceProtocol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// A CVE identifier for an advisory match, or a stable local policy identifier.
    pub id: String,
    pub title: String,
    pub endpoint: Endpoint,
    pub status: FindingStatus,
    pub severity: Severity,
    /// Strength of the observation or inference, from 0 to 100; not a probability.
    pub confidence: u8,
    pub evidence: Evidence,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intelligence: Option<IntelligenceEvidence>,
    /// Human-readable reasoning: what was observed and which criterion matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
    /// First upstream release that fixes the issue, when the advisory records it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    /// Verified advisory metadata carried by the curated catalog (offline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_facts: Option<CatalogFacts>,
}

/// Snapshot facts from a verified catalog entry. Live intelligence-cache data,
/// when available, takes precedence over these in risk scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogFacts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cisa_kev_date_added: Option<chrono::NaiveDate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_on: Option<chrono::NaiveDate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceEvidence {
    /// None means no successful KEV snapshot was available for this assessment.
    pub in_cached_kev: Option<bool>,
    pub citations: Vec<CachedCitation>,
    pub citations_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedCitation {
    pub source: Source,
    pub record_id: String,
    pub url: String,
    pub status: RecordStatus,
    pub modified: Option<DateTime<Utc>>,
    pub cvss: Option<Cvss>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseSource {
    HttpServerHeader,
    SshIdentification,
    MysqlGreeting,
    FtpGreeting,
    SmtpGreeting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    CertificateValidity {
        sha256: String,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    },
    NegotiatedTls {
        version: String,
        cipher_suite: String,
    },
    SshIdentification {
        announcement: String,
    },
    PlainHttp {
        http_version: String,
        status_code: u16,
    },
    AdvertisedRelease {
        source: ReleaseSource,
        advertisement: String,
        observed_cpe: String,
        affected: Box<AffectedRelease>,
        #[serde(skip_serializing_if = "Option::is_none")]
        applicability_note: Option<String>,
    },
}
