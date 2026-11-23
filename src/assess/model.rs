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
    pub suspected: usize,
    pub informational: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// The input snapshot directly shows this property. This is not exploit confirmation.
    Confirmed,
    /// The advertised upstream release matches an advisory; applicability is not established.
    Suspected,
    /// Useful inventory or policy context, not a vulnerability claim.
    Informational,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
