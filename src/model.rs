//! Core data model shared by every SYNTRIX engine.
//!
//! Every observation carries an explicit [`Certainty`] so that reports can
//! distinguish confirmed facts from inferences and uncertain observations.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

/// Transport-layer protocol of a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        })
    }
}

/// Port state classification (semantics follow established scanner conventions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// A service accepted the connection / answered the probe.
    Open,
    /// The host actively rejected the probe (TCP RST / ICMP port unreachable).
    Closed,
    /// No answer, or an ICMP unreachable that indicates filtering.
    Filtered,
    /// UDP only: no answer, so the port is either open or filtered.
    OpenFiltered,
}

impl PortState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
        }
    }
}

impl std::fmt::Display for PortState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How certain an observation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Certainty {
    /// Directly observed (e.g. completed handshake, protocol response).
    Confirmed,
    /// Derived from indirect but reliable evidence (e.g. RST received).
    Inferred,
    /// Absence of evidence or ambiguous evidence (e.g. timeout).
    Uncertain,
}

/// Result for a single port on a single host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub transport: Transport,
    pub state: PortState,
    /// Machine-friendly reason, e.g. `syn-ack`, `conn-refused`, `timeout`.
    pub reason: String,
    pub certainty: Certainty,
    /// Round-trip time of the deciding probe, if measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Number of attempts dispatched before a decision, including local failures.
    pub attempts: u16,
    /// Raw response bytes captured during the scan (UDP), hex/escaped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_preview: Option<String>,
    /// Optional application-layer evidence, allocated only when identified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<Box<ServiceFingerprint>>,
}

/// Wire protocol identified by a validated response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceProtocol {
    Http,
    Https,
    Tls,
    Ssh,
    Ftp,
    Smtp,
    Redis,
    Mysql,
    Postgresql,
    Smb,
    Rdp,
    Mongodb,
    Ldap,
    Dns,
}

impl std::fmt::Display for ServiceProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::Ftp => "ftp",
            Self::Smtp => "smtp",
            Self::Redis => "redis",
            Self::Mysql => "mysql",
            Self::Postgresql => "postgresql",
            Self::Smb => "smb",
            Self::Rdp => "rdp",
            Self::Mongodb => "mongodb",
            Self::Ldap => "ldap",
            Self::Dns => "dns",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceFingerprint {
    pub protocol: ServiceProtocol,
    /// Heuristic evidence strength from 0 to 100, not a probability.
    pub confidence: u8,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    /// Software version as advertised by the peer, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsFingerprint>,
}

impl ServiceFingerprint {
    pub(crate) fn observed(
        protocol: ServiceProtocol,
        confidence: u8,
        evidence: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            confidence,
            evidence: evidence.into(),
            banner: None,
            version: None,
            http: None,
            tls: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFingerprint {
    pub version: String,
    pub status_code: u16,
    /// Bounded, allowlisted metadata. Names are lowercase; duplicate values are kept.
    pub headers: std::collections::BTreeMap<String, Vec<String>>,
}

/// Observed TLS handshake and certificate metadata. No assertion of trust is made.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsFingerprint {
    pub version: String,
    pub cipher_suite: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateFingerprint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateFingerprint {
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
}

/// Host liveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    /// Positive evidence that the host is reachable.
    Up,
    /// Discovery ran and produced no positive evidence. The host may still
    /// exist behind a firewall, so this is never treated as proof of absence.
    NoResponse,
    /// Discovery was skipped (e.g. `--skip-discovery`).
    NotChecked,
}

/// One piece of evidence that a host is alive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryEvidence {
    /// e.g. `icmp-echo`, `tcp-ping`, `arp-neighbor`, `port-scan`.
    pub method: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

/// All results for one host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub ip: IpAddr,
    /// Hostname(s) given by the user that resolved to this address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reverse_dns: Option<String>,
    pub status: HostStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovery: Vec<DiscoveryEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    /// Ports kept in detail. Open (and UDP open|filtered) ports are always kept;
    /// closed/filtered ports only when requested (`--show-closed`).
    #[serde(default)]
    pub ports: Vec<PortResult>,
    /// Counts of every scanned port by state, including ports not kept in detail.
    #[serde(default)]
    pub port_counts: PortCounts,
}

/// Per-state counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortCounts {
    pub open: usize,
    pub closed: usize,
    pub filtered: usize,
    pub open_filtered: usize,
}

impl PortCounts {
    pub fn add(&mut self, s: PortState) {
        match s {
            PortState::Open => self.open += 1,
            PortState::Closed => self.closed += 1,
            PortState::Filtered => self.filtered += 1,
            PortState::OpenFiltered => self.open_filtered += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.open + self.closed + self.filtered + self.open_filtered
    }
}

impl HostResult {
    pub fn new(ip: IpAddr, hostnames: Vec<String>) -> Self {
        Self {
            ip,
            hostnames,
            reverse_dns: None,
            status: HostStatus::NotChecked,
            discovery: Vec::new(),
            mac_address: None,
            ports: Vec::new(),
            port_counts: PortCounts::default(),
        }
    }

    pub fn open_ports(&self) -> impl Iterator<Item = &PortResult> {
        self.ports.iter().filter(|p| p.state == PortState::Open)
    }
}

/// Whether an engine check ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Performed,
    Skipped,
    Failed,
}

/// Provenance record: which checks were performed or skipped, and why.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRecord {
    pub at: DateTime<Utc>,
    pub engine: String,
    pub check: String,
    pub status: CheckStatus,
    pub detail: String,
}

impl CheckRecord {
    pub fn new(engine: &str, check: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            at: Utc::now(),
            engine: engine.to_string(),
            check: check.to_string(),
            status,
            detail: detail.into(),
        }
    }
}

/// Aggregate statistics for a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub hosts_targeted: usize,
    pub hosts_up: usize,
    pub probes_sent: u64,
    pub ports_open: usize,
    pub ports_closed: usize,
    pub ports_filtered: usize,
    pub ports_open_filtered: usize,
    pub duration_secs: f64,
}

/// A complete assessment run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: Uuid,
    pub tool: String,
    pub version: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// `false` if the run was cancelled or aborted before finishing.
    pub completed: bool,
    pub command_line: String,
    pub profile: String,
    pub scope: ScopeSummary,
    pub targets: Vec<String>,
    pub hosts: Vec<HostResult>,
    pub checks: Vec<CheckRecord>,
    pub stats: ScanStats,
}

/// Engagement/scope information embedded in every report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeSummary {
    pub engagement: String,
    pub authorized_by: Option<String>,
    pub reference: Option<String>,
    pub source: String,
}

impl ScanReport {
    pub fn new(
        command_line: String,
        profile: String,
        scope: ScopeSummary,
        targets: Vec<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            tool: "syntrix".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            started_at: Utc::now(),
            finished_at: None,
            completed: false,
            command_line,
            profile,
            scope,
            targets,
            hosts: Vec::new(),
            checks: Vec::new(),
            stats: ScanStats::default(),
        }
    }

    pub fn record(&mut self, c: CheckRecord) {
        self.checks.push(c);
    }

    /// Recompute port/host counters from the host list.
    pub fn recompute_stats(&mut self) {
        let s = &mut self.stats;
        s.hosts_targeted = self.hosts.len();
        s.hosts_up = self
            .hosts
            .iter()
            .filter(|h| h.status == HostStatus::Up)
            .count();
        let mut total = PortCounts::default();
        for h in &self.hosts {
            total.open += h.port_counts.open;
            total.closed += h.port_counts.closed;
            total.filtered += h.port_counts.filtered;
            total.open_filtered += h.port_counts.open_filtered;
        }
        s.ports_open = total.open;
        s.ports_closed = total.closed;
        s.ports_filtered = total.filtered;
        s.ports_open_filtered = total.open_filtered;
    }
}
