//! Offline service inventory from a saved Stage 4 scan. This module does not
//! contact endpoints, resolve names, or consult an inventory or advisory source.
//! A fact describes one recorded observation, not current reachability, a
//! verified software identity, or all capabilities of the service. Scan reports
//! are not authenticated. An absent entry or fact is not evidence of absence.

use crate::model::{
    Certainty, HttpFingerprint, ScanReport, ServiceFingerprint, ServiceProtocol, TlsFingerprint,
    Transport,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use uuid::Uuid;

/// Safe inventory view of the observations recorded in one scan.
///
/// Only [`collect`] derives facts from scan evidence. Deserialization does not
/// authenticate an inventory: consumers of an untrusted saved inventory can
/// compare it with `collect` on the source scan before exporting its facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub scan_id: Uuid,
    /// Completion of the source scan, not completeness of the service inventory.
    pub scan_completed: bool,
    pub coverage: Coverage,
    /// Sorted by IP, transport, and port.
    pub entries: Vec<Entry>,
}

/// Coverage of the open endpoints retained in the scan, not of all possible
/// services. Each such endpoint contributes an entry or one of the gap counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub open_endpoints: usize,
    /// No service fingerprint was retained (probing may have been skipped).
    pub missing_fingerprints: usize,
    /// A fingerprint was present, but the endpoint or required evidence did not
    /// match a supported Stage 4 observation.
    pub unsupported_fingerprints: usize,
}

/// One decoded fingerprint. `confidence` is the source fingerprint score,
/// not a probability or an independent validation of advertised versions.
///
/// `facts` contains only protocol-specific keys with validated values. An
/// optional key that is missing was not recorded or could not be decoded safely.
///
/// | Observation | Facts in schema version 1 |
/// | --- | --- |
/// | HTTP response to `HEAD /` | `http_version`, `http_status` (including redirects' status, never their destinations) |
/// | TLS handshake | `tls_version`, `tls_cipher_suite`, optional `tls_alpn`; one negotiation only, no trust decision or list of supported modes |
/// | SSH identification | `ssh_protocol_version`, optionally `ssh_software` and `ssh_advertised_version` for a recognized OpenSSH token; no session negotiation |
/// | MySQL-compatible greeting | `mysql_handshake_protocol`, optional `mysql_advertised_version` (numeric release triplet, not product or build attribution) |
/// | FTP/SMTP | `ftp_observation` / `smtp_observation`: greeting or protocol-specific reply, not the features listed in that reply |
/// | Redis/PostgreSQL/MongoDB | `redis_ping_reply`, `postgresql_ssl_reply`, `mongodb_hello_reply` describe the specific response type; no login, and a MongoDB reply can be an error |
/// | DNS | `dns_rcode`: the four-bit response code for the correlated root NS query, not recursion support |
/// | SMB negotiation | `smb_dialect` or `smb_negotiate_status` (nonzero hex status); no signing or session properties |
/// | RDP negotiation | `rdp_selected_protocol` or `rdp_failure_code` (hex); not a session or security policy check |
/// | LDAP search | `ldap_result_code` for the Root DSE search with no attributes requested, not proof of directory access |
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub ip: IpAddr,
    pub port: u16,
    pub transport: Transport,
    pub protocol: ServiceProtocol,
    pub confidence: u8,
    pub facts: BTreeMap<String, String>,
}

/// Decode only fingerprints on confirmed-open endpoints. Stage 4 identifies
/// DNS over TCP or UDP; other protocols require TCP. Port numbers never select
/// a decoder. Unknown or malformed evidence is counted as a gap, and raw
/// evidence, previews, headers, and certificates are not copied to the report.
///
/// # Errors
///
/// Rejects a non-SYNTRIX report, an open endpoint with port zero, or a
/// duplicate open endpoint (same IP, transport, and port).
pub fn collect(scan: &ScanReport) -> Result<Report> {
    ensure!(
        scan.tool == "syntrix",
        "expected a saved SYNTRIX scan report"
    );
    let mut coverage = Coverage::default();
    let mut endpoints = BTreeSet::new();
    let mut entries = Vec::new();
    for host in &scan.hosts {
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
                coverage.missing_fingerprints += 1;
                continue;
            };
            let eligible = port.certainty == Certainty::Confirmed
                && (1..=100).contains(&service.confidence)
                && (port.transport == Transport::Tcp || service.protocol == ServiceProtocol::Dns);
            let Some(facts) = eligible.then(|| decode(service)).flatten() else {
                coverage.unsupported_fingerprints += 1;
                continue;
            };
            entries.push(Entry {
                ip: host.ip,
                port: port.port,
                transport: port.transport,
                protocol: service.protocol,
                confidence: service.confidence,
                facts,
            });
        }
    }
    entries.sort_unstable_by_key(|entry| (entry.ip, entry.transport, entry.port));
    Ok(Report {
        schema_version: 1,
        scan_id: scan.id,
        scan_completed: scan.completed,
        coverage,
        entries,
    })
}

type Facts = BTreeMap<String, String>;

fn fact(facts: &mut Facts, key: &str, value: impl ToString) {
    facts.insert(key.into(), value.to_string());
}

fn decode(service: &ServiceFingerprint) -> Option<Facts> {
    use ServiceProtocol::*;
    let mut facts = Facts::new();
    match (service.protocol, service.evidence.as_str()) {
        (Http, "HTTP status line and headers") if service.tls.is_none() => {
            http_facts(&mut facts, service.http.as_ref()?)?;
        }
        (Https, "Completed TLS handshake and received HTTP status line and headers") => {
            http_facts(&mut facts, service.http.as_ref()?)?;
            tls_facts(&mut facts, service.tls.as_ref()?)?;
        }
        (Tls, "Completed TLS handshake; no HTTP response identified") if service.http.is_none() => {
            tls_facts(&mut facts, service.tls.as_ref()?)?;
        }
        (Ssh, "SSH identification line") => ssh_facts(&mut facts, service.banner.as_deref()?)?,
        (Mysql, "MySQL protocol 10 initial handshake") => {
            fact(&mut facts, "mysql_handshake_protocol", 10);
            if let Some(version) = service.version.as_deref().and_then(mysql_version) {
                fact(&mut facts, "mysql_advertised_version", version);
            }
        }
        (Ftp, "220 greeting explicitly names the protocol") => {
            fact(&mut facts, "ftp_observation", "greeting");
        }
        (Ftp, "FTP 220 greeting and FEAT reply") => {
            fact(&mut facts, "ftp_observation", "feat_reply")
        }
        (Smtp, "220 greeting explicitly names the protocol") => {
            fact(&mut facts, "smtp_observation", "greeting");
        }
        (Smtp, "SMTP 220 greeting and EHLO reply") => {
            fact(&mut facts, "smtp_observation", "ehlo_reply");
        }
        (Redis, "RESP PONG reply to Redis PING") => fact(&mut facts, "redis_ping_reply", "pong"),
        (Redis, "RESP NOAUTH reply to Redis PING") => {
            fact(&mut facts, "redis_ping_reply", "noauth")
        }
        (Redis, "RESP Redis protected-mode reply") => {
            fact(&mut facts, "redis_ping_reply", "protected_mode");
        }
        (Postgresql, "PostgreSQL SSLRequest reply S (TLS offered)") => {
            fact(&mut facts, "postgresql_ssl_reply", "offered");
        }
        (Postgresql, "PostgreSQL SSLRequest reply N (TLS declined)") => {
            fact(&mut facts, "postgresql_ssl_reply", "declined");
        }
        (Mongodb, "Correlated MongoDB OP_MSG hello response") => {
            fact(&mut facts, "mongodb_hello_reply", "correlated");
        }
        (Dns, evidence) => {
            let code = decimal(field(
                evidence,
                "DNS reply matched transaction and root NS question (RCODE ",
            )?)?;
            if code > 15 {
                return None;
            }
            fact(&mut facts, "dns_rcode", code);
        }
        (Smb, evidence) => smb_facts(&mut facts, evidence)?,
        (Rdp, evidence) => rdp_facts(&mut facts, evidence)?,
        (Ldap, evidence) => {
            let code = decimal(field(
                evidence,
                "LDAP Root DSE SearchResultDone (result code ",
            )?)?;
            if code > 127 {
                return None;
            }
            fact(&mut facts, "ldap_result_code", code);
        }
        _ => return None,
    }
    Some(facts)
}

fn http_facts(facts: &mut Facts, http: &HttpFingerprint) -> Option<()> {
    // Stage 4 skips informational responses other than 101.
    if !matches!(http.version.as_str(), "HTTP/1.0" | "HTTP/1.1")
        || !matches!(http.status_code, 101 | 200..=599)
    {
        return None;
    }
    fact(facts, "http_version", &http.version);
    fact(facts, "http_status", http.status_code);
    Some(())
}

fn tls_facts(facts: &mut Facts, tls: &TlsFingerprint) -> Option<()> {
    // The Stage 4 rustls ring provider negotiates only these version/suite pairs.
    if !matches!(
        (tls.version.as_str(), tls.cipher_suite.as_str()),
        (
            "TLSv1_3",
            "TLS13_AES_256_GCM_SHA384"
                | "TLS13_AES_128_GCM_SHA256"
                | "TLS13_CHACHA20_POLY1305_SHA256"
        ) | (
            "TLSv1_2",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
                | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
                | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
                | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
                | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        )
    ) {
        return None;
    }
    fact(facts, "tls_version", &tls.version);
    fact(facts, "tls_cipher_suite", &tls.cipher_suite);
    // This is the only ALPN value offered by the Stage 4 client.
    if tls.alpn.as_deref() == Some("http/1.1") {
        fact(facts, "tls_alpn", "http/1.1");
    }
    Some(())
}

fn ssh_facts(facts: &mut Facts, banner: &str) -> Option<()> {
    // Stage 4's 255-byte line limit includes the terminator, stripped before
    // saving. Comment bytes may expand to four ASCII bytes in a preview.
    if banner.len() > 254 * 4 || !banner.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return None;
    }
    let id = banner.split(' ').next()?;
    let (protocol, software) = id.strip_prefix("SSH-")?.split_once('-')?;
    if id.len() > 254 || !matches!(protocol, "1.3" | "1.5" | "1.99" | "2.0") || software.is_empty()
    {
        return None;
    }
    fact(facts, "ssh_protocol_version", protocol);
    // Do not export arbitrary software identifiers. Accept only OpenSSH's
    // numeric major.minor or portable major.minorpN as optional metadata.
    if let Some(version) = software.strip_prefix("OpenSSH_") {
        let (release, patch) = version
            .split_once('p')
            .map_or((version, None), |(release, patch)| (release, Some(patch)));
        if numeric_version(release, 2) && patch.is_none_or(|patch| decimal(patch).is_some()) {
            fact(facts, "ssh_software", "OpenSSH");
            fact(facts, "ssh_advertised_version", version);
        }
    }
    Some(())
}

fn mysql_version(version: &str) -> Option<&str> {
    if version.len() > 128 || !version.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut fields = version.split('-');
    let mut release = fields.next()?;
    // Do not mistake the MariaDB compatibility prefix for a release. Only
    // accept a following release when the marker explicitly identifies it.
    if release == "5.5.5"
        && let Some(next) = fields.next()
        && next.as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        if fields.next() != Some("MariaDB") {
            return None;
        }
        release = next;
    }
    // Keep only a validated release triplet, never peer-defined suffixes.
    numeric_version(release, 3).then_some(release)
}

fn numeric_version(version: &str, components: usize) -> bool {
    let mut parts = version.split('.');
    (0..components).all(|_| parts.next().and_then(decimal).is_some()) && parts.next().is_none()
}

fn smb_facts(facts: &mut Facts, evidence: &str) -> Option<()> {
    if let Some(dialect @ ("2.0.2" | "2.1" | "3.0" | "3.0.2" | "3.1.1")) =
        evidence.strip_prefix("SMB2 NEGOTIATE response, dialect ")
    {
        fact(facts, "smb_dialect", dialect);
    } else {
        let status = hex(field(evidence, "SMB2 NEGOTIATE error (status 0x")?, 8)?;
        if status == 0 {
            return None;
        }
        fact(facts, "smb_negotiate_status", format!("0x{status:08x}"));
    }
    Some(())
}

fn rdp_facts(facts: &mut Facts, evidence: &str) -> Option<()> {
    if let Some(value) = field(evidence, "RDP negotiation response (selected protocol 0x") {
        let selected = hex(value, 2)?;
        if !matches!(selected, 0 | 1 | 2 | 8) {
            return None;
        }
        fact(facts, "rdp_selected_protocol", format!("0x{selected:02x}"));
    } else {
        let code = hex(field(evidence, "RDP negotiation failure (code 0x")?, 2)?;
        if !(1..=6).contains(&code) {
            return None;
        }
        fact(facts, "rdp_failure_code", format!("0x{code:02x}"));
    }
    Some(())
}

fn field<'a>(evidence: &'a str, prefix: &str) -> Option<&'a str> {
    evidence.strip_prefix(prefix)?.strip_suffix(')')
}

fn decimal(text: &str) -> Option<u16> {
    if text.len() > 5
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn hex(text: &str, width: usize) -> Option<u32> {
    if text.len() != width || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u32::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CertificateFingerprint, HostResult, PortResult, PortState, ScopeSummary};
    use ServiceProtocol::*;

    fn scan() -> ScanReport {
        let mut scan = ScanReport::new(
            "must-not-export-command".into(),
            "balanced".into(),
            ScopeSummary {
                engagement: "fixture".into(),
                authorized_by: None,
                reference: None,
                source: "fixture".into(),
            },
            vec![],
        );
        scan.hosts.push(HostResult::new(
            "192.0.2.1".parse().unwrap(),
            vec!["must-not-export-host.example".into()],
        ));
        scan
    }

    fn open(port: u16, transport: Transport, service: Option<ServiceFingerprint>) -> PortResult {
        PortResult {
            port,
            transport,
            state: PortState::Open,
            certainty: Certainty::Confirmed,
            reason: "fixture".into(),
            rtt_ms: None,
            attempts: 1,
            response_preview: Some("must-not-export-response".into()),
            service: service.map(Box::new),
        }
    }

    fn http() -> ServiceFingerprint {
        let mut service = ServiceFingerprint::observed(Http, 100, "HTTP status line and headers");
        service.http = Some(HttpFingerprint {
            version: "HTTP/1.1".into(),
            status_code: 302,
            headers: BTreeMap::from([
                ("server".into(), vec!["must-not-export-server".into()]),
                (
                    "location".into(),
                    vec!["https://user:must-not-export-secret@redirect.example/".into()],
                ),
            ]),
        });
        service
    }

    fn tls() -> TlsFingerprint {
        let timestamp = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        TlsFingerprint {
            version: "TLSv1_3".into(),
            cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
            alpn: Some("http/1.1".into()),
            certificate: Some(CertificateFingerprint {
                sha256: "1".repeat(64),
                subject: "CN=must-not-export-subject.example".into(),
                issuer: "CN=must-not-export-issuer.example".into(),
                serial: "01".into(),
                not_before: timestamp,
                not_after: timestamp,
                dns_names: vec!["must-not-export-san.example".into()],
                ip_addresses: vec!["192.0.2.2".parse().unwrap()],
            }),
        }
    }

    fn facts<const N: usize>(pairs: [(&str, &str); N]) -> Facts {
        pairs
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect()
    }

    #[test]
    fn web_inventory_uses_only_status_and_negotiated_metadata() {
        let mut scan = scan();
        let plain = http();
        let mut https = plain.clone();
        https.protocol = Https;
        https.evidence = "Completed TLS handshake and received HTTP status line and headers".into();
        https.tls = Some(tls());
        let mut bare_tls = ServiceFingerprint::observed(
            Tls,
            100,
            "Completed TLS handshake; no HTTP response identified",
        );
        bare_tls.tls = Some(tls());
        scan.hosts[0].ports = vec![
            open(49003, Transport::Tcp, Some(bare_tls)),
            open(49002, Transport::Tcp, Some(https)),
            open(49001, Transport::Tcp, Some(plain)),
        ];
        let inventory = collect(&scan).unwrap();
        assert_eq!(inventory.schema_version, 1);
        assert_eq!(inventory.scan_id, scan.id);
        assert!(!inventory.scan_completed);
        assert_eq!(inventory.coverage.open_endpoints, 3);
        assert_eq!(
            inventory.entries.iter().map(|e| e.port).collect::<Vec<_>>(),
            [49001, 49002, 49003]
        );
        assert_eq!(
            inventory.entries[0].facts,
            facts([("http_status", "302"), ("http_version", "HTTP/1.1")])
        );
        assert_eq!(
            inventory.entries[1].facts,
            facts([
                ("http_status", "302"),
                ("http_version", "HTTP/1.1"),
                ("tls_alpn", "http/1.1"),
                ("tls_cipher_suite", "TLS13_AES_128_GCM_SHA256"),
                ("tls_version", "TLSv1_3"),
            ])
        );
        assert_eq!(
            inventory.entries[2].protocol, Tls,
            "ALPN alone is not HTTPS"
        );
        assert_eq!(
            inventory.entries[2].facts,
            facts([
                ("tls_alpn", "http/1.1"),
                ("tls_cipher_suite", "TLS13_AES_128_GCM_SHA256"),
                ("tls_version", "TLSv1_3"),
            ])
        );
        let saved = serde_json::to_string(&inventory).unwrap();
        assert!(!saved.contains("must-not-export-"));
        assert!(!saved.contains("redirect.example"));
        assert_eq!(serde_json::from_str::<Report>(&saved).unwrap(), inventory);
    }

    #[test]
    fn rejects_incoherent_web_metadata_and_does_not_echo_unknown_alpn() {
        let mut plain = http();
        plain.http.as_mut().unwrap().status_code = 103;
        assert!(decode(&plain).is_none());
        plain.http.as_mut().unwrap().status_code = 101;
        assert!(decode(&plain).is_some());
        plain.http.as_mut().unwrap().version = "HTTP/2.0".into();
        assert!(decode(&plain).is_none());

        let mut https = http();
        https.protocol = Https;
        https.evidence = "Completed TLS handshake and received HTTP status line and headers".into();
        assert!(decode(&https).is_none());
        let mut metadata = tls();
        metadata.version = "TLSv1_2".into();
        https.tls = Some(metadata.clone());
        assert!(
            decode(&https).is_none(),
            "wrong suite for negotiated version"
        );
        metadata.cipher_suite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into();
        metadata.alpn = Some("https://peer.example/secret".into());
        https.tls = Some(metadata);
        let facts = decode(&https).unwrap();
        assert_eq!(facts["tls_version"], "TLSv1_2");
        assert!(!facts.contains_key("tls_alpn"));
        https.protocol = Http;
        https.evidence = "HTTP status line and headers".into();
        assert!(
            decode(&https).is_none(),
            "plaintext fingerprint cannot carry TLS"
        );
    }

    #[test]
    fn ssh_and_mysql_keep_only_normalized_advertisements() {
        let mut ssh = ServiceFingerprint::observed(Ssh, 98, "SSH identification line");
        ssh.banner =
            Some(r"SSH-2.0-OpenSSH_9.8p1 hello Jos\xc3\xa9 https://user@peer.example/".into());
        assert_eq!(
            decode(&ssh).unwrap(),
            facts([
                ("ssh_protocol_version", "2.0"),
                ("ssh_software", "OpenSSH"),
                ("ssh_advertised_version", "9.8p1"),
            ])
        );
        for id in [
            "SSH-1.99-secret@peer.example",
            "SSH-1.99-OpenSSH_9.8p1-vendor",
        ] {
            ssh.banner = Some(id.into());
            assert_eq!(
                decode(&ssh).unwrap(),
                facts([("ssh_protocol_version", "1.99")])
            );
        }
        for id in [
            "SSH-3.0-NotStage4",
            "SSH-2.0- comment",
            "SSH-2.0-Other\nline",
            "prefix SSH-2.0-Other",
        ] {
            ssh.banner = Some(id.into());
            assert!(decode(&ssh).is_none(), "{id:?}");
        }

        let mut mysql =
            ServiceFingerprint::observed(Mysql, 98, "MySQL protocol 10 initial handshake");
        for (advertised, expected) in [
            ("8.4.0-test", "8.4.0"),
            ("5.5.5-10.11.9-MariaDB-build", "10.11.9"),
        ] {
            mysql.version = Some(advertised.into());
            assert_eq!(
                decode(&mysql).unwrap(),
                facts([
                    ("mysql_handshake_protocol", "10"),
                    ("mysql_advertised_version", expected)
                ])
            );
        }
        for advertised in [
            "8.4",
            "8.4.0.1",
            "8.4.0@peer.example",
            "8.4.000",
            "5.5.5-10.11.9-unknown",
            "8.4.0-\x1b",
        ] {
            mysql.version = Some(advertised.into());
            assert_eq!(
                decode(&mysql).unwrap(),
                facts([("mysql_handshake_protocol", "10")])
            );
        }
    }

    #[test]
    fn decodes_fixed_reply_and_negotiation_formats_only() {
        for (protocol, evidence, key, value) in [
            (
                Ftp,
                "220 greeting explicitly names the protocol",
                "ftp_observation",
                "greeting",
            ),
            (
                Ftp,
                "FTP 220 greeting and FEAT reply",
                "ftp_observation",
                "feat_reply",
            ),
            (
                Smtp,
                "SMTP 220 greeting and EHLO reply",
                "smtp_observation",
                "ehlo_reply",
            ),
            (
                Redis,
                "RESP PONG reply to Redis PING",
                "redis_ping_reply",
                "pong",
            ),
            (
                Redis,
                "RESP NOAUTH reply to Redis PING",
                "redis_ping_reply",
                "noauth",
            ),
            (
                Redis,
                "RESP Redis protected-mode reply",
                "redis_ping_reply",
                "protected_mode",
            ),
            (
                Postgresql,
                "PostgreSQL SSLRequest reply S (TLS offered)",
                "postgresql_ssl_reply",
                "offered",
            ),
            (
                Postgresql,
                "PostgreSQL SSLRequest reply N (TLS declined)",
                "postgresql_ssl_reply",
                "declined",
            ),
            (
                Mongodb,
                "Correlated MongoDB OP_MSG hello response",
                "mongodb_hello_reply",
                "correlated",
            ),
            (
                Dns,
                "DNS reply matched transaction and root NS question (RCODE 15)",
                "dns_rcode",
                "15",
            ),
            (
                Smb,
                "SMB2 NEGOTIATE response, dialect 3.1.1",
                "smb_dialect",
                "3.1.1",
            ),
            (
                Smb,
                "SMB2 NEGOTIATE error (status 0xc0000022)",
                "smb_negotiate_status",
                "0xc0000022",
            ),
            (
                Rdp,
                "RDP negotiation response (selected protocol 0x08)",
                "rdp_selected_protocol",
                "0x08",
            ),
            (
                Rdp,
                "RDP negotiation failure (code 0x06)",
                "rdp_failure_code",
                "0x06",
            ),
            (
                Ldap,
                "LDAP Root DSE SearchResultDone (result code 127)",
                "ldap_result_code",
                "127",
            ),
        ] {
            let mut service = ServiceFingerprint::observed(protocol, 98, evidence);
            service.banner = Some("not-metadata".into());
            service.version = Some("1.2.3".into());
            assert_eq!(decode(&service).unwrap(), facts([(key, value)]));
            service.evidence.push_str(" peer.example");
            assert!(decode(&service).is_none(), "{protocol}: {evidence}");
        }
    }

    #[test]
    fn rejects_out_of_range_noncanonical_and_mismatched_codes() {
        for (protocol, evidence) in [
            (
                Dns,
                "DNS reply matched transaction and root NS question (RCODE +5)",
            ),
            (
                Dns,
                "DNS reply matched transaction and root NS question (RCODE 05)",
            ),
            (
                Dns,
                "DNS reply matched transaction and root NS question (RCODE 16)",
            ),
            (Dns, "LDAP Root DSE SearchResultDone (result code 0)"),
            (Ldap, "LDAP Root DSE SearchResultDone (result code 128)"),
            (Ldap, "LDAP Root DSE SearchResultDone (result code -1)"),
            (Smb, "SMB2 NEGOTIATE response, dialect 1.0"),
            (Smb, "SMB2 NEGOTIATE error (status 0x00000000)"),
            (Smb, "SMB2 NEGOTIATE error (status 0xC0000022)"),
            (Smb, "SMB2 NEGOTIATE error (status 0x0000011)"),
            (Rdp, "RDP negotiation response (selected protocol 0x04)"),
            (Rdp, "RDP negotiation response (selected protocol 0x2)"),
            (Rdp, "RDP negotiation failure (code 0x00)"),
            (Rdp, "RDP negotiation failure (code 0x07)"),
        ] {
            assert!(
                decode(&ServiceFingerprint::observed(protocol, 99, evidence)).is_none(),
                "{evidence}"
            );
        }
    }

    #[test]
    fn records_gaps_and_does_not_guess_from_ports_or_udp_previews() {
        let mut scan = scan();
        scan.completed = true;
        let dns = ServiceFingerprint::observed(
            Dns,
            99,
            "DNS reply matched transaction and root NS question (RCODE 5)",
        );
        let mut uncertain = open(44122, Transport::Tcp, Some(http()));
        uncertain.certainty = Certainty::Uncertain;
        let mut closed = open(44123, Transport::Tcp, Some(http()));
        closed.state = PortState::Closed;
        let mut open_filtered = open(44124, Transport::Udp, Some(dns.clone()));
        open_filtered.state = PortState::OpenFiltered;
        let mut invalid_confidence = http();
        invalid_confidence.confidence = 101;
        let postgres = ServiceFingerprint::observed(
            Postgresql,
            65,
            "PostgreSQL SSLRequest reply N (TLS declined)",
        );
        scan.hosts[0].ports = vec![
            open(443, Transport::Tcp, None),
            open(53, Transport::Udp, None),
            open(
                445,
                Transport::Tcp,
                Some(ServiceFingerprint::observed(Smb, 99, "port hint")),
            ),
            open(44125, Transport::Udp, Some(http())),
            open(44126, Transport::Tcp, Some(invalid_confidence)),
            open(44127, Transport::Udp, Some(dns)),
            open(44127, Transport::Tcp, Some(postgres)),
            uncertain,
            closed,
            open_filtered,
        ];
        let inventory = collect(&scan).unwrap();
        assert!(inventory.scan_completed);
        assert_eq!(
            inventory.coverage,
            Coverage {
                open_endpoints: 8,
                missing_fingerprints: 2,
                unsupported_fingerprints: 4,
            }
        );
        assert_eq!(inventory.entries.len(), 2);
        assert_eq!(inventory.entries[0].protocol, Postgresql);
        assert_eq!(inventory.entries[0].confidence, 65);
        assert_eq!(inventory.entries[1].transport, Transport::Udp);
        assert_eq!(inventory.entries[1].facts, facts([("dns_rcode", "5")]));
    }

    #[test]
    fn rejects_duplicate_or_zero_open_ports() {
        let mut scan = scan();
        let repeated = open(44123, Transport::Tcp, None);
        scan.hosts[0].ports = vec![repeated.clone(), repeated];
        assert!(collect(&scan).is_err());
        scan.hosts[0].ports = vec![open(0, Transport::Tcp, None)];
        assert!(collect(&scan).is_err());
    }
}
