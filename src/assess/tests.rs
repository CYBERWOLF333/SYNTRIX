//! Assessment fixtures contain evidence only; no vulnerability is reproduced.

use super::catalog::{AdvisorySource, OfflineSource};
use super::model::{Evidence, Severity};
use super::*;
use crate::model::{
    CertificateFingerprint, HostResult, HttpFingerprint, PortResult, PortState, ServiceFingerprint,
    ServiceProtocol, TlsFingerprint,
};
use crate::scope::Scope;
use chrono::{DateTime, TimeDelta};
use std::collections::BTreeMap;

fn snapshot() -> ScanReport {
    let mut scan = ScanReport::new(
        "test".into(),
        "balanced".into(),
        Scope::implicit_loopback().summary(),
        vec![],
    );
    scan.started_at = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    scan.finished_at = Some(scan.started_at + TimeDelta::seconds(30));
    scan.completed = true;
    scan.hosts
        .push(HostResult::new("127.0.0.1".parse().unwrap(), vec![]));
    scan
}

fn open_tcp(port: u16, service: Option<ServiceFingerprint>) -> PortResult {
    PortResult {
        port,
        service: service.map(Box::new),
        transport: Transport::Tcp,
        state: PortState::Open,
        certainty: Certainty::Confirmed,
        reason: "fixture".into(),
        rtt_ms: None,
        attempts: 1,
        response_preview: None,
    }
}

fn http(version: &str, confidence: u8) -> ServiceFingerprint {
    let mut service = ServiceFingerprint::observed(
        ServiceProtocol::Http,
        confidence,
        "HTTP status line and headers",
    );
    service.http = Some(HttpFingerprint {
        version: "HTTP/1.1".into(),
        status_code: 302,
        headers: BTreeMap::from([("server".into(), vec![format!("Apache/{version}")])]),
    });
    service
}

#[test]
fn requires_open_confirmed_protocol_evidence_and_preserves_incomplete_state() {
    let mut scan = snapshot();
    scan.completed = false;
    let mut uncertain = open_tcp(8080, Some(http("2.4.63", 100)));
    uncertain.certainty = Certainty::Uncertain;
    let mut closed = open_tcp(8443, Some(http("2.4.63", 100)));
    closed.state = PortState::Closed;
    let mut udp = open_tcp(5353, Some(http("2.4.63", 100)));
    udp.transport = Transport::Udp;
    scan.hosts[0].ports = vec![
        open_tcp(80, None),
        open_tcp(443, Some(http("2.4.63", 89))),
        uncertain,
        closed,
        udp,
    ];
    let report = evaluate(&scan, &OfflineSource::Bundled.load().unwrap()).unwrap();
    assert!(!report.scan.completed);
    assert_eq!(report.coverage.open_endpoints, 4);
    assert_eq!(report.coverage.fingerprints_assessed, 0);
    assert!(report.findings.is_empty());
}

#[test]
fn version_match_is_suspected_and_cleartext_response_is_informational() {
    let mut scan = snapshot();
    scan.hosts[0]
        .ports
        .push(open_tcp(49110, Some(http("2.4.63", 100))));
    let report = evaluate(&scan, &OfflineSource::Bundled.load().unwrap()).unwrap();
    assert_eq!(report.coverage.probable, 2);
    assert_eq!(report.coverage.informational, 1);
    assert_eq!(report.coverage.endpoints_with_comparable_release, 1);
    for finding in &report.findings {
        assert_eq!(finding.endpoint.port, 49110);
        assert!(!finding.remediation.is_empty());
        match finding.status {
            FindingStatus::Probable => {
                assert!(finding.id.starts_with("CVE-"));
                assert!(finding.confidence <= 60);
                assert!(finding.reference.is_some());
                assert!(matches!(
                    &finding.evidence,
                    Evidence::AdvertisedRelease {
                        applicability_note: Some(_),
                        ..
                    }
                ));
            }
            FindingStatus::Informational => {
                assert_eq!(finding.severity, Severity::Informational);
                assert!(matches!(
                    &finding.evidence,
                    Evidence::PlainHttp {
                        status_code: 302,
                        ..
                    }
                ));
            }
            FindingStatus::Confirmed => panic!("no confirmed findings are justified"),
            FindingStatus::Potential => panic!("upstream banner must not be downgraded"),
        }
    }
}

#[test]
fn assesses_certificate_validity_against_the_whole_scan_window() {
    let mut scan = snapshot();
    let start = scan.started_at;
    let end = scan.finished_at.unwrap();
    let second = TimeDelta::seconds(1);
    let catalog = OfflineSource::Bundled.load().unwrap();
    for (before, after, expected) in [
        (
            start - TimeDelta::days(1),
            start - second,
            Some("tls.leaf_expired"),
        ),
        (start - second, start, None),
        (start - second, start + second, None),
        (end, end + second, None),
        (
            end + second,
            end + TimeDelta::days(1),
            Some("tls.leaf_not_yet_valid"),
        ),
        (end, start - second, None),
    ] {
        let mut svc = ServiceFingerprint::observed(ServiceProtocol::Tls, 100, "TLS handshake");
        svc.tls = Some(TlsFingerprint {
            version: "TLSv1_3".into(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
            alpn: None,
            certificate: Some(CertificateFingerprint {
                sha256: "a".repeat(64),
                subject: "CN=localhost".into(),
                issuer: "CN=localhost".into(),
                serial: "01".into(),
                not_before: before,
                not_after: after,
                dns_names: vec![],
                ip_addresses: vec![],
            }),
        });
        scan.hosts[0].ports = vec![open_tcp(9443, Some(svc))];
        let report = evaluate(&scan, &catalog).unwrap();
        assert_eq!(report.findings.first().map(|f| f.id.as_str()), expected);
        assert_eq!(report.coverage.confirmed, usize::from(expected.is_some()));
    }
}

#[test]
fn distinguishes_legacy_ssh_announcement_from_compatibility_marker_and_newer_tls() {
    let mut scan = snapshot();
    let mut legacy =
        ServiceFingerprint::observed(ServiceProtocol::Ssh, 98, "SSH identification line");
    legacy.banner = Some("SSH-1.5-Fixture".into());
    let mut compat = legacy.clone();
    compat.banner = Some("SSH-1.99-Fixture".into());
    let mut tls = ServiceFingerprint::observed(ServiceProtocol::Tls, 100, "TLS handshake");
    tls.tls = Some(TlsFingerprint {
        version: "TLSv1_1".into(),
        cipher_suite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".into(),
        alpn: None,
        certificate: None,
    });
    let mut supported = tls.clone();
    supported.tls.as_mut().unwrap().version = "TLSv1_2".into();
    scan.hosts[0].ports = vec![
        open_tcp(8200, Some(legacy)),
        open_tcp(8201, Some(compat)),
        open_tcp(8202, Some(tls)),
        open_tcp(8203, Some(supported)),
    ];
    let report = evaluate(&scan, &OfflineSource::Bundled.load().unwrap()).unwrap();
    assert_eq!(report.coverage.confirmed, 2);
    assert_eq!(
        report
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .collect::<Vec<_>>(),
        ["ssh.legacy_announcement", "tls.deprecated_protocol"]
    );
}

#[test]
fn invalid_timestamp_or_duplicate_endpoint_fails_closed() {
    let mut scan = snapshot();
    let catalog = OfflineSource::Bundled.load().unwrap();
    scan.finished_at = Some(scan.started_at - TimeDelta::seconds(1));
    assert!(evaluate(&scan, &catalog).is_err());
    scan.finished_at = None;
    scan.hosts[0].ports = vec![open_tcp(8080, None), open_tcp(8080, None)];
    assert!(evaluate(&scan, &catalog).is_err());
}
