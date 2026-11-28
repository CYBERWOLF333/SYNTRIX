//! Offline, table-driven validation of CVE correlation against the verified
//! bundled catalog. Fixtures are realistic service banners captured as saved
//! scan JSON; nothing here opens a socket or needs internet access.
//!
//! Pipeline under test: service fingerprint → product/version extraction →
//! advisory matching → evidence tier/confidence → severity → risk scoring.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use syntrix::assess::{
    self,
    catalog::{AdvisorySource, OfflineSource},
    model::{AssessmentReport, Build, Finding, FindingStatus, Severity},
};
use syntrix::model::ScanReport;
use syntrix::risk;

/// How a fixture presents itself on the wire.
#[derive(Clone, Copy)]
enum Wire {
    /// HTTP `Server:` header value.
    Http(&'static str),
    /// SSH identification line.
    Ssh(&'static str),
    /// FTP 220 greeting.
    Ftp(&'static str),
    /// SMTP 220 greeting.
    Smtp(&'static str),
}

fn service(wire: Wire, confidence: u8) -> Value {
    match wire {
        Wire::Http(server) => json!({
            "protocol": "http", "confidence": confidence, "evidence": "fixture",
            "http": {"version": "HTTP/1.1", "status_code": 200, "headers": {"server": [server]}}
        }),
        Wire::Ssh(banner) => {
            json!({"protocol": "ssh", "confidence": confidence, "evidence": "fixture", "banner": banner})
        }
        Wire::Ftp(banner) => {
            json!({"protocol": "ftp", "confidence": confidence, "evidence": "fixture", "banner": banner})
        }
        Wire::Smtp(banner) => {
            json!({"protocol": "smtp", "confidence": confidence, "evidence": "fixture", "banner": banner})
        }
    }
}

fn port(n: u16, service: Value, certainty: &str) -> Value {
    json!({"port": n, "transport": "tcp", "state": "open", "reason": "syn-ack",
           "certainty": certainty, "attempts": 1, "service": service})
}

fn scan(ports: Vec<Value>) -> ScanReport {
    let open = ports.len();
    serde_json::from_value(json!({
        "id": "6f1c2d3e-4b5a-4c6d-8e7f-001122334455", "tool": "syntrix", "version": "test",
        "started_at": "2026-11-28T10:00:00Z", "finished_at": "2026-11-28T10:01:00Z",
        "completed": true, "command_line": "fixture", "profile": "safe",
        "scope": {"engagement": "fixture", "authorized_by": null, "reference": null, "source": "fixture"},
        "targets": ["192.0.2.10"],
        "hosts": [{"ip": "192.0.2.10", "status": "up", "ports": ports,
                   "port_counts": {"open": open, "closed": 0, "filtered": 0, "open_filtered": 0}}],
        "checks": [], "stats": {"hosts_targeted": 1, "hosts_up": 1, "probes_sent": 1,
            "ports_open": open, "ports_closed": 0, "ports_filtered": 0, "ports_open_filtered": 0,
            "duration_secs": 1.0}
    }))
    .unwrap()
}

fn assess_one(wire: Wire) -> AssessmentReport {
    let catalog = OfflineSource::Bundled.load().unwrap();
    assess::evaluate(
        &scan(vec![port(8080, service(wire, 100), "confirmed")]),
        &catalog,
    )
    .unwrap()
}

fn cves(report: &AssessmentReport) -> BTreeSet<&str> {
    report
        .findings
        .iter()
        .filter(|f| f.id.starts_with("CVE-"))
        .map(|f| f.id.as_str())
        .collect()
}

/// (fixture, CVEs that must match, CVEs that must not match)
const BOUNDARIES: &[(Wire, &[&str], &[&str])] = &[
    // --- Apache HTTP Server -----------------------------------------------
    (
        Wire::Http("Apache/2.4.49 (Unix)"),
        &[
            "CVE-2021-41773",
            "CVE-2021-42013",
            "CVE-2021-44790",
            "CVE-2022-31813",
            "CVE-2023-25690",
        ],
        &["CVE-2021-40438", "CVE-2019-0211"],
    ),
    (
        Wire::Http("Apache/2.4.48"),
        &["CVE-2021-40438"],
        &["CVE-2021-41773", "CVE-2021-42013"],
    ),
    (
        Wire::Http("Apache/2.4.50"),
        &["CVE-2021-42013"],
        &["CVE-2021-41773"],
    ),
    (
        Wire::Http("Apache/2.4.51"),
        &["CVE-2021-44790"],
        &["CVE-2021-42013"],
    ),
    (
        Wire::Http("Apache/2.4.52"),
        &["CVE-2022-31813"],
        &["CVE-2021-44790"],
    ),
    (
        Wire::Http("Apache/2.4.55"),
        &["CVE-2023-25690"],
        &["CVE-2022-31813"],
    ),
    (
        Wire::Http("Apache/2.4.56"),
        &["CVE-2024-38476"],
        &["CVE-2023-25690"],
    ),
    (
        Wire::Http("Apache/2.4.59"),
        &["CVE-2024-38474", "CVE-2024-38476"],
        &[],
    ),
    (
        Wire::Http("Apache/2.4.60"),
        &["CVE-2025-53020"],
        &["CVE-2024-38474", "CVE-2024-38476"],
    ),
    (Wire::Http("Apache/2.4.38"), &["CVE-2019-0211"], &[]),
    (Wire::Http("Apache/2.4.39"), &[], &["CVE-2019-0211"]),
    (
        Wire::Http("Apache/2.4.16"),
        &[],
        &["CVE-2019-0211", "CVE-2025-53020"],
    ),
    (
        Wire::Http("Apache/2.4.63"),
        &["CVE-2025-53020", "CVE-2025-55753"],
        &[],
    ),
    (
        Wire::Http("Apache/2.4.64"),
        &["CVE-2025-55753"],
        &["CVE-2025-53020"],
    ),
    (Wire::Http("Apache/2.4.29"), &[], &["CVE-2025-55753"]),
    // 2.2.x predates the 2.4.0 lower bound of these advisories.
    (
        Wire::Http("Apache/2.2.34"),
        &[],
        &["CVE-2024-38476", "CVE-2024-38474", "CVE-2023-25690"],
    ),
    // --- nginx ----------------------------------------------------------------
    (
        Wire::Http("nginx/1.20.0"),
        &["CVE-2021-23017", "CVE-2022-41741"],
        &[],
    ),
    (
        Wire::Http("nginx/1.20.1"),
        &["CVE-2022-41741"],
        &["CVE-2021-23017"],
    ),
    (Wire::Http("nginx/0.6.17"), &[], &["CVE-2021-23017"]),
    (Wire::Http("nginx/1.0.15"), &["CVE-2022-41741"], &[]),
    (Wire::Http("nginx/1.0.6"), &[], &["CVE-2022-41741"]),
    (Wire::Http("nginx/1.1.2"), &[], &["CVE-2022-41741"]),
    (Wire::Http("nginx/1.22.0"), &["CVE-2022-41741"], &[]),
    (Wire::Http("nginx/1.22.1"), &[], &["CVE-2022-41741"]),
    (Wire::Http("nginx/1.23.1"), &["CVE-2022-41741"], &[]),
    (Wire::Http("nginx/1.23.2"), &[], &["CVE-2022-41741"]),
    // --- OpenSSH (portable numbering) --------------------------------------
    (Wire::Ssh("SSH-2.0-OpenSSH_4.3p2"), &["CVE-2024-6387"], &[]),
    (Wire::Ssh("SSH-2.0-OpenSSH_4.4p1"), &[], &["CVE-2024-6387"]),
    (
        Wire::Ssh("SSH-2.0-OpenSSH_6.1p1"),
        &["CVE-2018-15473"],
        &["CVE-2021-41617"],
    ),
    (Wire::Ssh("SSH-2.0-OpenSSH_6.2p1"), &["CVE-2021-41617"], &[]),
    (Wire::Ssh("SSH-2.0-OpenSSH_7.7p1"), &["CVE-2018-15473"], &[]),
    (
        Wire::Ssh("SSH-2.0-OpenSSH_7.8p1"),
        &["CVE-2021-41617"],
        &["CVE-2018-15473"],
    ),
    (
        Wire::Ssh("SSH-2.0-OpenSSH_8.4p1"),
        &["CVE-2023-48795"],
        &["CVE-2024-6387"],
    ),
    (Wire::Ssh("SSH-2.0-OpenSSH_8.5p1"), &["CVE-2024-6387"], &[]),
    (Wire::Ssh("SSH-2.0-OpenSSH_8.7p1"), &["CVE-2021-41617"], &[]),
    (Wire::Ssh("SSH-2.0-OpenSSH_8.8p1"), &[], &["CVE-2021-41617"]),
    (Wire::Ssh("SSH-2.0-OpenSSH_9.5p1"), &["CVE-2023-48795"], &[]),
    (
        Wire::Ssh("SSH-2.0-OpenSSH_9.6p1"),
        &["CVE-2024-6387"],
        &["CVE-2023-48795"],
    ),
    (Wire::Ssh("SSH-2.0-OpenSSH_9.7p1"), &["CVE-2024-6387"], &[]),
    (Wire::Ssh("SSH-2.0-OpenSSH_9.8p1"), &[], &["CVE-2024-6387"]),
    // --- FTP / SMTP -----------------------------------------------------------
    (Wire::Ftp("220 (vsFTPd 2.3.4)"), &["CVE-2011-2523"], &[]),
    (Wire::Ftp("220 (vsFTPd 2.3.5)"), &[], &["CVE-2011-2523"]),
    (
        Wire::Ftp("220 ProFTPD 1.3.5 Server (ProFTPD Default Installation) [192.0.2.10]"),
        &["CVE-2015-3306"],
        &[],
    ),
    (
        Wire::Smtp("220 mx.example.net ESMTP Exim 4.86.2 Tue, 04 Jun 2019 10:00:00 +0000"),
        &[],
        &["CVE-2019-10149"],
    ),
    (
        Wire::Smtp("220 mx.example.net ESMTP Exim 4.87 Tue, 04 Jun 2019 10:00:00 +0000"),
        &["CVE-2019-10149"],
        &[],
    ),
    (
        Wire::Smtp("220 mx.example.net ESMTP Exim 4.91 Tue, 04 Jun 2019 10:00:00 +0000"),
        &["CVE-2019-10149"],
        &[],
    ),
    (
        Wire::Smtp("220 mx.example.net ESMTP Exim 4.92 Tue, 04 Jun 2019 10:00:00 +0000"),
        &[],
        &["CVE-2019-10149"],
    ),
];

fn label(wire: Wire) -> &'static str {
    match wire {
        Wire::Http(s) | Wire::Ssh(s) | Wire::Ftp(s) | Wire::Smtp(s) => s,
    }
}

#[test]
fn affected_versions_match_and_boundary_versions_do_not() {
    for &(wire, must, must_not) in BOUNDARIES {
        let report = assess_one(wire);
        let got = cves(&report);
        for cve in must {
            assert!(
                got.contains(cve),
                "{} should match {cve}; got {got:?}",
                label(wire)
            );
        }
        for cve in must_not {
            assert!(!got.contains(cve), "{} must not match {cve}", label(wire));
        }
    }
}

#[test]
fn patched_releases_produce_no_cve_findings() {
    for wire in [
        Wire::Http("Apache/2.4.66"),
        Wire::Http("nginx/1.27.3"),
        Wire::Ssh("SSH-2.0-OpenSSH_9.9p1"),
        Wire::Ftp("220 (vsFTPd 3.0.5)"),
        Wire::Smtp("220 mx.example.net ESMTP Exim 4.98 Tue, 04 Jun 2024 10:00:00 +0000"),
    ] {
        let report = assess_one(wire);
        assert!(cves(&report).is_empty(), "{} is patched", label(wire));
        // Identification still happens, which explains *why* nothing matched.
        let [release] = report.coverage.identified_releases.as_slice() else {
            panic!("{} should be identified", label(wire))
        };
        assert_eq!(release.advisories_matched, 0);
    }
}

/// Banners for other products, ambiguous versions or proxies must never be
/// coerced into a CVE match, and must not be listed as identified releases.
#[test]
fn wrong_product_and_ambiguous_versions_never_match() {
    for wire in [
        Wire::Http("Apache/2.4"),                  // no patch level
        Wire::Http("Apache/2.4.49-rc1"),           // pre-release suffix
        Wire::Http("Apache"),                      // product only
        Wire::Http("Apache-Coyote/1.1"),           // Tomcat, not httpd
        Wire::Http("Microsoft-IIS/10.0"),          // unsupported product
        Wire::Http("openresty/1.21.4.1"),          // nginx derivative, own versioning
        Wire::Http("Apache/2.4.49 (Hacked)"),      // unknown platform comment
        Wire::Http("Proxy Apache/2.4.49"),         // not the leading product token
        Wire::Http("Apache/2.4.49 something/1.0"), // trailing token without platform
        Wire::Ssh("SSH-2.0-dropbear_2022.83"),     // different SSH server
        Wire::Ssh("SSH-2.0-OpenSSH_9.6"),          // OpenBSD-native numbering
        Wire::Ssh("SSH-1.99-OpenSSH_8.5p1"),       // legacy protocol announcement
        Wire::Ftp("220 ProFTPD 1.3.5a Server"),    // letter releases unsupported
        Wire::Ftp("220 Welcome to vsFTPd 2.3.4"),  // free-form greeting
        Wire::Smtp("220 mx.example.net ESMTP Postfix (Ubuntu)"),
    ] {
        let report = assess_one(wire);
        assert!(cves(&report).is_empty(), "{} must not match", label(wire));
        assert!(
            report.coverage.identified_releases.is_empty(),
            "{} must not be identified",
            label(wire)
        );
    }
}

#[test]
fn forwarded_responses_are_not_attributed_to_the_backend() {
    let mut svc = service(Wire::Http("Apache/2.4.49"), 100);
    svc["http"]["headers"]["via"] = json!(["1.1 edge-proxy"]);
    let catalog = OfflineSource::Bundled.load().unwrap();
    let report = assess::evaluate(&scan(vec![port(80, svc, "confirmed")]), &catalog).unwrap();
    assert!(cves(&report).is_empty());
}

#[test]
fn weak_fingerprints_and_unconfirmed_ports_are_not_assessed() {
    let catalog = OfflineSource::Bundled.load().unwrap();
    let wire = Wire::Http("Apache/2.4.49");
    let report = assess::evaluate(
        &scan(vec![
            port(80, service(wire, 89), "confirmed"),
            port(81, service(wire, 100), "inferred"),
        ]),
        &catalog,
    )
    .unwrap();
    assert_eq!(report.coverage.open_endpoints, 2);
    assert_eq!(report.coverage.fingerprints_assessed, 0);
    assert!(report.findings.is_empty());
}

/// Version-only evidence never yields "confirmed"; tiers and confidence caps
/// follow the strength of the product identity.
#[test]
fn tiers_and_confidence_caps_follow_identity_strength() {
    let cases: &[(Wire, FindingStatus, u8)] = &[
        (
            Wire::Http("Apache/2.4.49 (Unix)"),
            FindingStatus::Probable,
            60,
        ),
        (
            Wire::Ssh("SSH-2.0-OpenSSH_9.6p1"),
            FindingStatus::Probable,
            75,
        ),
        (Wire::Ftp("220 (vsFTPd 2.3.4)"), FindingStatus::Probable, 70),
        (
            Wire::Smtp("220 mx ESMTP Exim 4.89 Mon, 01 Jan 2024 00:00:00 +0000"),
            FindingStatus::Probable,
            70,
        ),
        (
            Wire::Http("Apache/2.4.58 (Ubuntu)"),
            FindingStatus::Potential,
            40,
        ),
        (
            Wire::Http("nginx/1.18.0 (Ubuntu)"),
            FindingStatus::Potential,
            40,
        ),
        (
            Wire::Ssh("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
            FindingStatus::Potential,
            40,
        ),
        (
            Wire::Ssh("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"),
            FindingStatus::Potential,
            40,
        ),
    ];
    for &(wire, tier, cap) in cases {
        let report = assess_one(wire);
        let matches: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.id.starts_with("CVE-"))
            .collect();
        assert!(
            !matches.is_empty(),
            "{} should match something",
            label(wire)
        );
        for f in matches {
            assert_eq!(f.status, tier, "{} {}", label(wire), f.id);
            assert!(
                f.confidence <= cap,
                "{} {} confidence {}",
                label(wire),
                f.id,
                f.confidence
            );
            assert_ne!(f.status, FindingStatus::Confirmed);
        }
        if tier == FindingStatus::Potential {
            assert!(matches!(
                report.coverage.identified_releases[0].build,
                Build::Distribution(_)
            ));
            assert_eq!(report.coverage.probable, 0);
        }
    }
}

/// Every CVE finding is self-explaining and carries verified, sourced data.
#[test]
fn findings_explain_matches_and_carry_verified_metadata() {
    let report = assess_one(Wire::Http("Apache/2.4.49 (Unix)"));
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == "CVE-2021-41773")
        .unwrap();
    let why = finding.explanation.as_deref().unwrap();
    assert!(why.contains("Apache/2.4.49 (Unix)"), "{why}");
    assert!(why.contains("apache:http_server 2.4.49 exactly"), "{why}");
    assert!(why.contains("version-only correlation"), "{why}");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.fixed_version.as_deref(), Some("2.4.51"));
    let facts = finding.catalog_facts.as_ref().unwrap();
    assert_eq!(facts.cvss.as_ref().unwrap().base_score, Some(9.8));
    assert_eq!(facts.vendor_severity.as_deref(), Some("critical"));
    assert!(facts.cisa_kev_date_added.is_some());
    assert!(facts.verified_on.is_some());
    assert!(
        finding
            .reference
            .as_deref()
            .unwrap()
            .starts_with("https://httpd.apache.org/")
    );

    let ranged = report
        .findings
        .iter()
        .find(|f| f.id == "CVE-2023-25690")
        .unwrap();
    assert!(
        ranged
            .explanation
            .as_deref()
            .unwrap()
            .contains("2.4.0 ≤ v ≤ 2.4.55"),
        "{:?}",
        ranged.explanation
    );
    for f in report.findings.iter().filter(|f| f.id.starts_with("CVE-")) {
        assert!(
            !f.remediation.is_empty() && f.explanation.is_some(),
            "{}",
            f.id
        );
        let links = assess::links::all(&f.id);
        assert!(links.iter().all(|l| l.url.starts_with("https://")));
    }
}

/// Every bundled advisory is verified, sourced and internally consistent.
#[test]
fn bundled_catalog_entries_are_verified_and_sourced() {
    let doc: Value = serde_json::from_slice(include_bytes!("../data/advisories.json")).unwrap();
    let advisories = doc["advisories"].as_array().unwrap();
    assert_eq!(advisories.len(), 20);
    for a in advisories {
        let cve = a["cve"].as_str().unwrap();
        let v = &a["verification"];
        assert!(
            v["verified_on"].is_string(),
            "{cve} lacks verification date"
        );
        let sources = v["sources"].as_array().unwrap();
        assert_eq!(
            sources[0].as_str().unwrap(),
            format!("https://nvd.nist.gov/vuln/detail/{cve}"),
            "{cve} must cite NVD first"
        );
        assert!(
            sources.len() >= 2,
            "{cve} needs a vendor or primary source too"
        );
        assert!(a["cvss"]["base_score"].is_number(), "{cve} lacks CVSS");
    }
    // The loader enforces severity/CVSS agreement; prove it rejects drift.
    let mut tampered = doc.clone();
    tampered["advisories"][0]["severity"] = json!("low");
    let bytes = serde_json::to_vec(&tampered).unwrap();
    assert!(assess::catalog::Catalog::from_json(&bytes).is_err());
}

/// Full pipeline through risk scoring, using only the offline catalog.
#[test]
fn full_pipeline_scores_risk_from_verified_catalog_facts() {
    let catalog = OfflineSource::Bundled.load().unwrap();
    let report = assess::evaluate(
        &scan(vec![
            port(
                21,
                service(Wire::Ftp("220 (vsFTPd 2.3.4)"), 95),
                "confirmed",
            ),
            port(
                80,
                service(Wire::Http("Apache/2.4.49 (Unix)"), 100),
                "confirmed",
            ),
            port(
                8080,
                service(Wire::Http("Apache/2.4.49 (Debian)"), 100),
                "confirmed",
            ),
            port(
                22,
                service(Wire::Ssh("SSH-2.0-OpenSSH_9.9p1"), 98),
                "confirmed",
            ),
        ]),
        &catalog,
    )
    .unwrap();
    assert_eq!(
        report.coverage.confirmed, 0,
        "version evidence never confirms"
    );
    assert!(report.coverage.probable > 0 && report.coverage.potential > 0);
    let json = serde_json::to_value(&report).unwrap();
    let reloaded: AssessmentReport = serde_json::from_value(json).unwrap();
    let priorities = risk::prioritize(reloaded, &Default::default()).unwrap();

    let item = |id: &str, port: u16| {
        priorities
            .items
            .iter()
            .find(|i| i.id == id && i.observations[0].endpoint.port == port)
            .unwrap_or_else(|| panic!("{id} on {port}"))
    };
    let upstream = item("CVE-2021-41773", 80);
    let packaged = item("CVE-2021-41773", 8080);
    assert_eq!(
        upstream.base_cvss,
        Some(9.8),
        "catalog CVSS used without a cache"
    );
    assert!(
        upstream
            .factors
            .iter()
            .any(|f| f.reason.contains("CISA KEV since 2021-11-03") && f.points > 0),
        "{:?}",
        upstream.factors
    );
    assert_eq!(upstream.in_cached_kev, None, "no live cache was consulted");
    assert!(
        upstream.score > packaged.score,
        "distribution build ranks lower"
    );
    assert!(packaged.next_step.contains("backported"));
    assert!(upstream.next_step.starts_with("Verify"));
    let backdoor = item("CVE-2011-2523", 21);
    assert!(backdoor.observations[0].remediation.contains("compromised"));
    assert!(
        !priorities
            .items
            .iter()
            .any(|i| i.observations[0].endpoint.port == 22)
    );
}
