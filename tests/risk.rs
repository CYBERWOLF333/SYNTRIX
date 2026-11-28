//! Synthetic report fixtures; no network or vulnerability reproduction.
use serde_json::json;
use std::{fs, process::Command};
use syntrix::assess::model::{AssessmentReport, Finding, FindingStatus, Severity};
use syntrix::risk::{self, Priority};

fn fixture() -> AssessmentReport {
    serde_json::from_value(json!({"schema_version":1,"assessed_at":"2026-01-01T00:00:00Z",
        "scan":{"report_id":"c3035653-4aa7-43fc-96a1-0e43a228f804","scope":{"engagement":"test","source":"fixture"},"started_at":"2026-01-01T00:00:00Z","completed":true},
        "catalog":{"id":"test","revision":"1","advisory_count":0},"coverage":{"open_endpoints":1,"fingerprints_assessed":1,"endpoints_with_comparable_release":0,"confirmed":0,"suspected":0,"informational":0}, "findings":[]})).unwrap()
}

fn finding(id: &str, confidence: u8, severity: Severity, status: FindingStatus) -> Finding {
    serde_json::from_value(json!({"id":id,"endpoint":{"ip":"127.0.0.1","port":80,"transport":"tcp","protocol":"http"},"title":"Synthetic evidence",
        "status":status,"severity":severity,"confidence":confidence,"remediation":"Apply verified vendor guidance", "evidence":{"kind":"plain_http","http_version":"HTTP/1.1","status_code":200}})).unwrap()
}

#[test]
fn deduplicates_preserving_sources_and_never_promotes_certainty() {
    let mut input = fixture();
    let mut high = finding("CVE-2099-0123", 75, Severity::High, FindingStatus::Probable);
    high.intelligence=Some(serde_json::from_value(json!({"in_cached_kev":true,"citations_truncated":false,"citations":[{
        "source":"nvd","record_id":"CVE-2099-0123","url":"https://nvd.nist.gov/vuln/detail/CVE-2099-0123","status":"active",
        "cvss":{"version":"3.1","vector":"CVSS:3.1/AV:N","base_score":9.2,"authority":"fixture","primary":true}}]})).unwrap());
    input.findings = vec![
        finding(
            "cve-2099-0123",
            60,
            Severity::Critical,
            FindingStatus::Probable,
        ),
        high,
        finding(
            "http.cleartext_response",
            100,
            Severity::Informational,
            FindingStatus::Informational,
        ),
    ];
    let policy=serde_json::from_value(json!({"assets":{"127.0.0.1":{"importance":"critical","exposure":"external"}},"fixes":{"CVE-2099-0123":"update_available"}})).unwrap();
    let got = risk::prioritize(input, &policy).unwrap();
    assert_eq!(got.items.len(), 2);
    let first = &got.items[0];
    assert_eq!(first.priority, Priority::Critical);
    assert_eq!(first.observations.len(), 2);
    assert_eq!(first.observations[0].confidence, 75);
    assert_eq!(first.observations[0].severity, Severity::High);
    assert_eq!(first.observations[0].status, FindingStatus::Probable);
    assert_eq!(first.in_cached_kev, Some(true));
    assert!(first.next_step.starts_with("Verify"));
    assert_eq!(got.items[1].priority, Priority::Informational);
    assert_eq!(got.assets[0].findings, 2);
}

#[test]
fn offline_cli_and_invalid_confidence() {
    let mut input = fixture();
    input.findings.push(finding(
        "http.cleartext_response",
        101,
        Severity::Informational,
        FindingStatus::Informational,
    ));
    assert!(risk::prioritize(input.clone(), &risk::Policy::default()).is_err());
    input.findings[0].confidence = 100;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("findings.json");
    fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_syntrix"))
        .current_dir(temp.path())
        .arg("--audit-log")
        .arg("audit.log")
        .args(["risk", "findings.json"])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let report: risk::Report = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report.items[0].in_cached_kev, None);
    assert_eq!(report.scan.report_id, input.scan.report_id);
}

#[test]
fn potential_matches_rank_below_probable_and_ask_for_backport_checks() {
    // The schema-v1 fixture spells the old tier "suspected"; it must still load.
    let mut input = fixture();
    assert_eq!(input.coverage.probable, 0);
    input.schema_version = 2;
    let mut probable = finding("CVE-2099-0001", 60, Severity::High, FindingStatus::Probable);
    probable.endpoint.port = 81;
    let potential = finding(
        "CVE-2099-0002",
        60,
        Severity::High,
        FindingStatus::Potential,
    );
    input.findings = vec![potential, probable];
    let got = risk::prioritize(input, &Default::default()).unwrap();
    assert_eq!(got.items[0].id, "CVE-2099-0001");
    assert!(got.items[0].score > got.items[1].score);
    assert!(got.items[1].next_step.contains("backported"));
    let legacy: FindingStatus = serde_json::from_value(json!("suspected")).unwrap();
    assert_eq!(legacy, FindingStatus::Probable);
    let mut unsupported = fixture();
    unsupported.schema_version = 3;
    assert!(risk::prioritize(unsupported, &Default::default()).is_err());
}
