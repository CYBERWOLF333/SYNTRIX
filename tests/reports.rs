//! Saved-report workflow fixtures; these commands do not use sockets.
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use syntrix::model::{
    Certainty, HostResult, HostStatus, PortResult, PortState, ScanReport, Transport,
};
use syntrix::scope::Scope;

const FAKE_TOKEN: &str = "SYNTRIX_TEST_FAKE_SECRET_42";
fn cli(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_syntrix"));
    c.current_dir(root)
        .env("NVD_API_KEY", FAKE_TOKEN)
        .arg("--audit-log")
        .arg("audit.log");
    c
}
fn success(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}
fn input(root: &Path) -> ScanReport {
    let mut scan = ScanReport::new(
        format!("scan --private {FAKE_TOKEN}"),
        "safe".into(),
        Scope::implicit_loopback().summary(),
        vec!["127.0.0.1".into()],
    );
    scan.scope.engagement = "=SUM(1,2)<script>".into();
    scan.completed = true;
    let mut host = HostResult::new("127.0.0.1".parse().unwrap(), vec![]);
    host.status = HostStatus::Up;
    host.port_counts.open = 1;
    host.ports.push(PortResult{port:8080,transport:Transport::Tcp,state:PortState::Open,certainty:Certainty::Confirmed,reason:"test".into(),rtt_ms:None,attempts:1,response_preview:Some(FAKE_TOKEN.into()),
        service:Some(Box::new(serde_json::from_value(serde_json::json!({"protocol":"http","confidence":100,"evidence":"HTTP status line and headers", "http":{"version":"HTTP/1.1","status_code":200,"headers":{"server":["fixture"]}}})).unwrap()))});
    scan.hosts.push(host);
    scan.recompute_stats();
    fs::write(root.join("scan.json"), serde_json::to_vec(&scan).unwrap()).unwrap();
    scan
}
#[test]
fn saved_inventory_assessment_and_risk_export_to_all_formats() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let scan = input(root);
    success(
        cli(root)
            .args(["enumerate", "scan.json", "-o", "inventory.json"])
            .output()
            .unwrap(),
    );
    success(
        cli(root)
            .args(["assess", "scan.json", "-o", "findings.json"])
            .output()
            .unwrap(),
    );
    success(
        cli(root)
            .args(["risk", "findings.json", "-o", "risk.json"])
            .output()
            .unwrap(),
    );
    for format in ["json", "csv", "markdown", "html"] {
        let text = success(
            cli(root)
                .args([
                    "report",
                    "scan.json",
                    "--inventory",
                    "inventory.json",
                    "--findings",
                    "findings.json",
                    "--risk",
                    "risk.json",
                    "--format",
                    format,
                ])
                .output()
                .unwrap(),
        );
        assert!(text.contains("127.0.0.1") && text.contains("http"));
        assert!(!text.contains(FAKE_TOKEN));
        if format == "html" {
            assert!(text.contains("&lt;script&gt;") && !text.contains("<script>"));
        }
        if format == "csv" {
            assert!(text.contains("'=SUM"));
        }
        if format == "json" {
            let obj: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(obj["scan_id"], scan.id.to_string());
        }
    }
}
#[test]
fn report_rejects_unattributed_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let scan = input(root);
    let mut inv = syntrix::enumerate::collect(&scan).unwrap();
    inv.entries[0]
        .facts
        .insert("spoof".into(), "unsupported".into());
    fs::write(
        root.join("inventory.json"),
        serde_json::to_vec(&inv).unwrap(),
    )
    .unwrap();
    let out = cli(root)
        .args([
            "report",
            "scan.json",
            "--inventory",
            "inventory.json",
            "-o",
            "bad.html",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!root.join("bad.html").exists());
}
