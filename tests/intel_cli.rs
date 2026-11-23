//! Offline CLI tests. No provider endpoints are contacted by this suite.

use std::path::Path;
use std::process::{Command, Output};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_syntrix"));
    cmd.current_dir(dir)
        .env_remove("SYNTRIX_SCOPE")
        .env_remove("NVD_API_KEY")
        .env_remove("GITHUB_TOKEN")
        .arg("--audit-log")
        .arg(dir.join("audit.log"));
    cmd
}

fn json(output: Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn creates_a_cache_only_on_update_and_reports_unknown_kev_before_first_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.sqlite3");
    // Data retrieval is not governed by the separate engagement scope. The
    // scoped scanner itself remains unchanged.
    std::fs::write(dir.path().join("syntrix-scope.toml"), "not a scope file").unwrap();
    let status = json(
        cli(dir.path())
            .arg("intel")
            .arg("--db")
            .arg(&path)
            .arg("status")
            .output()
            .unwrap(),
    );
    assert_eq!(status["initialized"], false);
    assert!(!path.exists());
    let result = json(
        cli(dir.path())
            .args([
                "intel", "update", "--source", "cve", "--source", "osv", "--db",
            ])
            .arg(&path)
            .output()
            .unwrap(),
    );
    let refreshes = result["refreshes"].as_array().unwrap();
    assert_eq!(refreshes.len(), 2);
    assert!(
        refreshes
            .iter()
            .all(|r| r["outcome"] == "skipped" && r["requests"] == 0)
    );
    assert!(path.is_file());
    let result = json(
        cli(dir.path())
            .args(["intel", "search", "cve-2099-5010", "--db"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert_eq!(result["cve"], "CVE-2099-5010");
    assert!(result["in_cached_kev"].is_null());
    assert!(result["records"].as_array().unwrap().is_empty());
    let result = json(
        cli(dir.path())
            .args(["intel", "lookup", "apache:http_server", "--db"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert!(!result["has_more"].as_bool().unwrap());
    let result = json(
        cli(dir.path())
            .args(["intel", "kev", "--db"])
            .arg(&path)
            .output()
            .unwrap(),
    );
    assert_eq!(result["catalog_available"], false);
    let status = json(
        cli(dir.path())
            .arg("intel")
            .arg("--db")
            .arg(&path)
            .arg("status")
            .output()
            .unwrap(),
    );
    assert_eq!(status["initialized"], true);
    assert_eq!(
        status["sources"].as_array().unwrap().len(),
        syntrix::intel::model::Source::ALL.len()
    );
}

#[test]
fn invalid_update_identifier_cannot_create_a_cache_or_become_a_request_url() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.sqlite3");
    let output = cli(dir.path())
        .args([
            "intel",
            "update",
            "--source",
            "osv",
            "--id",
            "https://example.invalid/v1/vulns",
            "--db",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!path.exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("example.invalid"));
}

#[test]
fn invalid_api_credentials_are_not_printed_or_written_to_the_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let marker = "SYNTRIX-TEST-SECRET";
    let output = cli(dir.path())
        .env("NVD_API_KEY", format!("{marker}! invalid"))
        .args([
            "intel",
            "update",
            "--source",
            "nvd",
            "--id",
            "CVE-2099-5010",
            "--db",
        ])
        .arg(dir.path().join("cache.sqlite3"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("invalid NVD_API_KEY"));
    assert!(!stdout.contains(marker));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
    assert!(
        !std::fs::read_to_string(dir.path().join("audit.log"))
            .unwrap()
            .contains(marker)
    );
}
