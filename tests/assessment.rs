//! Offline assessment of real Stage 4 observations from harmless loopback fixtures.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use syntrix::assess::model::{
    AssessmentReport, Build, Evidence, FindingStatus, ReleaseSource, Severity,
};
use syntrix::model::{ScanReport, ServiceProtocol};
use syntrix::scope::Scope;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
enum Reply {
    Http(&'static str),
    Https(TlsAcceptor),
    Ssh(&'static [u8]),
}

struct Fixture {
    port: u16,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn observe(reply: Reply) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let task = tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                Ok((stream, _)) = listener.accept() => {
                    count.fetch_add(1, Ordering::Relaxed);
                    let reply = reply.clone();
                    sessions.spawn(async move {
                        // Stage 4 first connects and closes without sending data.
                        let _ = timeout(Duration::from_secs(2), respond(stream, reply)).await;
                    });
                }
                Some(done) = sessions.join_next(), if !sessions.is_empty() => done.unwrap(),
            }
        }
    });
    Fixture {
        port,
        accepted,
        task,
    }
}

async fn respond(mut stream: TcpStream, reply: Reply) -> io::Result<()> {
    match reply {
        Reply::Http(server) => http(&mut stream, server).await,
        Reply::Https(acceptor) => http(&mut acceptor.accept(stream).await?, "nginx/1.26.2").await,
        Reply::Ssh(banner) => stream.write_all(banner).await,
    }
}

async fn http(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), server: &str) -> io::Result<()> {
    let mut input = BufReader::new(stream);
    let mut line = String::new();
    input.read_line(&mut line).await?;
    if line != "HEAD / HTTP/1.1\r\n" {
        return Ok(());
    }
    for _ in 0..8 {
        line.clear();
        if input.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            let response =
                format!("HTTP/1.1 200 OK\r\nServer: {server}\r\nContent-Length: 0\r\n\r\n");
            input.get_mut().write_all(response.as_bytes()).await?;
            input.get_mut().flush().await?;
            return Ok(());
        }
    }
    Ok(())
}

fn expired_tls() -> TlsAcceptor {
    // Deliberately expired, self-signed test-only certificate with the Stage 4 fixture key.
    let cert =
        CertificateDer::from_pem_slice(include_bytes!("fixtures/assessment-expired-cert.pem"))
            .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/fingerprint-localhost-key.pem"))
            .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

fn cli(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syntrix"));
    command
        .current_dir(dir)
        .kill_on_drop(true)
        .env_remove("SYNTRIX_SCOPE")
        .arg("--audit-log")
        .arg(dir.join("audit.log"));
    command
}

async fn run(command: &mut Command) -> Output {
    timeout(Duration::from_secs(10), command.output())
        .await
        .unwrap()
        .unwrap()
}

fn require_success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

async fn save_scan(
    dir: &Path,
    fixtures: &[&Fixture],
    tls_port: Option<u16>,
) -> (PathBuf, ScanReport) {
    let ports = fixtures
        .iter()
        .map(|f| f.port.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut scan = cli(dir);
    scan.args([
        "scan",
        "127.0.0.1",
        "--fingerprint",
        "--skip-discovery",
        "--no-dns",
        "--timeout-ms",
        "750",
        "--json",
        "-q",
        "-p",
    ])
    .arg(ports);
    if let Some(port) = tls_port {
        scan.arg("--fingerprint-hint").arg(format!("{port}:https"));
    }
    let json = require_success(run(&mut scan).await);
    let path = dir.join("scan.json");
    fs::write(&path, &json).unwrap();
    (path, serde_json::from_slice(&json).unwrap())
}

#[tokio::test]
async fn evaluates_saved_protocol_evidence_without_new_connections() {
    let dir = tempfile::tempdir().unwrap();
    let affected = observe(Reply::Http("Apache/2.4.63 (Unix)")).await;
    let fixed = observe(Reply::Http("Apache/2.4.66")).await;
    let packaged = observe(Reply::Http("Apache/2.4.63 (Debian)")).await;
    let tls = observe(Reply::Https(expired_tls())).await;
    let fixtures = [&affected, &fixed, &packaged, &tls];
    let (path, scan) = save_scan(dir.path(), &fixtures, Some(tls.port)).await;
    let accepted = fixtures.map(|f| f.accepted.load(Ordering::Relaxed));
    let peer = scan.hosts[0]
        .ports
        .iter()
        .find(|p| p.port == tls.port)
        .unwrap();
    let cert = peer
        .service
        .as_ref()
        .unwrap()
        .tls
        .as_ref()
        .unwrap()
        .certificate
        .as_ref()
        .unwrap();

    // An offline run neither resolves targets nor needs the current scope file.
    fs::write(dir.path().join("syntrix-scope.toml"), "not a scope file").unwrap();
    let output = require_success(run(cli(dir.path()).arg("assess").arg(path)).await);
    let report: AssessmentReport = serde_json::from_slice(&output).unwrap();
    assert_eq!(report.scan.report_id, scan.id);
    assert!(report.scan.completed);
    assert_eq!(report.catalog.id, "syntrix-curated");
    assert_eq!(report.coverage.open_endpoints, 4);
    // The Debian package is identified but only as a *potential* match:
    // vendors backport fixes without changing the upstream version.
    assert_eq!(report.coverage.endpoints_with_comparable_release, 4);
    assert_eq!(report.coverage.probable, 2);
    assert_eq!(report.coverage.potential, 2);
    assert_eq!(report.coverage.confirmed, 1);
    let inventory = &report.coverage.identified_releases;
    assert_eq!(
        inventory.len(),
        report.coverage.endpoints_with_comparable_release
    );
    assert!(inventory.iter().any(|r| r.endpoint.port == fixed.port
        && r.version == "2.4.66"
        && r.advisories_matched == 0));
    assert!(inventory.iter().any(
        |r| r.endpoint.port == packaged.port && r.build == Build::Distribution("Debian".into())
    ));
    assert_eq!(report.coverage.informational, 3);
    for finding in &report.findings {
        assert!(!finding.remediation.is_empty());
        match finding.status {
            FindingStatus::Probable => {
                assert_eq!(finding.endpoint.port, affected.port);
                let why = finding.explanation.as_deref().unwrap();
                assert!(
                    why.contains("Apache/2.4.63") && why.contains("version-only"),
                    "{why}"
                );
                assert!(finding.confidence <= 60);
                assert!(matches!(
                    finding.evidence,
                    Evidence::AdvertisedRelease {
                        source: ReleaseSource::HttpServerHeader,
                        ..
                    }
                ));
            }
            FindingStatus::Confirmed => {
                assert_eq!(finding.id, "tls.leaf_expired");
                assert_eq!(finding.severity, Severity::Medium);
                assert_eq!(finding.endpoint.protocol, ServiceProtocol::Https);
                assert_eq!(finding.endpoint.port, tls.port);
                assert!(
                    matches!(&finding.evidence, Evidence::CertificateValidity { sha256, not_after, .. } if *sha256 == cert.sha256 && *not_after == cert.not_after)
                );
            }
            FindingStatus::Informational => assert_eq!(finding.id, "http.cleartext_response"),
            FindingStatus::Potential => {
                assert_eq!(finding.endpoint.port, packaged.port);
                assert!(finding.confidence <= 40);
                assert!(
                    finding
                        .explanation
                        .as_deref()
                        .unwrap()
                        .contains("backported")
                );
                assert!(finding.fixed_version.is_some());
            }
        }
    }
    assert_eq!(
        fixtures.map(|f| f.accepted.load(Ordering::Relaxed)),
        accepted,
        "offline assessment must not reconnect"
    );
    let audit = fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(audit.contains("\"event\":\"assessment_finish\""));
}

#[tokio::test]
async fn loads_a_local_catalog_and_deduplicates_overlapping_release_criteria() {
    let dir = tempfile::tempdir().unwrap();
    let same_release = observe(Reply::Ssh(b"SSH-2.0-OpenSSH_9.8p1\r\n")).await;
    let newer_release = observe(Reply::Ssh(b"SSH-2.0-OpenSSH_9.8p2\r\n")).await;
    let vendor_build = observe(Reply::Ssh(b"SSH-2.0-OpenSSH_9.8p1 Debian-5\r\n")).await;
    let (scan, _) = save_scan(
        dir.path(),
        &[&same_release, &newer_release, &vendor_build],
        None,
    )
    .await;
    let catalog = dir.path().join("catalog.json");
    let findings = dir.path().join("findings.json");
    fs::write(
        &catalog,
        include_bytes!("fixtures/assessment-advisories.json"),
    )
    .unwrap();
    let stdout = require_success(
        run(cli(dir.path())
            .arg("assess")
            .arg(&scan)
            .arg("--signatures")
            .arg(&catalog)
            .arg("-o")
            .arg(&findings))
        .await,
    );
    assert!(stdout.is_empty());
    let report: AssessmentReport = serde_json::from_slice(&fs::read(&findings).unwrap()).unwrap();
    assert_eq!(report.catalog.id, "localhost-test-only");
    assert_eq!(report.coverage.endpoints_with_comparable_release, 3);
    assert_eq!(report.findings.len(), 2, "one finding per endpoint/CVE");
    let at = |port| {
        report
            .findings
            .iter()
            .find(|f| f.endpoint.port == port)
            .unwrap()
    };
    let (finding, vendor) = (at(same_release.port), at(vendor_build.port));
    // Same upstream release in a Debian package: matched, but only potential.
    assert_eq!(vendor.id, "CVE-2099-0001");
    assert_eq!(vendor.endpoint.port, vendor_build.port);
    assert_eq!(vendor.status, FindingStatus::Potential);
    assert!(vendor.confidence < finding.confidence);
    assert_eq!(finding.id, "CVE-2099-0001");
    assert_eq!(finding.status, FindingStatus::Probable);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.endpoint.port, same_release.port);
    assert!(
        matches!(&finding.evidence, Evidence::AdvertisedRelease { source: ReleaseSource::SshIdentification, observed_cpe, affected, .. }
        if *observed_cpe == affected.cpe && affected.version_range.is_none())
    );

    let original = fs::read(&scan).unwrap();
    let refuse = run(cli(dir.path())
        .arg("assess")
        .arg(&scan)
        .arg("-o")
        .arg(&scan))
    .await;
    assert!(!refuse.status.success());
    assert_eq!(
        fs::read(&scan).unwrap(),
        original,
        "findings output must not clobber its input"
    );
}

#[tokio::test]
async fn rejects_invalid_signatures_and_input_aliases_without_corrupting_files() {
    let dir = tempfile::tempdir().unwrap();
    let scan = dir.path().join("scan.json");
    let catalog = dir.path().join("wrong.json");
    let out = dir.path().join("findings.json");
    let synthetic = ScanReport::new(
        "fixture".into(),
        "safe".into(),
        Scope::implicit_loopback().summary(),
        vec![],
    );
    let original = serde_json::to_vec(&synthetic).unwrap();
    fs::write(&scan, &original).unwrap();
    fs::write(
        &catalog,
        include_str!("fixtures/assessment-advisories.json")
            .replace("9.8:p1:*:*:*:*:*:*", "9.8:p1:*:*:*:linux:*:*"),
    )
    .unwrap();
    let failed = run(cli(dir.path())
        .arg("assess")
        .arg(&scan)
        .arg("--signatures")
        .arg(&catalog)
        .arg("-o")
        .arg(&out))
    .await;
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("advisory catalog"));
    assert!(!out.exists());

    let alias = dir.path().join("alias.log");
    fs::hard_link(&scan, &alias).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_syntrix"));
    command
        .current_dir(dir.path())
        .kill_on_drop(true)
        .arg("--audit-log")
        .arg(alias)
        .arg("assess")
        .arg(&scan);
    let failed = run(&mut command).await;
    assert!(!failed.status.success());
    assert_eq!(
        fs::read(&scan).unwrap(),
        original,
        "audit log must not append into a report"
    );
}
