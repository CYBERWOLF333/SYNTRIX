//! Controlled loopback regressions for scope and bounded scan cancellation.
use std::{
    fs,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use syntrix::{
    app::Context,
    audit::AuditLog,
    config::Profile,
    model::{CheckStatus, PortState},
    net::targets::Target,
    pipeline::{ScanOptions, run_scan},
    scan::ScanEngine,
    scope::{Scope, ScopeFile},
};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

#[test]
fn scope_never_authorizes_non_loopback_by_default_name_or_ipv4_mapping() {
    let scope = Scope::implicit_loopback();
    assert!(
        scope
            .check("192.0.2.1".parse().unwrap(), &["localhost".into()])
            .is_err()
    );
    let file:ScopeFile=toml::from_str("[engagement]\nname='fixture'\nauthorized_by='test'\n[targets]\nallow=['::/0']\nexclude=['127.0.0.2']\n").unwrap();
    let scope = Scope::compile(file, "fixture".into(), chrono::Local::now().date_naive()).unwrap();
    assert!(
        scope
            .check("::ffff:127.0.0.2".parse().unwrap(), &[])
            .is_err()
    );
}

#[tokio::test]
async fn pipeline_rechecks_raw_library_targets_without_dispatching_a_probe() {
    let listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let file: ScopeFile = toml::from_str(
        "[engagement]\nname='fixture'\nauthorized_by='test'\n[targets]\nallow=['127.0.0.1']\n",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ctx = Context {
        scope: Scope::compile(file, "fixture".into(), chrono::Local::now().date_naive()).unwrap(),
        audit: AuditLog::open(&dir.path().join("audit.log")).unwrap(),
        command_line: "fixture".into(),
    };
    let report = run_scan(
        &ctx,
        ScanOptions {
            targets: vec![Target {
                ip: addr.ip(),
                hostnames: vec![],
                specs: vec![],
            }],
            target_specs: vec![],
            tcp_ports: vec![addr.port()],
            udp_ports: vec![],
            fingerprint: None,
            profile: Profile::Safe,
            tuning: Profile::Safe.tuning(),
            discovery: false,
            reverse_dns: false,
            show_closed: true,
            quiet: true,
        },
        CancellationToken::new(),
    )
    .await;
    assert!(!report.completed);
    assert_eq!(report.stats.probes_sent, 0);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.engine == "scope" && c.status == CheckStatus::Failed)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn maximum_udp_retries_are_finite_and_not_saturated() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let mut tuning = Profile::Aggressive.tuning().apply_overrides(
        None,
        Some(1),
        None,
        Some(u8::MAX),
        None,
        None,
    );
    tuning.max_timeout = Duration::from_millis(1);
    let engine = ScanEngine::new(tuning, CancellationToken::new());
    let endpoints = tokio::time::timeout(
        Duration::from_secs(5),
        engine.udp_scan(&[addr.ip()], &[addr.port()], Arc::new(|_, _| {})),
    )
    .await
    .unwrap();
    assert_eq!(endpoints[0].1.state, PortState::OpenFiltered);
    assert_eq!(endpoints[0].1.attempts, 256);
    assert_eq!(engine.probes_sent.load(Ordering::Relaxed), 256);
}

#[tokio::test]
async fn cancellation_interrupts_waiting_and_does_not_retry_udp() {
    let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let addresses = [addr.ip()];
    let ports = [addr.port()];
    let cancel = CancellationToken::new();
    let tuning =
        Profile::Safe
            .tuning()
            .apply_overrides(None, Some(5000), Some(1), Some(8), None, None);
    let engine = ScanEngine::new(tuning, cancel.clone());
    let work = engine.udp_scan(&addresses, &ports, Arc::new(|_, _| {}));
    let confirm = async {
        let mut b = [0; 64];
        listener.recv_from(&mut b).await.unwrap();
        cancel.cancel();
    };
    let (results, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(work, confirm)
    })
    .await
    .unwrap();
    assert!(results.is_empty());
    assert_eq!(engine.probes_sent.load(Ordering::Relaxed), 1);
}

#[test]
fn report_output_cannot_replace_or_append_to_scope() {
    let dir = tempfile::tempdir().unwrap();
    // The extension is accepted by the renderer; protect the input by identity.
    let file =
        "[engagement]\nname='fixture'\nauthorized_by='test'\n[targets]\nallow=['127.0.0.1']\n";
    fs::write(dir.path().join("scope.json"), file).unwrap();
    fs::hard_link(dir.path().join("scope.json"), dir.path().join("alias.json")).unwrap();
    for args in [
        vec![
            "--scope",
            "scope.json",
            "--audit-log",
            "audit.log",
            "scan",
            "127.0.0.1",
            "-o",
            "alias.json",
        ],
        vec![
            "--scope",
            "scope.json",
            "--audit-log",
            "alias.json",
            "scope",
            "show",
        ],
    ] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_syntrix"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert_eq!(
            fs::read_to_string(dir.path().join("scope.json")).unwrap(),
            file
        );
    }
}
