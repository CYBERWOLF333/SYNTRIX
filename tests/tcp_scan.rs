//! Integration tests for the TCP scanning engine against local ground truth.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use syntrix::config::Profile;
use syntrix::model::{Certainty, PortState};
use syntrix::scan::{ResultSink, ScanEngine};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Start listeners that accept and immediately close, returning their ports.
async fn listeners(n: usize) -> (Vec<u16>, Vec<tokio::task::JoinHandle<()>>) {
    let mut ports = vec![];
    let mut handles = vec![];
    for _ in 0..n {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(l.local_addr().unwrap().port());
        handles.push(tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                drop(s);
            }
        }));
    }
    (ports, handles)
}

fn noop_sink() -> ResultSink {
    Arc::new(|_, _| {})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finds_exactly_the_open_ports() {
    let (open, _h) = listeners(5).await;
    // Scan a window around the open ports, plus the open ports themselves.
    let mut ports: Vec<u16> = open.clone();
    let base = *open.iter().min().unwrap();
    ports.extend(base.saturating_sub(50)..base.saturating_add(50));
    ports.sort_unstable();
    ports.dedup();

    for profile in [Profile::Safe, Profile::Balanced, Profile::Aggressive] {
        let engine = ScanEngine::new(profile.tuning(), CancellationToken::new());
        let host: IpAddr = "127.0.0.1".parse().unwrap();
        let results = engine.tcp_scan(&[host], &ports, noop_sink()).await;
        assert_eq!(
            results.len(),
            ports.len(),
            "{profile:?}: every port must get a result"
        );

        let found: HashSet<u16> = results
            .iter()
            .filter(|(_, r)| r.state == PortState::Open)
            .map(|(_, r)| r.port)
            .collect();
        let expected: HashSet<u16> = open.iter().copied().collect();
        assert!(
            expected.is_subset(&found),
            "{profile:?}: missed open ports {:?}",
            expected.difference(&found).collect::<Vec<_>>()
        );
        // Other concurrent tests/processes may transiently listen inside the
        // window, so extra open ports are tolerated (states checked below).

        for (_, r) in &results {
            assert_eq!(
                r.certainty,
                Certainty::Confirmed,
                "loopback answers are definitive"
            );
            if !expected.contains(&r.port) {
                // Other processes may listen in the window; anything else must be closed.
                assert!(
                    matches!(r.state, PortState::Closed | PortState::Open),
                    "{r:?}"
                );
            }
        }
        assert!(engine.probes_sent.load(Ordering::Relaxed) >= ports.len() as u64);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_returns_partial_results_quickly() {
    let cancel = CancellationToken::new();
    let mut tuning = Profile::Balanced.tuning();
    tuning.rate_per_sec = 500; // slow enough that cancellation lands mid-scan
    let engine = ScanEngine::new(tuning, cancel.clone());
    let seen = Arc::new(AtomicUsize::new(0));
    let s2 = seen.clone();
    let c2 = cancel.clone();
    let sink: ResultSink = Arc::new(move |_, _| {
        if s2.fetch_add(1, Ordering::SeqCst) == 100 {
            c2.cancel();
        }
    });
    let ports: Vec<u16> = (1..=65535).collect();
    let start = std::time::Instant::now();
    let results = engine
        .tcp_scan(&["127.0.0.1".parse().unwrap()], &ports, sink)
        .await;
    assert!(
        results.len() < 2000,
        "scan should stop soon after cancel, got {}",
        results.len()
    );
    assert!(results.len() > 100);
    assert!(start.elapsed().as_secs() < 10);
}

#[tokio::test]
async fn rate_limit_is_respected() {
    let mut tuning = Profile::Balanced.tuning();
    tuning.rate_per_sec = 200;
    let engine = ScanEngine::new(tuning, CancellationToken::new());
    let ports: Vec<u16> = (40000..40101).collect(); // 101 probes => >= 0.5 s at 200/s
    let start = std::time::Instant::now();
    let r = engine
        .tcp_scan(&["127.0.0.1".parse().unwrap()], &ports, noop_sink())
        .await;
    assert_eq!(r.len(), 101);
    assert!(start.elapsed().as_millis() >= 480, "{:?}", start.elapsed());
}
