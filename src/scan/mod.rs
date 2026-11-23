//! Port scanning engine: bounded, adaptive, rate-limited, cancellable.

pub mod adaptive;
pub mod ports;
pub mod tcp;
pub mod udp;

use crate::config::Tuning;
use crate::fingerprint::FingerprintOptions;
use crate::model::{Certainty, PortResult, PortState, Transport};
use adaptive::{AdaptiveLimiter, RateLimiter, TimeoutEstimator};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tcp::ProbeOutcome;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Callback invoked for every finished port probe (used for live progress).
pub type ResultSink = Arc<dyn Fn(IpAddr, &PortResult) + Send + Sync>;

/// Shared probing infrastructure. One instance per run so that rate limits
/// and congestion state apply across all engines.
pub struct ScanEngine {
    pub tuning: Tuning,
    pub limiter: Arc<AdaptiveLimiter>,
    pub rate: Arc<RateLimiter>,
    pub timeouts: Arc<TimeoutEstimator>,
    pub probes_sent: Arc<AtomicU64>,
    pub cancel: CancellationToken,
}

impl ScanEngine {
    pub fn new(mut tuning: Tuning, cancel: CancellationToken) -> Self {
        let fd_cap = raise_nofile_limit().saturating_sub(128).max(16) as usize;
        if tuning.max_concurrency > fd_cap {
            tracing::warn!("capping concurrency at {fd_cap} (open-file limit)");
            tuning.max_concurrency = fd_cap;
            tuning.min_concurrency = tuning.min_concurrency.min(fd_cap);
        }
        Self {
            limiter: Arc::new(AdaptiveLimiter::new(
                tuning.min_concurrency,
                tuning.max_concurrency,
            )),
            rate: Arc::new(RateLimiter::new(tuning.rate_per_sec)),
            timeouts: Arc::new(TimeoutEstimator::new(
                tuning.initial_timeout,
                tuning.min_timeout,
                tuning.max_timeout,
            )),
            probes_sent: Arc::new(AtomicU64::new(0)),
            tuning,
            cancel,
        }
    }

    /// TCP connect scan of every (host, port) pair. Returns results for every
    /// probe that completed; on cancellation the list is partial.
    pub async fn tcp_scan(
        &self,
        hosts: &[IpAddr],
        ports: &[u16],
        sink: ResultSink,
    ) -> Vec<(IpAddr, PortResult)> {
        self.fan_out(hosts, ports, sink, |ctx, addr| async move {
            tcp_probe_with_retries(&ctx, addr).await
        })
        .await
    }

    /// UDP scan of every (host, port) pair with protocol-aware payloads.
    pub async fn udp_scan(
        &self,
        hosts: &[IpAddr],
        ports: &[u16],
        sink: ResultSink,
    ) -> Vec<(IpAddr, PortResult)> {
        self.udp_scan_with_detection(hosts, ports, sink, None).await
    }

    pub(crate) async fn udp_scan_with_detection(
        &self,
        hosts: &[IpAddr],
        ports: &[u16],
        sink: ResultSink,
        fingerprint: Option<&FingerprintOptions>,
    ) -> Vec<(IpAddr, PortResult)> {
        self.fan_out(hosts, ports, sink, |ctx, addr| {
            let identify_dns = fingerprint.is_some_and(|options| options.udp_dns(addr.port()));
            async move { udp::udp_probe_with_retries(&ctx, addr, identify_dns).await }
        })
        .await
    }

    fn probe_ctx(&self) -> ProbeCtx {
        ProbeCtx {
            limiter: self.limiter.clone(),
            rate: self.rate.clone(),
            timeouts: self.timeouts.clone(),
            probes: self.probes_sent.clone(),
            retries: self.tuning.retries,
            udp_retries: self.tuning.udp_retries,
            graceful: self.tuning.graceful_close,
        }
    }

    /// Bounded, rate-limited, cancellable fan-out over (host, port) pairs.
    /// Ports are iterated in the outer loop so load is spread across hosts.
    async fn fan_out<F, Fut>(
        &self,
        hosts: &[IpAddr],
        ports: &[u16],
        sink: ResultSink,
        probe: F,
    ) -> Vec<(IpAddr, PortResult)>
    where
        F: Fn(ProbeCtx, SocketAddr) -> Fut,
        Fut: std::future::Future<Output = PortResult> + Send + 'static,
    {
        let mut results = Vec::with_capacity(hosts.len() * ports.len().min(1024));
        let mut set: JoinSet<(IpAddr, PortResult)> = JoinSet::new();

        'outer: for &port in ports {
            for &host in hosts {
                let permit = tokio::select! {
                    _ = self.cancel.cancelled() => break 'outer,
                    p = self.limiter.acquire() => p,
                };
                tokio::select! {
                    _ = self.cancel.cancelled() => break 'outer,
                    _ = self.rate.wait() => {}
                }
                let fut = probe(self.probe_ctx(), SocketAddr::new(host, port));
                let sink = sink.clone();
                set.spawn(async move {
                    let _permit = permit;
                    let r = fut.await;
                    sink(host, &r);
                    (host, r)
                });
                while let Some(done) = set.try_join_next() {
                    collect(done, &mut results);
                }
            }
        }
        while let Some(done) = set.join_next().await {
            collect(done, &mut results);
        }
        results
    }
}

fn collect(
    done: Result<(IpAddr, PortResult), tokio::task::JoinError>,
    out: &mut Vec<(IpAddr, PortResult)>,
) {
    match done {
        Ok(r) => out.push(r),
        Err(e) => tracing::error!("probe task failed: {e}"),
    }
}

/// Per-probe handle to the shared engine state.
#[derive(Clone)]
pub(crate) struct ProbeCtx {
    pub(crate) limiter: Arc<AdaptiveLimiter>,
    pub(crate) rate: Arc<RateLimiter>,
    pub(crate) timeouts: Arc<TimeoutEstimator>,
    pub(crate) probes: Arc<AtomicU64>,
    pub(crate) retries: u8,
    pub(crate) udp_retries: u8,
    pub(crate) graceful: bool,
}

async fn tcp_probe_with_retries(ctx: &ProbeCtx, addr: SocketAddr) -> PortResult {
    let host = addr.ip();
    let mut attempts: u8 = 0;
    let mut timeouts_seen: u8 = 0;
    let mut local_errors: u32 = 0;
    loop {
        attempts = attempts.saturating_add(1);
        ctx.probes.fetch_add(1, Ordering::Relaxed);
        let timeout = ctx.timeouts.timeout_for(host);
        let mk = |state, reason: &str, certainty, rtt: Option<Duration>| PortResult {
            port: addr.port(),
            transport: Transport::Tcp,
            state,
            reason: reason.to_string(),
            certainty,
            rtt_ms: rtt.map(|d| d.as_secs_f64() * 1000.0),
            attempts,
            response_preview: None,
            service: None,
        };
        match tcp::probe(addr, timeout, ctx.graceful).await {
            ProbeOutcome::Open { rtt } => {
                ctx.timeouts.observe(host, rtt);
                ctx.limiter.on_success();
                return mk(
                    PortState::Open,
                    "connect-ok",
                    Certainty::Confirmed,
                    Some(rtt),
                );
            }
            ProbeOutcome::Closed { rtt } => {
                ctx.timeouts.observe(host, rtt);
                ctx.limiter.on_success();
                return mk(
                    PortState::Closed,
                    "conn-refused",
                    Certainty::Confirmed,
                    Some(rtt),
                );
            }
            ProbeOutcome::Unreachable { reason, rtt } => {
                return mk(PortState::Filtered, reason, Certainty::Inferred, Some(rtt));
            }
            ProbeOutcome::Timeout => {
                timeouts_seen += 1;
                // Only treat a timeout as congestion if the host has answered before.
                if ctx.timeouts.has_responded(host) {
                    ctx.limiter.on_drop();
                }
                if timeouts_seen > ctx.retries {
                    return mk(
                        PortState::Filtered,
                        "no-response",
                        Certainty::Uncertain,
                        None,
                    );
                }
                ctx.rate.wait().await;
            }
            ProbeOutcome::LocalError(e) => {
                local_errors += 1;
                ctx.limiter.on_local_error();
                if local_errors >= 8 {
                    tracing::warn!("{addr}: giving up after repeated local errors: {e}");
                    return mk(
                        PortState::Filtered,
                        &format!("local-error: {e}"),
                        Certainty::Uncertain,
                        None,
                    );
                }
                tracing::debug!("{addr}: local error ({e}), backing off");
                tokio::time::sleep(Duration::from_millis(25 * local_errors as u64)).await;
                attempts = attempts.saturating_sub(1);
            }
        }
    }
}

/// Raise the soft RLIMIT_NOFILE to the hard limit; returns the resulting soft limit.
pub fn raise_nofile_limit() -> u64 {
    // SAFETY: getrlimit/setrlimit with a valid, properly initialised struct.
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return 1024;
        }
        if rl.rlim_cur < rl.rlim_max {
            let want = libc::rlimit {
                rlim_cur: rl.rlim_max,
                rlim_max: rl.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &want) == 0 {
                rl.rlim_cur = rl.rlim_max;
            }
        }
        rl.rlim_cur
    }
}
