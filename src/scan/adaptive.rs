//! Adaptive timing: per-host RTT estimation and AIMD concurrency control.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Jacobson/Karels RTT estimator (as used by TCP retransmission timers).
#[derive(Debug, Clone, Copy)]
struct Rtt {
    srtt: f64,
    rttvar: f64,
    samples: u32,
}

/// Per-host adaptive timeout calculator.
pub struct TimeoutEstimator {
    initial: Duration,
    min: Duration,
    max: Duration,
    hosts: Mutex<HashMap<IpAddr, Rtt>>,
}

impl TimeoutEstimator {
    pub fn new(initial: Duration, min: Duration, max: Duration) -> Self {
        Self {
            initial,
            min,
            max,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// Record a measured round trip (any definite response: open or closed).
    pub fn observe(&self, host: IpAddr, rtt: Duration) {
        let r = rtt.as_secs_f64();
        let mut m = self.hosts.lock().unwrap_or_else(|p| p.into_inner());
        m.entry(host)
            .and_modify(|e| {
                // RFC 6298: alpha = 1/8, beta = 1/4.
                e.rttvar = 0.75 * e.rttvar + 0.25 * (e.srtt - r).abs();
                e.srtt = 0.875 * e.srtt + 0.125 * r;
                e.samples += 1;
            })
            .or_insert(Rtt {
                srtt: r,
                rttvar: r / 2.0,
                samples: 1,
            });
    }

    /// Whether we have seen any response from the host.
    pub fn has_responded(&self, host: IpAddr) -> bool {
        self.hosts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&host)
    }

    /// Current timeout for a host. Until a few samples exist, the initial value
    /// is used so a single lucky fast reply does not cause premature timeouts.
    pub fn timeout_for(&self, host: IpAddr) -> Duration {
        let m = self.hosts.lock().unwrap_or_else(|p| p.into_inner());
        match m.get(&host) {
            Some(e) if e.samples >= 3 => {
                let t = Duration::from_secs_f64(e.srtt + 4.0 * e.rttvar);
                t.clamp(self.min, self.max)
            }
            Some(e) => {
                // Few samples: at least the initial timeout, more if RTT is large.
                Duration::from_secs_f64((e.srtt * 4.0).max(self.initial.as_secs_f64()))
                    .clamp(self.min, self.max)
            }
            None => self.initial.clamp(self.min, self.max),
        }
    }
}

/// AIMD concurrency limiter: grows on successful responses, shrinks on
/// signs of congestion (drops from responsive hosts, local resource errors).
pub struct AdaptiveLimiter {
    state: Mutex<LimState>,
    notify: Notify,
    min: usize,
    max: usize,
}

struct LimState {
    limit: f64,
    in_flight: usize,
}

/// Owned permit; releasing it (drop) frees a concurrency slot.
pub struct Permit {
    lim: Arc<AdaptiveLimiter>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut s = self.lim.state.lock().unwrap_or_else(|p| p.into_inner());
        s.in_flight -= 1;
        drop(s);
        self.lim.notify.notify_waiters();
    }
}

impl AdaptiveLimiter {
    pub fn new(min: usize, max: usize) -> Self {
        let min = min.max(1).min(max.max(1));
        let max = max.max(min);
        // Start in the middle of the range, like a slow-start threshold.
        let start = ((min + max) / 2).max(min) as f64;
        Self {
            state: Mutex::new(LimState {
                limit: start,
                in_flight: 0,
            }),
            notify: Notify::new(),
            min,
            max,
        }
    }

    pub async fn acquire(self: &Arc<Self>) -> Permit {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if (s.in_flight as f64) < s.limit.floor().max(1.0) {
                    s.in_flight += 1;
                    return Permit {
                        lim: Arc::clone(self),
                    };
                }
            }
            notified.await;
        }
    }

    /// Additive increase.
    pub fn on_success(&self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.limit = (s.limit + 1.0).min(self.max as f64);
        drop(s);
        self.notify.notify_waiters();
    }

    /// Mild decrease: probable packet loss.
    pub fn on_drop(&self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.limit = (s.limit * 0.95).max(self.min as f64);
    }

    /// Strong decrease: local resource exhaustion (EMFILE, ENOBUFS, ...).
    pub fn on_local_error(&self) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.limit = (s.limit * 0.5).max(self.min as f64);
    }

    pub fn current_limit(&self) -> usize {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).limit as usize
    }
}

/// Simple pacing rate limiter (no bursts): one probe every `1/rate` seconds.
pub struct RateLimiter {
    interval: Duration,
    next: tokio::sync::Mutex<tokio::time::Instant>,
}

impl RateLimiter {
    pub fn new(per_sec: u32) -> Self {
        let interval = Duration::from_secs_f64(1.0 / per_sec.max(1) as f64);
        Self {
            interval,
            next: tokio::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }

    /// Wait for the next send slot. Slots are spaced exactly `1/rate` apart, so
    /// the long-run average never exceeds the limit. Slots less than
    /// `SLACK` in the future are taken immediately, because the timer
    /// resolution (~1 ms) would otherwise cap throughput near 1000/s.
    pub async fn wait(&self) {
        const SLACK: Duration = Duration::from_millis(2);
        let slot = {
            let mut next = self.next.lock().await;
            let now = tokio::time::Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.interval;
            slot
        };
        let now = tokio::time::Instant::now();
        if slot > now + SLACK {
            tokio::time::sleep_until(slot).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn timeout_adapts_to_rtt() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let est = TimeoutEstimator::new(
            Duration::from_millis(1000),
            Duration::from_millis(50),
            Duration::from_millis(3000),
        );
        assert_eq!(est.timeout_for(ip), Duration::from_millis(1000));
        for _ in 0..20 {
            est.observe(ip, Duration::from_millis(10));
        }
        let t = est.timeout_for(ip);
        assert!(
            t >= Duration::from_millis(50) && t < Duration::from_millis(200),
            "{t:?}"
        );
        for _ in 0..50 {
            est.observe(ip, Duration::from_millis(2000));
        }
        assert!(est.timeout_for(ip) >= Duration::from_millis(2000));
        assert!(est.timeout_for(ip) <= Duration::from_millis(3000));
    }

    #[test]
    fn limiter_aimd_bounds() {
        let l = AdaptiveLimiter::new(4, 100);
        for _ in 0..500 {
            l.on_success();
        }
        assert_eq!(l.current_limit(), 100);
        for _ in 0..50 {
            l.on_local_error();
        }
        assert_eq!(l.current_limit(), 4);
    }

    #[tokio::test]
    async fn limiter_caps_in_flight() {
        let l = Arc::new(AdaptiveLimiter::new(3, 3));
        let peak = Arc::new(AtomicUsize::new(0));
        let cur = Arc::new(AtomicUsize::new(0));
        let mut handles = vec![];
        for _ in 0..20 {
            let (l, peak, cur) = (l.clone(), peak.clone(), cur.clone());
            handles.push(tokio::spawn(async move {
                let _p = l.acquire().await;
                let n = cur.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(n, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(5)).await;
                cur.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= 3);
    }

    #[tokio::test]
    async fn rate_limiter_paces() {
        let r = RateLimiter::new(200); // 5 ms interval
        let start = std::time::Instant::now();
        for _ in 0..21 {
            r.wait().await;
        }
        // 20 intervals of 5 ms, minus at most the 2 ms slack.
        assert!(
            start.elapsed() >= Duration::from_millis(97),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn rate_limiter_reaches_high_rates() {
        let r = RateLimiter::new(20_000);
        let start = std::time::Instant::now();
        for _ in 0..2000 {
            r.wait().await;
        }
        let e = start.elapsed();
        // Expected ~100 ms; must not be throttled to timer resolution (~2 s).
        assert!(
            e >= Duration::from_millis(95) && e < Duration::from_millis(400),
            "{e:?}"
        );
    }
}
