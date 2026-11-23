//! Scan profiles and tuning parameters.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Predefined timing/concurrency profiles. Defaults are deliberately conservative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Low concurrency and rate; suitable for fragile or production networks.
    Safe,
    /// Default: reasonable speed with modest network load.
    #[default]
    Balanced,
    /// High concurrency for lab networks you control.
    Aggressive,
}

impl Profile {
    pub fn name(&self) -> &'static str {
        match self {
            Profile::Safe => "safe",
            Profile::Balanced => "balanced",
            Profile::Aggressive => "aggressive",
        }
    }

    pub fn tuning(&self) -> Tuning {
        match self {
            Profile::Safe => Tuning {
                max_concurrency: 64,
                min_concurrency: 4,
                initial_timeout: Duration::from_millis(1500),
                min_timeout: Duration::from_millis(250),
                max_timeout: Duration::from_millis(5000),
                retries: 1,
                rate_per_sec: 200,
                udp_retries: 2,
                host_discovery_timeout: Duration::from_millis(1500),
                graceful_close: true,
            },
            Profile::Balanced => Tuning {
                max_concurrency: 512,
                min_concurrency: 16,
                initial_timeout: Duration::from_millis(1000),
                min_timeout: Duration::from_millis(100),
                max_timeout: Duration::from_millis(3000),
                retries: 1,
                rate_per_sec: 2000,
                udp_retries: 1,
                host_discovery_timeout: Duration::from_millis(1000),
                graceful_close: false,
            },
            Profile::Aggressive => Tuning {
                max_concurrency: 2048,
                min_concurrency: 64,
                initial_timeout: Duration::from_millis(600),
                min_timeout: Duration::from_millis(50),
                max_timeout: Duration::from_millis(1500),
                retries: 0,
                rate_per_sec: 10000,
                udp_retries: 1,
                host_discovery_timeout: Duration::from_millis(600),
                graceful_close: false,
            },
        }
    }
}

/// Tuning parameters for the probing engines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tuning {
    pub max_concurrency: usize,
    pub min_concurrency: usize,
    pub initial_timeout: Duration,
    pub min_timeout: Duration,
    pub max_timeout: Duration,
    /// Additional TCP attempts after a timeout (to separate loss from filtering).
    pub retries: u8,
    /// Global probe rate limit (probes per second).
    pub rate_per_sec: u32,
    pub udp_retries: u8,
    pub host_discovery_timeout: Duration,
    /// Close TCP probes with FIN (graceful) instead of RST. Gentler on fragile
    /// services, at the cost of TIME_WAIT sockets on the scanning host.
    pub graceful_close: bool,
}

impl Tuning {
    /// Apply user overrides and scope limits. Scope limits always win.
    pub fn apply_overrides(
        mut self,
        concurrency: Option<usize>,
        timeout_ms: Option<u64>,
        rate: Option<u32>,
        retries: Option<u8>,
        scope_max_rate: Option<u32>,
        scope_max_concurrency: Option<usize>,
    ) -> Self {
        if let Some(c) = concurrency {
            self.max_concurrency = c.max(1);
            self.min_concurrency = self.min_concurrency.min(self.max_concurrency);
        }
        if let Some(t) = timeout_ms {
            let t = Duration::from_millis(t.max(1));
            self.initial_timeout = t;
            self.max_timeout = self.max_timeout.max(t);
            self.min_timeout = self.min_timeout.min(t);
        }
        if let Some(r) = rate {
            self.rate_per_sec = r.max(1);
        }
        if let Some(r) = retries {
            self.retries = r;
            self.udp_retries = r.max(1);
        }
        if let Some(m) = scope_max_rate {
            self.rate_per_sec = self.rate_per_sec.min(m.max(1));
        }
        if let Some(m) = scope_max_concurrency {
            self.max_concurrency = self.max_concurrency.min(m.max(1));
            self.min_concurrency = self.min_concurrency.min(self.max_concurrency);
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_limits_override_user_values() {
        let t = Profile::Balanced.tuning().apply_overrides(
            Some(5000),
            None,
            Some(50_000),
            None,
            Some(100),
            Some(32),
        );
        assert_eq!(t.rate_per_sec, 100);
        assert_eq!(t.max_concurrency, 32);
        assert!(t.min_concurrency <= t.max_concurrency);
    }

    #[test]
    fn timeout_override_widens_bounds() {
        let t =
            Profile::Aggressive
                .tuning()
                .apply_overrides(None, Some(4000), None, None, None, None);
        assert_eq!(t.initial_timeout, Duration::from_millis(4000));
        assert!(t.max_timeout >= t.initial_timeout);
    }
}
