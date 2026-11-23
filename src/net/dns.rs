//! Forward and reverse DNS using the system resolver (honours /etc/hosts and resolv.conf).

use anyhow::{Context, Result, anyhow};
use std::net::IpAddr;
use std::time::Duration;

/// Resolve a hostname to all of its addresses.
pub async fn resolve(host: &str) -> Result<Vec<IpAddr>> {
    let h = host.to_string();
    let addrs = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
            dns_lookup::lookup_host(&h).map(|it| it.collect::<Vec<_>>())
        }),
    )
    .await
    .map_err(|_| anyhow!("DNS resolution of {host} timed out"))?
    .context("DNS resolver task failed")?
    .map_err(|e| anyhow!("could not resolve {host}: {e:?}"))?;
    let mut addrs: Vec<IpAddr> = addrs;
    addrs.sort();
    addrs.dedup();
    if addrs.is_empty() {
        return Err(anyhow!("{host} resolved to no addresses"));
    }
    Ok(addrs)
}

/// Reverse (PTR) lookup. Returns `None` when no name exists or the lookup times out.
pub async fn reverse(ip: IpAddr, timeout: Duration) -> Option<String> {
    let res = tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip)),
    )
    .await
    .ok()?
    .ok()?
    .ok()?;
    // getnameinfo may echo the numeric address back; that is not a PTR record.
    if res.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(res)
    }
}
