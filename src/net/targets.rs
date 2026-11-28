//! Target specification parsing and expansion.
//!
//! Supported forms:
//! * single address: `192.168.1.10`, `2001:db8::1`
//! * CIDR: `192.168.1.0/24`, `2001:db8::/120`
//! * IPv4 range: `192.168.1.10-20` or `192.168.1.10-192.168.1.20`
//! * hostname: `server.lab.internal`

use crate::net::dns;
use anyhow::{Result, anyhow, bail};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    Ip(IpAddr),
    Net(IpNet),
    Range(Ipv4Addr, Ipv4Addr),
    Host(String),
}

impl FromStr for TargetSpec {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            bail!("empty target");
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(TargetSpec::Ip(ip));
        }
        if s.contains('/') {
            let net: IpNet = s.parse().map_err(|_| anyhow!("invalid CIDR: {s}"))?;
            return Ok(TargetSpec::Net(net.trunc()));
        }
        if let Some((a, b)) = s.split_once('-')
            && let Ok(start) = a.parse::<Ipv4Addr>()
        {
            let end = if let Ok(end) = b.parse::<Ipv4Addr>() {
                end
            } else if let Ok(last) = b.parse::<u8>() {
                let o = start.octets();
                Ipv4Addr::new(o[0], o[1], o[2], last)
            } else {
                bail!("invalid IPv4 range: {s}");
            };
            if u32::from(end) < u32::from(start) {
                bail!("range end is before start: {s}");
            }
            return Ok(TargetSpec::Range(start, end));
        }
        if is_valid_hostname(s) {
            return Ok(TargetSpec::Host(
                s.trim_end_matches('.').to_ascii_lowercase(),
            ));
        }
        bail!("unrecognised target: {s}")
    }
}

/// RFC 1123-style hostname validation (underscores tolerated for internal names).
pub fn is_valid_hostname(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    // A purely numeric dotted string that failed IP parsing is not a hostname.
    if s.split('.').all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

impl TargetSpec {
    /// Number of addresses this spec expands to (hostnames count as 1 before resolution).
    pub fn address_count(&self) -> u128 {
        match self {
            TargetSpec::Ip(_) | TargetSpec::Host(_) => 1,
            TargetSpec::Net(n) => {
                let bits = n.max_prefix_len() - n.prefix_len();
                if bits >= 127 {
                    u128::MAX
                } else {
                    1u128 << bits
                }
            }
            TargetSpec::Range(a, b) => (u32::from(*b) - u32::from(*a)) as u128 + 1,
        }
    }

    /// Expand to addresses. Not valid for `Host`, which needs DNS resolution.
    fn expand_addresses(&self) -> Vec<IpAddr> {
        match self {
            TargetSpec::Ip(ip) => vec![*ip],
            TargetSpec::Net(n) => n.hosts().collect(),
            TargetSpec::Range(a, b) => (u32::from(*a)..=u32::from(*b))
                .map(|v| IpAddr::V4(Ipv4Addr::from(v)))
                .collect(),
            TargetSpec::Host(_) => Vec::new(),
        }
    }
}

/// Which address families to use when a hostname resolves to several addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Default)]
pub enum AddressFamily {
    /// IPv4 addresses if any exist, otherwise IPv6.
    #[default]
    Auto,
    V4,
    V6,
    Both,
}

/// A resolved, concrete target address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub ip: IpAddr,
    /// Hostnames (from user input) that resolved to this address.
    pub hostnames: Vec<String>,
    /// The original spec(s) this address came from.
    pub specs: Vec<String>,
}

/// Parse, resolve and expand target strings into a deduplicated, ordered list.
pub async fn expand_targets(
    specs: &[String],
    family: AddressFamily,
    max_hosts: usize,
) -> Result<Vec<Target>> {
    let mut map: BTreeMap<IpAddr, Target> = BTreeMap::new();
    let mut total: u128 = 0;

    for raw in specs {
        // Allow comma-separated lists inside a single argument.
        for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let spec: TargetSpec = part.parse()?;
            total = total.saturating_add(spec.address_count());
            if total > max_hosts as u128 {
                bail!(
                    "target list expands to more than {max_hosts} addresses (at '{part}'); \
                     narrow the range or raise --max-hosts"
                );
            }
            let (addrs, hostname) = match &spec {
                TargetSpec::Host(h) => {
                    let resolved = dns::resolve(h).await?;
                    (select_family(resolved, family), Some(h.clone()))
                }
                other => (other.expand_addresses(), None),
            };
            if addrs.is_empty() {
                bail!("target '{part}' produced no usable addresses for family {family:?}");
            }
            for ip in addrs {
                if map.len() >= max_hosts && !map.contains_key(&ip) {
                    bail!(
                        "resolved targets exceed {max_hosts} distinct addresses; narrow the scope or raise --max-hosts"
                    );
                }
                let t = map.entry(ip).or_insert_with(|| Target {
                    ip,
                    hostnames: vec![],
                    specs: vec![],
                });
                if let Some(h) = &hostname
                    && !t.hostnames.contains(h)
                {
                    t.hostnames.push(h.clone());
                }
                if !t.specs.iter().any(|s| s == part) {
                    t.specs.push(part.to_string());
                }
            }
        }
    }
    Ok(map.into_values().collect())
}

fn select_family(addrs: Vec<IpAddr>, family: AddressFamily) -> Vec<IpAddr> {
    let v4: Vec<IpAddr> = addrs.iter().copied().filter(IpAddr::is_ipv4).collect();
    let v6: Vec<IpAddr> = addrs.iter().copied().filter(IpAddr::is_ipv6).collect();
    let mut out = match family {
        AddressFamily::Auto => {
            if v4.is_empty() {
                v6
            } else {
                v4
            }
        }
        AddressFamily::V4 => v4,
        AddressFamily::V6 => v6,
        AddressFamily::Both => addrs,
    };
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_forms() {
        assert_eq!(
            "10.0.0.1".parse::<TargetSpec>().unwrap(),
            TargetSpec::Ip("10.0.0.1".parse().unwrap())
        );
        assert!(
            matches!("10.0.0.7/24".parse::<TargetSpec>().unwrap(), TargetSpec::Net(n) if n.to_string() == "10.0.0.0/24")
        );
        assert_eq!(
            "10.0.0.5-9".parse::<TargetSpec>().unwrap(),
            TargetSpec::Range("10.0.0.5".parse().unwrap(), "10.0.0.9".parse().unwrap())
        );
        assert_eq!(
            "Host.Example.COM.".parse::<TargetSpec>().unwrap(),
            TargetSpec::Host("host.example.com".into())
        );
        assert!("::1".parse::<TargetSpec>().is_ok());
        assert!("2001:db8::/126".parse::<TargetSpec>().is_ok());
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            "10.0.0.9-5",
            "300.1.1.1",
            "1.2.3",
            "bad_host!",
            "-lead.example",
            "10.0.0.0/33",
        ] {
            assert!(bad.parse::<TargetSpec>().is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn counts() {
        assert_eq!(
            "10.0.0.0/24".parse::<TargetSpec>().unwrap().address_count(),
            256
        );
        assert_eq!(
            "10.0.0.1-10.0.1.0"
                .parse::<TargetSpec>()
                .unwrap()
                .address_count(),
            256
        );
        assert_eq!(
            "::/0".parse::<TargetSpec>().unwrap().address_count(),
            u128::MAX
        );
    }

    #[tokio::test]
    async fn expands_and_dedups() {
        let t = expand_targets(
            &["10.0.0.0/30".into(), "10.0.0.1,10.0.0.2-3".into()],
            AddressFamily::Auto,
            100,
        )
        .await
        .unwrap();
        let ips: Vec<String> = t.iter().map(|t| t.ip.to_string()).collect();
        // /30 hosts() excludes network and broadcast addresses.
        assert_eq!(ips, vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        assert_eq!(t[0].specs.len(), 2);
    }

    #[tokio::test]
    async fn enforces_max_hosts() {
        let err = expand_targets(&["10.0.0.0/16".into()], AddressFamily::Auto, 1024)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("more than 1024"));
    }

    #[tokio::test]
    async fn resolves_localhost() {
        let t = expand_targets(&["localhost".into()], AddressFamily::V4, 10)
            .await
            .unwrap();
        assert!(t.iter().all(|t| t.ip.is_loopback()));
        assert_eq!(t[0].hostnames, vec!["localhost".to_string()]);
    }
}
