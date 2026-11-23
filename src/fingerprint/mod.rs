//! Opt-in identification of already-open endpoints using bounded, read-only probes.

mod banner;
mod database;
pub(crate) mod dns;
mod http;
mod ldap;
mod negotiate;
mod tls;
mod wire;

use crate::model::{HostResult, PortState, ServiceFingerprint, ServiceProtocol, Transport};
use crate::net::targets::is_valid_hostname;
use crate::scan::ScanEngine;
use crate::scope::{Authorization, Scope};
use futures::{StreamExt, stream};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

/// Prefer a particular wire probe on a selected port; never asserts its identity.
#[derive(Debug, Clone, Copy)]
pub struct ProbeHint(u16, ServiceProtocol);

impl FromStr for ProbeHint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use ServiceProtocol::*;
        let (port, protocol) = s.split_once(':').ok_or("expected PORT:PROTOCOL")?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("port must be in 1..=65535")?;
        let protocol = match protocol.to_ascii_lowercase().as_str() {
            "http" => Http,
            "https" => Https,
            "tls" => Tls,
            "ssh" => Ssh,
            "ftp" => Ftp,
            "smtp" => Smtp,
            "redis" => Redis,
            "mysql" => Mysql,
            "postgresql" => Postgresql,
            "smb" => Smb,
            "rdp" => Rdp,
            "mongodb" => Mongodb,
            "ldap" => Ldap,
            "dns" => Dns,
            _ => return Err(format!("unsupported fingerprint probe '{protocol}'")),
        };
        Ok(Self(port, protocol))
    }
}

#[derive(Debug, Default)]
pub struct FingerprintOptions {
    hints: BTreeMap<u16, ServiceProtocol>,
}

impl FingerprintOptions {
    pub fn new(hints: &[ProbeHint], tcp_ports: &[u16], udp_ports: &[u16]) -> anyhow::Result<Self> {
        let mut options = Self::default();
        for &ProbeHint(port, protocol) in hints {
            if !(tcp_ports.contains(&port)
                || protocol == ServiceProtocol::Dns && udp_ports.contains(&port))
            {
                anyhow::bail!(
                    "fingerprint hint {port}:{protocol} does not refer to a selected port (only DNS supports UDP)"
                );
            }
            if options.hints.insert(port, protocol).is_some() {
                anyhow::bail!("duplicate fingerprint hint for port {port}");
            }
        }
        Ok(options)
    }

    pub(crate) fn udp_dns(&self, port: u16) -> bool {
        port == 53 || self.hints.get(&port) == Some(&ServiceProtocol::Dns)
    }

    fn preferred(&self, port: u16) -> Option<ServiceProtocol> {
        use ServiceProtocol::*;
        self.hints.get(&port).copied().or(match port {
            21 | 2121 => Some(Ftp),
            22 => Some(Ssh),
            25 | 587 | 2525 => Some(Smtp),
            53 => Some(Dns),
            389 | 3268 => Some(Ldap),
            443 | 465 | 636 | 853 | 993 | 995 | 3269 | 8443 | 9443 => Some(Tls),
            445 => Some(Smb),
            3306 => Some(Mysql),
            3389 => Some(Rdp),
            5432 => Some(Postgresql),
            6379 => Some(Redis),
            27017..=27019 => Some(Mongodb),
            _ => None,
        })
    }
}

#[derive(Default)]
pub(crate) struct Summary {
    pub checked: usize,
    pub identified: usize,
}

pub(crate) async fn tcp_services(
    engine: &ScanEngine,
    scope: &Scope,
    hosts: &mut BTreeMap<IpAddr, HostResult>,
    options: &FingerprintOptions,
) -> Summary {
    let tls = tls::connector()
        .inspect_err(|err| tracing::warn!("TLS fingerprint probe unavailable: {err}"))
        .ok();
    let endpoints = hosts
        .values_mut()
        .filter_map(|host| {
            // Use only the already-resolved address. In a hostname-only engagement,
            // also restrict virtual-host selection to the name that authorized it.
            let auth = scope.check(host.ip, &host.hostnames).ok()?;
            let name = host
                .hostnames
                .iter()
                .map(String::as_str)
                .find(|name| {
                    is_valid_hostname(name)
                        && match &auth {
                            Authorization::ByAddress => true,
                            Authorization::ByHostname(allowed) => *name == allowed,
                        }
                })
                .map(|name| name.trim_end_matches('.'));
            let ip = host.ip;
            Some(
                host.ports
                    .iter_mut()
                    .filter(|p| p.transport == Transport::Tcp && p.state == PortState::Open)
                    .map(move |p| (SocketAddr::new(ip, p.port), name, p)),
            )
        })
        .flatten();

    let tls = tls.as_ref();
    let mut pending = stream::iter(endpoints)
        .map(|(addr, name, port)| async move {
            port.service = identify(engine, tls, addr, name, options.preferred(addr.port())).await;
            port.service.is_some()
        })
        .buffer_unordered(engine.tuning.max_concurrency.max(1));
    let mut summary = Summary::default();
    loop {
        tokio::select! {
            biased;
            _ = engine.cancel.cancelled() => break,
            result = pending.next() => match result {
                Some(identified) => {
                    summary.checked += 1;
                    summary.identified += usize::from(identified);
                }
                None => break,
            }
        }
    }
    summary
}

async fn identify(
    engine: &ScanEngine,
    tls: Option<&TlsConnector>,
    addr: SocketAddr,
    name: Option<&str>,
    hint: Option<ServiceProtocol>,
) -> Option<Box<ServiceFingerprint>> {
    use ServiceProtocol::*;
    let _permit = engine.limiter.acquire().await;
    // Some raw-printing services print anything received. Do not send
    // application data on these ports unless an operator explicitly asks.
    let allow_active = hint.is_some() || !(9100..=9107).contains(&addr.port());
    let (stream, deadline) = connect(engine, addr).await?;
    let mut stream = BufReader::new(stream);
    let banner_wait = if matches!(hint, Some(Ftp | Smtp | Ssh | Mysql)) {
        engine.tuning.initial_timeout
    } else {
        Duration::from_millis(150)
    };
    match timeout_at(deadline, banner::read(&mut stream, banner_wait))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
    {
        Some(banner::Banner::Identified(service)) => return Some(service),
        Some(banner::Banner::Ready(greeting)) if allow_active => {
            let ftp_first = hint == Some(Ftp);
            let service = timeout_at(
                deadline,
                banner::confirm_220(&mut stream, &greeting, ftp_first),
            )
            .await;
            if let Ok(Ok(Some(service))) = service {
                return Some(Box::new(service));
            }
            drop(stream);
            // The shared 220 code is not enough. Try the other protocol only
            // after receiving a fresh greeting, rather than sending unrelated probes.
            let (stream, deadline) = connect(engine, addr).await?;
            let mut stream = BufReader::new(stream);
            return timeout_at(deadline, async {
                match banner::read(&mut stream, banner_wait).await? {
                    Some(banner::Banner::Identified(service)) => Ok(Some(service)),
                    Some(banner::Banner::Ready(greeting)) => {
                        banner::confirm_220(&mut stream, &greeting, !ftp_first)
                            .await
                            .map(|r| r.map(Box::new))
                    }
                    None => Ok(None),
                }
            })
            .await
            .ok()?
            .ok()?;
        }
        _ => {}
    }
    drop(stream);
    if !allow_active {
        return None;
    }

    let authority = name.map_or_else(
        || addr.to_string(),
        |name| format!("{name}:{}", addr.port()),
    );
    let preferred = match hint {
        Some(Ftp | Smtp | Ssh | Mysql) | None => None,
        Some(Https) => Some(Tls),
        other => other,
    };
    // At most one banner connection and four active connections. Binary
    // protocols other than TLS are only probed on a corresponding port hint,
    // except for the bounded Redis PING fallback.
    for probe in preferred.into_iter().chain(
        [Http, Tls, Redis]
            .into_iter()
            .filter(|p| Some(*p) != preferred),
    ) {
        if probe == Tls && tls.is_none() {
            continue;
        }
        let (mut stream, deadline) = connect(engine, addr).await?;
        let result = if probe == Tls {
            tls::probe(tls?, stream, addr, name, &authority, deadline).await
        } else {
            timeout_at(deadline, async {
                match probe {
                    Http => http::probe(&mut stream, &authority).await,
                    Redis => database::redis(&mut stream).await,
                    Postgresql => database::postgres(&mut stream).await,
                    Mongodb => database::mongodb(&mut stream).await,
                    Smb => negotiate::smb(&mut stream).await,
                    Rdp => negotiate::rdp(&mut stream).await,
                    Ldap => ldap::probe(&mut stream).await,
                    Dns => dns::tcp(&mut stream).await,
                    _ => Ok(None),
                }
            })
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
        };
        if let Some(service) = result {
            return Some(Box::new(service));
        }
    }
    None
}

async fn connect(engine: &ScanEngine, addr: SocketAddr) -> Option<(TcpStream, Instant)> {
    // Same pacer and concurrency permit as the port scan. A probe is one
    // connection attempt, even when it includes a protocol negotiation.
    engine.rate.wait().await;
    if engine.cancel.is_cancelled() {
        return None;
    }
    let deadline = Instant::now().checked_add(engine.tuning.initial_timeout)?;
    engine.probes_sent.fetch_add(1, Ordering::Relaxed);
    match timeout_at(deadline, TcpStream::connect(addr)).await.ok()? {
        Ok(stream) => Some((stream, deadline)),
        Err(err) => {
            if matches!(
                err.raw_os_error(),
                Some(
                    libc::EMFILE
                        | libc::ENFILE
                        | libc::ENOBUFS
                        | libc::EADDRNOTAVAIL
                        | libc::ENOMEM
                )
            ) {
                engine.limiter.on_local_error();
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_must_not_expand_scan_targets_or_create_duplicate_probes() {
        let dns = "53530:dns".parse().unwrap();
        let redis = "6379:redis".parse().unwrap();
        assert!(FingerprintOptions::new(&[dns, redis], &[], &[53530, 6379]).is_err());
        assert!(FingerprintOptions::new(&[dns, dns], &[53530], &[]).is_err());
        assert!(FingerprintOptions::new(&[dns], &[], &[]).is_err());
        let hints = FingerprintOptions::new(&[dns, redis], &[6379], &[53530]).unwrap();
        assert!(hints.udp_dns(53530));
        assert!(!hints.udp_dns(6379));
        assert!("0:http".parse::<ProbeHint>().is_err());
    }
}
