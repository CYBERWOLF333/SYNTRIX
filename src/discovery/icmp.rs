//! ICMP echo using unprivileged "ping sockets" (SOCK_DGRAM + IPPROTO_ICMP).
//!
//! Linux allows these for groups in `net.ipv4.ping_group_range` without root.
//! The kernel fills in the identifier and checksum and only delivers replies
//! that belong to this socket. When unavailable, ICMP discovery is skipped
//! and recorded as such; it is never silently faked.

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const PAYLOAD: &[u8; 16] = b"SYNTRIX-ECHO-REQ";

/// Check whether unprivileged ICMP sockets can be opened for this family.
pub fn available(ipv6: bool) -> Result<(), io::Error> {
    open(ipv6).map(|_| ())
}

fn open(ipv6: bool) -> io::Result<Socket> {
    if ipv6 {
        Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6))
    } else {
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
    }
}

#[derive(Debug)]
pub enum EchoResult {
    Reply(Duration),
    /// An ICMP error (e.g. host unreachable) was reported for this target.
    Unreachable(String),
    NoReply,
}

/// Send up to `attempts` echo requests; return on the first matching reply.
pub async fn echo(ip: IpAddr, timeout: Duration, attempts: u8) -> io::Result<EchoResult> {
    echo_inner(ip, timeout, attempts, None).await
}

pub(super) async fn echo_paced(
    ip: IpAddr,
    timeout: Duration,
    attempts: u8,
    engine: &crate::scan::ScanEngine,
) -> io::Result<EchoResult> {
    echo_inner(ip, timeout, attempts, Some(engine)).await
}

async fn echo_inner(
    ip: IpAddr,
    timeout: Duration,
    attempts: u8,
    engine: Option<&crate::scan::ScanEngine>,
) -> io::Result<EchoResult> {
    let raw = open(ip.is_ipv6())?;
    raw.set_nonblocking(true)?;
    raw.connect(&SocketAddr::new(ip, 0).into())?;
    let sock = UdpSocket::from_std(std::net::UdpSocket::from(raw))?;

    let (req_type, reply_type) = if ip.is_ipv6() {
        (128u8, 129u8)
    } else {
        (8u8, 0u8)
    };
    let mut buf = [0u8; 1500];
    for seq in 1..=attempts.max(1) as u16 {
        let mut pkt = [0; 8 + PAYLOAD.len()];
        pkt[0] = req_type; // checksum and identifier are filled by the kernel
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        pkt[8..].copy_from_slice(PAYLOAD);
        if let Some(engine) = engine {
            if !engine.paced().await {
                return Ok(EchoResult::NoReply);
            }
            engine
                .probes_sent
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let start = Instant::now();
        match sock.send(&pkt).await {
            Ok(_) => {}
            Err(e) if is_unreachable(&e) => return Ok(EchoResult::Unreachable(e.to_string())),
            Err(e) => return Err(e),
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
                Err(_) => break, // timed out; next attempt
                Ok(Ok(n)) if n >= 8 => {
                    let r_seq = u16::from_be_bytes([buf[6], buf[7]]);
                    if buf[0] == reply_type && r_seq == seq && &buf[8..n] == PAYLOAD.as_slice() {
                        return Ok(EchoResult::Reply(start.elapsed()));
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) if is_unreachable(&e) => {
                    return Ok(EchoResult::Unreachable(e.to_string()));
                }
                Ok(Err(e)) => return Err(e),
            }
        }
    }
    Ok(EchoResult::NoReply)
}

fn is_unreachable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::ConnectionRefused
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_echo_when_available() {
        if available(false).is_err() {
            eprintln!("ping sockets unavailable here; skipping");
            return;
        }
        let r = echo("127.0.0.1".parse().unwrap(), Duration::from_secs(1), 2)
            .await
            .unwrap();
        assert!(matches!(r, EchoResult::Reply(_)), "{r:?}");
    }
}
