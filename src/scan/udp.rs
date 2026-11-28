//! UDP scanning with protocol-aware payloads.
//!
//! Classification:
//! * any UDP response -> open (confirmed)
//! * ICMP port unreachable (ECONNREFUSED on a connected socket) -> closed (confirmed)
//! * other ICMP unreachable -> filtered (inferred)
//! * silence after retries -> open|filtered (uncertain)
//!
//! Empty datagrams rarely elicit replies, so well-known services get a valid,
//! harmless, read-only request. Note that hosts rate-limit ICMP errors (Linux:
//! `net.ipv4.icmp_ratelimit`), so closed ports can appear open|filtered when
//! scanning quickly; that is reported as uncertainty, not as an open port.

use super::ProbeCtx;
use crate::fingerprint::dns;
use crate::model::{Certainty, PortResult, PortState, Transport};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Build the probe payload for a destination port.
pub fn payload_for(port: u16) -> Vec<u8> {
    match port {
        // DNS: non-recursive query for the root NS set.
        53 => dns::QUERY.to_vec(),
        // TFTP: read request for a non-existent file (an error reply proves the service).
        69 => {
            let mut v = vec![0x00, 0x01];
            v.extend_from_slice(b"syntrix-probe.txt\0octet\0");
            v
        }
        // ONC RPC portmapper NULL procedure (program 100000 v2, proc 0, AUTH_NULL).
        111 => {
            let words: [u32; 10] = [0x5359_5301, 0, 2, 100_000, 2, 0, 0, 0, 0, 0];
            words.iter().flat_map(|w| w.to_be_bytes()).collect()
        }
        // NTP v4 client request.
        123 => {
            let mut v = vec![0u8; 48];
            v[0] = 0xE3;
            v
        }
        // NetBIOS name service NBSTAT query for "*".
        137 => {
            let mut v = vec![0x53, 0x59, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20];
            v.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            v.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]);
            v
        }
        // SNMPv1 GetRequest sysDescr.0, community "public" (standard discovery probe).
        161 => vec![
            0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA0, 0x1C, 0x02, 0x04, 0x53,
            0x59, 0x4E, 0x58, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01,
            0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ],
        // RIPv2 whole-table request.
        520 => {
            let mut v = vec![0x01, 0x02, 0x00, 0x00];
            v.extend_from_slice(&[0u8; 16]);
            v.extend_from_slice(&[0x00, 0x00, 0x00, 0x10]);
            v
        }
        // RMCP / ASF presence ping (IPMI).
        623 => vec![0x06, 0x00, 0xFF, 0x06, 0x00, 0x00, 0x11, 0xBE, 0x80, 0x00, 0x00, 0x00],
        // SSDP discovery.
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        // SIP OPTIONS (rport so the reply returns to our ephemeral port).
        5060 => b"OPTIONS sip:probe@syntrix.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 0.0.0.0:5060;rport;branch=z9hG4bK-syntrix\r\n\
Max-Forwards: 70\r\nTo: <sip:probe@syntrix.invalid>\r\nFrom: <sip:syntrix@syntrix.invalid>;tag=syntrix\r\n\
Call-ID: syntrix-probe\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        // mDNS legacy unicast query: _services._dns-sd._udp.local PTR, QU bit set.
        5353 => {
            let mut v = vec![0x53, 0x59, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            for label in ["_services", "_dns-sd", "_udp", "local"] {
                v.push(label.len() as u8);
                v.extend_from_slice(label.as_bytes());
            }
            v.extend_from_slice(&[0x00, 0x00, 0x0C, 0x80, 0x01]);
            v
        }
        // memcached UDP frame header + "version".
        11211 => {
            let mut v = vec![0x53, 0x59, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
            v.extend_from_slice(b"version\r\n");
            v
        }
        _ => Vec::new(),
    }
}

#[derive(Debug)]
pub enum UdpOutcome {
    Response { data: Vec<u8>, rtt: Duration },
    Refused { rtt: Duration },
    Unreachable { reason: &'static str },
    Timeout,
    LocalError(io::Error),
}

/// Send one probe and wait for a reply or an ICMP error.
pub async fn probe(addr: SocketAddr, payload: &[u8], timeout: Duration) -> UdpOutcome {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => return UdpOutcome::LocalError(e),
    };
    if let Err(e) = sock.connect(addr).await {
        return classify(e, Duration::ZERO);
    }
    let start = Instant::now();
    if let Err(e) = sock.send(payload).await {
        return classify(e, start.elapsed());
    }
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
        Err(_) => UdpOutcome::Timeout,
        Ok(Ok(n)) => {
            buf.truncate(n);
            UdpOutcome::Response {
                data: buf,
                rtt: start.elapsed(),
            }
        }
        Ok(Err(e)) => classify(e, start.elapsed()),
    }
}

fn classify(e: io::Error, rtt: Duration) -> UdpOutcome {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => UdpOutcome::Refused { rtt },
        io::ErrorKind::HostUnreachable => UdpOutcome::Unreachable {
            reason: "host-unreachable",
        },
        io::ErrorKind::NetworkUnreachable => UdpOutcome::Unreachable {
            reason: "net-unreachable",
        },
        io::ErrorKind::PermissionDenied => UdpOutcome::Unreachable {
            reason: "admin-prohibited",
        },
        _ => UdpOutcome::LocalError(e),
    }
}

pub use crate::net::preview_bytes as preview;

pub(crate) async fn udp_probe_with_retries(
    ctx: &ProbeCtx,
    addr: SocketAddr,
    identify_dns: bool,
) -> Option<PortResult> {
    let host = addr.ip();
    let payload = if identify_dns {
        dns::QUERY.to_vec()
    } else {
        payload_for(addr.port())
    };
    let mut attempts: u16 = 0;
    let mut timeouts: u16 = 0;
    let mut local_errors = 0u32;
    let mk = |state,
              reason: &str,
              certainty,
              rtt: Option<Duration>,
              attempts,
              preview: Option<String>| PortResult {
        port: addr.port(),
        transport: Transport::Udp,
        state,
        reason: reason.to_string(),
        certainty,
        rtt_ms: rtt.map(|d| d.as_secs_f64() * 1000.0),
        attempts,
        response_preview: preview,
        service: None,
    };
    loop {
        attempts += 1;
        let timeout = ctx.timeouts.timeout_for(host);
        let outcome = tokio::select! {
            biased;
            _=ctx.cancel.cancelled()=>return None,
            result=async{ctx.probes.fetch_add(1,Ordering::Relaxed);probe(addr,&payload,timeout).await}=>result,
        };
        match outcome {
            UdpOutcome::Response { data, rtt } => {
                ctx.timeouts.observe(host, rtt);
                ctx.limiter.on_success();
                let mut result = mk(
                    PortState::Open,
                    "udp-response",
                    Certainty::Confirmed,
                    Some(rtt),
                    attempts,
                    Some(preview(&data, 80)),
                );
                if identify_dns {
                    result.service = dns::identify(&data).map(Box::new);
                }
                return Some(result);
            }
            UdpOutcome::Refused { rtt } => {
                ctx.timeouts.observe(host, rtt);
                return Some(mk(
                    PortState::Closed,
                    "port-unreachable",
                    Certainty::Confirmed,
                    Some(rtt),
                    attempts,
                    None,
                ));
            }
            UdpOutcome::Unreachable { reason } => {
                return Some(mk(
                    PortState::Filtered,
                    reason,
                    Certainty::Inferred,
                    None,
                    attempts,
                    None,
                ));
            }
            UdpOutcome::Timeout => {
                timeouts += 1;
                if timeouts > u16::from(ctx.udp_retries) {
                    return Some(mk(
                        PortState::OpenFiltered,
                        "no-response",
                        Certainty::Uncertain,
                        None,
                        attempts,
                        None,
                    ));
                }
                if !ctx.retry(Duration::ZERO).await {
                    return None;
                }
            }
            UdpOutcome::LocalError(e) => {
                local_errors += 1;
                ctx.limiter.on_local_error();
                if local_errors >= 8 {
                    return Some(mk(
                        PortState::OpenFiltered,
                        &format!("local-error: {e}"),
                        Certainty::Uncertain,
                        None,
                        attempts,
                        None,
                    ));
                }
                if !ctx
                    .retry(Duration::from_millis(25 * u64::from(local_errors)))
                    .await
                {
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_payload_ber_lengths_are_consistent() {
        let p = payload_for(161);
        assert_eq!(p[0], 0x30);
        assert_eq!(p[1] as usize, p.len() - 2);
        let pdu = p.iter().position(|&b| b == 0xA0).unwrap();
        assert_eq!(p[pdu + 1] as usize, p.len() - pdu - 2);
    }

    #[test]
    fn fixed_payload_sizes() {
        assert_eq!(payload_for(123).len(), 48);
        assert_eq!(payload_for(111).len(), 40);
        assert_eq!(payload_for(137).len(), 50);
        assert!(payload_for(9999).is_empty());
    }

    #[tokio::test]
    async fn open_and_closed_on_loopback() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let open = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((_, from)) = srv.recv_from(&mut b).await {
                let _ = srv.send_to(b"pong", from).await;
            }
        });
        assert!(matches!(
            probe(open, b"ping", Duration::from_secs(1)).await,
            UdpOutcome::Response { .. }
        ));

        let closed = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(matches!(
            probe(closed, b"x", Duration::from_secs(1)).await,
            UdpOutcome::Refused { .. }
        ));
    }

    #[test]
    fn preview_escapes() {
        assert_eq!(preview(b"ok\r\n\x00", 10), "ok\\r\\n\\x00");
        assert_eq!(preview(b"abcdef", 3), "abc…");
    }
}
