//! TCP connect probing and result classification.
//!
//! A full connect() is used, so no raw-socket privileges are required.
//! Classification:
//! * handshake completed            -> open      (confirmed)
//! * RST / ECONNREFUSED             -> closed    (confirmed)
//! * ICMP unreachable (EHOSTUNREACH,
//!   ENETUNREACH, ...)              -> filtered  (inferred)
//! * no answer within timeout       -> filtered  (uncertain, after retries)
//! * local resource error           -> retried; never silently classified

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpSocket;

#[derive(Debug)]
pub enum ProbeOutcome {
    Open { rtt: Duration },
    Closed { rtt: Duration },
    Unreachable { reason: &'static str, rtt: Duration },
    Timeout,
    LocalError(io::Error),
}

/// Perform one TCP connect probe. With `graceful` the connection is closed
/// with FIN; otherwise it is aborted with RST (avoids TIME_WAIT build-up).
pub async fn probe(addr: SocketAddr, timeout: Duration, graceful: bool) -> ProbeOutcome {
    let sock = match if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    } {
        Ok(s) => s,
        Err(e) => return ProbeOutcome::LocalError(e),
    };
    if !graceful {
        let _ = sock.set_zero_linger();
    }
    let start = Instant::now();
    match tokio::time::timeout(timeout, sock.connect(addr)).await {
        Err(_) => ProbeOutcome::Timeout,
        Ok(Ok(stream)) => {
            let rtt = start.elapsed();
            drop(stream);
            ProbeOutcome::Open { rtt }
        }
        Ok(Err(e)) => classify_error(e, start.elapsed()),
    }
}

fn classify_error(e: io::Error, rtt: Duration) -> ProbeOutcome {
    use io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused | ConnectionReset => ProbeOutcome::Closed { rtt },
        HostUnreachable => ProbeOutcome::Unreachable {
            reason: "host-unreachable",
            rtt,
        },
        NetworkUnreachable => ProbeOutcome::Unreachable {
            reason: "net-unreachable",
            rtt,
        },
        PermissionDenied => ProbeOutcome::Unreachable {
            reason: "admin-prohibited",
            rtt,
        },
        TimedOut => ProbeOutcome::Timeout,
        _ => match e.raw_os_error() {
            // EMFILE, ENFILE, ENOBUFS, EADDRNOTAVAIL, ENOMEM: our problem, not the target's.
            Some(
                libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::EADDRNOTAVAIL | libc::ENOMEM,
            ) => ProbeOutcome::LocalError(e),
            Some(libc::EPROTO) | Some(libc::EHOSTDOWN) => ProbeOutcome::Unreachable {
                reason: "host-down",
                rtt,
            },
            _ => ProbeOutcome::LocalError(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn open_and_closed_on_loopback() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = l.local_addr().unwrap();
        assert!(matches!(
            probe(open, Duration::from_secs(1), false).await,
            ProbeOutcome::Open { .. }
        ));
        assert!(matches!(
            probe(open, Duration::from_secs(1), true).await,
            ProbeOutcome::Open { .. }
        ));

        // Bind then drop to obtain a port that is (almost certainly) closed.
        let closed = {
            let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            t.local_addr().unwrap()
        };
        assert!(matches!(
            probe(closed, Duration::from_secs(1), false).await,
            ProbeOutcome::Closed { .. }
        ));
    }

    #[test]
    fn local_errors_not_misclassified() {
        let e = io::Error::from_raw_os_error(libc::EMFILE);
        assert!(matches!(
            classify_error(e, Duration::ZERO),
            ProbeOutcome::LocalError(_)
        ));
        let e = io::Error::from_raw_os_error(libc::EHOSTUNREACH);
        assert!(matches!(
            classify_error(e, Duration::ZERO),
            ProbeOutcome::Unreachable { .. }
        ));
    }
}
