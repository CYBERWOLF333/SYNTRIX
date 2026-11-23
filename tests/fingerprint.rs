//! End-to-end fingerprint tests with protocol-speaking, ephemeral loopback fixtures.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use syntrix::app::Context;
use syntrix::audit::AuditLog;
use syntrix::config::Profile;
use syntrix::fingerprint::FingerprintOptions;
use syntrix::model::{
    CheckStatus, PortResult, PortState, ScanReport, ServiceFingerprint, ServiceProtocol, Transport,
};
use syntrix::net::targets::Target;
use syntrix::pipeline::{ScanOptions, run_scan};
use syntrix::scope::Scope;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const DNS_QUERY: &[u8] = b"\x53\x59\0\0\0\x01\0\0\0\0\0\0\0\0\x02\0\x01";

struct Fixture {
    port: u16,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn listen<F, Fut>(handler: F) -> Fixture
where
    F: Fn(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let listener = TcpListener::bind((IP, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let task = tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                Ok((stream, _)) = listener.accept() => {
                    count.fetch_add(1, Ordering::Relaxed);
                    let session = handler(stream);
                    // The initial port scan just connects and closes. Fixture
                    // I/O errors from that connection are normal.
                    sessions.spawn(async { let _ = timeout(Duration::from_secs(5), session).await; });
                }
                Some(result) = sessions.join_next(), if !sessions.is_empty() => result.unwrap(),
            }
        }
    });
    Fixture {
        port,
        accepted,
        task,
    }
}

fn context(dir: &tempfile::TempDir) -> Context {
    Context {
        scope: Scope::implicit_loopback(),
        audit: AuditLog::open(&dir.path().join("audit.jsonl")).unwrap(),
        command_line: "localhost fingerprint fixture".into(),
    }
}

fn options(
    tcp_ports: Vec<u16>,
    udp_ports: Vec<u16>,
    hints: &[(u16, &str)],
    ms: u64,
) -> ScanOptions {
    let hints: Vec<_> = hints
        .iter()
        .map(|(p, name)| format!("{p}:{name}").parse().unwrap())
        .collect();
    ScanOptions {
        targets: vec![Target {
            ip: IP,
            hostnames: vec!["localhost".into()],
            specs: vec!["localhost".into()],
        }],
        target_specs: vec!["localhost".into()],
        fingerprint: Some(FingerprintOptions::new(&hints, &tcp_ports, &udp_ports).unwrap()),
        tcp_ports,
        udp_ports,
        profile: Profile::Balanced,
        tuning: Profile::Balanced.tuning().apply_overrides(
            Some(16),
            Some(ms),
            None,
            Some(0),
            None,
            None,
        ),
        discovery: false,
        reverse_dns: false,
        show_closed: true,
        quiet: true,
    }
}

async fn scan(opts: ScanOptions) -> ScanReport {
    let dir = tempfile::tempdir().unwrap();
    timeout(
        Duration::from_secs(5),
        run_scan(&context(&dir), opts, CancellationToken::new()),
    )
    .await
    .unwrap()
}

fn port(report: &ScanReport, number: u16, transport: Transport) -> &PortResult {
    report.hosts[0]
        .ports
        .iter()
        .find(|p| p.port == number && p.transport == transport)
        .unwrap()
}

fn service(
    report: &ScanReport,
    number: u16,
    transport: Transport,
    protocol: ServiceProtocol,
) -> &ServiceFingerprint {
    let result = port(report, number, transport);
    assert_eq!(result.state, PortState::Open);
    let service = result
        .service
        .as_ref()
        .unwrap_or_else(|| panic!("no {protocol} fingerprint on {number}/{transport}"));
    assert_eq!(service.protocol, protocol);
    assert!((1..=100).contains(&service.confidence));
    service
}

async fn require_bytes(stream: &mut (impl AsyncRead + Unpin), expected: &[u8]) -> io::Result<()> {
    let mut data = vec![0; expected.len()];
    stream.read_exact(&mut data).await?;
    require(data == expected)
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected fixture request",
        ))
    }
}

async fn head(stream: &mut (impl AsyncRead + Unpin), authority: &str) -> io::Result<()> {
    require_bytes(stream, b"HEAD / HTTP/1.1\r\n").await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut host = false;
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return require(false);
        }
        if line == "\r\n" {
            return require(host);
        }
        host |= line.trim_end() == format!("Host: {authority}");
    }
}

async fn tls_listener(https: bool) -> Fixture {
    // Deliberately public, self-signed test certificate and key. Never use in production.
    let cert =
        CertificateDer::from_pem_slice(include_bytes!("fixtures/fingerprint-localhost-cert.pem"))
            .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/fingerprint-localhost-key.pem"))
            .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    listen(move |stream| {
        let acceptor = acceptor.clone();
        async move {
            let port = stream.local_addr()?.port();
            let mut tls = acceptor.accept(stream).await?;
            require(tls.get_ref().1.server_name() == Some("localhost"))?;
            head(&mut tls, &format!("localhost:{port}")).await?;
            if https {
                tls.write_all(b"HTTP/1.1 403 Forbidden\r\nServer: lab-tls/1\r\n\r\n")
                    .await?;
                tls.flush().await?;
            } else {
                // Silent application layer: TLS metadata must survive the HEAD timeout.
                let _ = tls.read_u8().await;
            }
            Ok(())
        }
    })
    .await
}

#[tokio::test]
async fn identifies_http_https_and_tls_only_on_arbitrary_ports() {
    let http = listen(|mut stream| async move {
        let authority = format!("localhost:{}", stream.local_addr()?.port());
        head(&mut stream, &authority).await?;
        stream.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </asset>; rel=preload\r\n\r\nHTTP/1.1 405 Method Not Allowed\r\nsErVeR: lab-http/1\r\nServer: second\r\nX-Powered-By: fixture\r\nSet-Cookie: not-collected\r\nContent-Type: text/plain\r\n\r\n").await
    }).await;
    let https = tls_listener(true).await;
    let bare_tls = tls_listener(false).await;
    let r = scan(options(
        vec![http.port, https.port, bare_tls.port],
        vec![],
        &[],
        600,
    ))
    .await;
    let h = service(&r, http.port, Transport::Tcp, ServiceProtocol::Http)
        .http
        .as_ref()
        .unwrap();
    assert_eq!(h.status_code, 405);
    assert_eq!(h.headers["server"], ["lab-http/1", "second"]);
    assert_eq!(h.headers["x-powered-by"], ["fixture"]);
    assert!(!h.headers.contains_key("set-cookie"));
    let https = service(&r, https.port, Transport::Tcp, ServiceProtocol::Https);
    assert_eq!(https.http.as_ref().unwrap().status_code, 403);
    let tls = https.tls.as_ref().unwrap();
    assert_eq!(tls.alpn.as_deref(), Some("http/1.1"));
    assert!(!tls.version.is_empty());
    assert!(!tls.cipher_suite.is_empty());
    let cert = tls.certificate.as_ref().unwrap();
    assert!(cert.subject.contains("CN=localhost"), "{}", cert.subject);
    assert_eq!(cert.subject, cert.issuer);
    assert_eq!(cert.dns_names, ["localhost"]);
    assert_eq!(
        cert.ip_addresses,
        [IP, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]
    );
    assert_eq!(cert.sha256.len(), 64);
    assert!(cert.not_before < cert.not_after);
    let bare_tls = service(&r, bare_tls.port, Transport::Tcp, ServiceProtocol::Tls);
    assert!(bare_tls.http.is_none());
    assert!(bare_tls.tls.as_ref().unwrap().certificate.is_some());
}

#[tokio::test]
async fn identifies_ssh_ftp_smtp_redis_mysql_and_postgresql() {
    let ssh =
        listen(|mut s| async move { s.write_all(b"Welcome\r\nSSH-2.0-OpenSSH_9.8 Lab\r\n").await })
            .await;
    let ftp = listen(|mut s| async move {
        s.write_all(b"220 Service ready\r\n").await?;
        let mut request = String::new();
        BufReader::new(&mut s).read_line(&mut request).await?;
        match request.as_str() {
            "EHLO syntrix.invalid\r\n" => s.write_all(b"500 Unknown command\r\n").await,
            "FEAT\r\n" => s.write_all(b"211-Features:\r\n UTF8\r\n211 End\r\n").await,
            _ => Ok(()),
        }
    })
    .await;
    let smtp = listen(|mut s| async move {
        s.write_all(b"220-mail.lab.test\r\n220 mail.lab.test ready\r\n")
            .await?;
        require_bytes(&mut s, b"EHLO syntrix.invalid\r\n").await?;
        s.write_all(b"250-mail.lab.test\r\n250-PIPELINING\r\n250 SIZE 10240000\r\n")
            .await
    })
    .await;
    let redis = listen(|mut s| async move {
        require_bytes(&mut s, b"*1\r\n$4\r\nPING\r\n").await?;
        s.write_all(b"+PONG\r\n").await
    })
    .await;
    let mysql = listen(|mut s| async move {
        let mut hello =
            b"\x0a8.4.0-test\0\x2a\0\0\0abcdefgh\0\xff\xf7\x21\x02\0\xff\x81\x15".to_vec();
        hello.extend_from_slice(&[0; 10]);
        hello.extend_from_slice(b"ijklmnopqrst\0mysql_native_password\0");
        s.write_all(&(hello.len() as u32).to_le_bytes()).await?;
        s.write_all(&hello).await
    })
    .await;
    let pg = listen(|mut s| async move {
        require_bytes(&mut s, b"\0\0\0\x08\x04\xd2\x16\x2f").await?;
        s.write_all(b"N").await
    })
    .await;
    let ports = [&ssh, &ftp, &smtp, &redis, &mysql, &pg]
        .iter()
        .map(|s| s.port)
        .collect();
    let r = scan(options(ports, vec![], &[(pg.port, "postgresql")], 600)).await;
    let ssh = service(&r, ssh.port, Transport::Tcp, ServiceProtocol::Ssh);
    assert_eq!(ssh.banner.as_deref(), Some("SSH-2.0-OpenSSH_9.8 Lab"));
    assert!(
        service(&r, ftp.port, Transport::Tcp, ServiceProtocol::Ftp)
            .evidence
            .contains("FEAT")
    );
    assert!(
        service(&r, smtp.port, Transport::Tcp, ServiceProtocol::Smtp)
            .evidence
            .contains("EHLO")
    );
    service(&r, redis.port, Transport::Tcp, ServiceProtocol::Redis);
    assert_eq!(
        service(&r, mysql.port, Transport::Tcp, ServiceProtocol::Mysql)
            .version
            .as_deref(),
        Some("8.4.0-test")
    );
    assert!(
        service(&r, pg.port, Transport::Tcp, ServiceProtocol::Postgresql).confidence
            < ssh.confidence
    );
}

#[tokio::test]
async fn identifies_negotiation_and_query_protocols_on_selected_ports() {
    let smb = listen(|mut s| async move {
        let size = s.read_u32().await? as usize;
        require((100..=256).contains(&size))?;
        let mut message = vec![0; size];
        s.read_exact(&mut message).await?;
        require(
            message.starts_with(b"\xfeSMB\x40\0")
                && message[12..14] == [0, 0]
                && message[64..66] == [36, 0],
        )?;
        let count = u16::from_le_bytes(message[66..68].try_into().unwrap()) as usize;
        require(
            message
                .get(100..100 + 2 * count)
                .is_some_and(|data| data.as_chunks::<2>().0.contains(&[0x02, 0x03])),
        )?;
        let mut response = [0; 128];
        response[..6].copy_from_slice(b"\xfeSMB\x40\0");
        response[16] = 1;
        response[24..32].copy_from_slice(&message[24..32]);
        response[64] = 65;
        response[66] = 1;
        response[68..70].copy_from_slice(&[0x02, 0x03]);
        s.write_u32(response.len() as u32).await?;
        s.write_all(&response).await
    })
    .await;
    let rdp = listen(|mut s| async move {
        require_bytes(
            &mut s,
            b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0\x0b\0\0\0",
        )
        .await?;
        s.write_all(b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0\x02\0\x08\0\x02\0\0\0")
            .await
    })
    .await;
    let mongo = listen(|mut s| async move {
        let mut header = [0; 16];
        s.read_exact(&mut header).await?;
        let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        require(
            (22..=128).contains(&len)
                && header[8..12] == [0; 4]
                && header[12..] == 2013u32.to_le_bytes(),
        )?;
        let mut document = vec![0; len - 16];
        s.read_exact(&mut document).await?;
        require(
            document.windows(7).any(|data| data == b"\x10hello\0")
                && document.ends_with(b"admin\0\0"),
        )?;
        let body = b"\0\0\0\0\0\x18\0\0\0\x08ismaster\0\x01\x10ok\0\x01\0\0\0\0";
        s.write_u32_le(16 + body.len() as u32).await?;
        s.write_u32_le(174).await?;
        s.write_all(&header[4..8]).await?;
        s.write_u32_le(2013).await?;
        s.write_all(body).await
    })
    .await;
    let ldap = listen(|mut s| async move {
        require_bytes(&mut s, b"\x30\x2a\x02\x01\x01\x63\x25\x04\0\x0a\x01\0\x0a\x01\0\x02\x01\x01\x02\x01\x01\x01\x01\0\x87\x0bobjectClass\x30\x05\x04\x031.1").await?;
        s.write_all(b"\x30\x09\x02\x01\x01\x64\x04\x04\x00\x30\x00\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00").await
    }).await;
    let dns = listen(|mut s| async move {
        require(s.read_u16().await? as usize == DNS_QUERY.len())?;
        require_bytes(&mut s, DNS_QUERY).await?;
        let mut reply = DNS_QUERY.to_vec();
        reply[2] = 0x84;
        s.write_u16(reply.len() as u16).await?;
        s.write_all(&reply).await
    })
    .await;
    let hints = [
        (smb.port, "smb"),
        (rdp.port, "rdp"),
        (mongo.port, "mongodb"),
        (ldap.port, "ldap"),
        (dns.port, "dns"),
    ];
    let r = scan(options(
        hints.iter().map(|(p, _)| *p).collect(),
        vec![],
        &hints,
        600,
    ))
    .await;
    for (port, protocol) in [
        (smb.port, ServiceProtocol::Smb),
        (rdp.port, ServiceProtocol::Rdp),
        (mongo.port, ServiceProtocol::Mongodb),
        (ldap.port, ServiceProtocol::Ldap),
        (dns.port, ServiceProtocol::Dns),
    ] {
        service(&r, port, Transport::Tcp, protocol);
    }
}

#[tokio::test]
async fn udp_dns_reuses_scan_probe_and_requires_a_correlated_dns_reply() {
    let mut ports = Vec::new();
    let mut responders = Vec::new();
    for valid in [true, false] {
        let s = UdpSocket::bind((IP, 0)).await.unwrap();
        ports.push(s.local_addr().unwrap().port());
        responders.push(tokio::spawn(async move {
            let mut data = [0; 512];
            let (len, peer) = s.recv_from(&mut data).await.unwrap();
            assert_eq!(&data[..len], DNS_QUERY);
            data[2] |= 0x80;
            if !valid {
                data[0] ^= 1;
            }
            s.send_to(&data[..len], peer).await.unwrap();
        }));
    }
    let hints = [(ports[0], "dns"), (ports[1], "dns")];
    let r = scan(options(vec![], ports.clone(), &hints, 600)).await;
    for t in responders {
        t.await.unwrap();
    }
    service(&r, ports[0], Transport::Udp, ServiceProtocol::Dns);
    let unknown = port(&r, ports[1], Transport::Udp);
    assert_eq!(unknown.state, PortState::Open);
    assert!(unknown.service.is_none());
    assert_eq!(r.stats.probes_sent, 2);
}

#[tokio::test]
async fn malformed_and_silent_tcp_services_stay_open_but_unknown() {
    let malformed = listen(|mut s| async move {
        let mut data = [0; 4];
        s.read_exact(&mut data).await?;
        if &data == b"HEAD" {
            let mut response = b"HTTP/1.1 200 OK\r\nServer: ".to_vec();
            response.resize(17 * 1024, b'z');
            s.write_all(&response).await?;
        }
        Ok(())
    })
    .await;
    let silent = listen(|mut s| async move {
        tokio::io::copy(&mut s, &mut tokio::io::sink()).await?;
        Ok(())
    })
    .await;
    let closed = TcpListener::bind((IP, 0)).await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let r = scan(options(
        vec![malformed.port, silent.port, closed_port],
        vec![],
        &[(silent.port, "smb")],
        150,
    ))
    .await;
    assert!(r.completed);
    assert_eq!(
        port(&r, closed_port, Transport::Tcp).state,
        PortState::Closed
    );
    for fixture in [&malformed, &silent] {
        let p = port(&r, fixture.port, Transport::Tcp);
        assert_eq!(p.state, PortState::Open);
        assert_eq!(p.attempts, 1);
        assert!(p.service.is_none());
    }
    assert_eq!(r.stats.ports_open, 2);
    assert_eq!(
        r.stats.probes_sent, 12,
        "3 port scans, 4 generic and 5 hinted attempts"
    );
}

#[tokio::test]
async fn cancellation_during_a_protocol_probe_keeps_port_evidence() {
    let sent = Arc::new(Notify::new());
    let trigger = sent.clone();
    let s = listen(move |mut socket| {
        let trigger = trigger.clone();
        async move {
            require_bytes(&mut socket, b"HEAD ").await?;
            trigger.notify_one();
            tokio::io::copy(&mut socket, &mut tokio::io::sink()).await?;
            Ok(())
        }
    })
    .await;
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let trigger = tokio::spawn(async move {
        sent.notified().await;
        token.cancel();
    });
    let dir = tempfile::tempdir().unwrap();
    let r = timeout(
        Duration::from_secs(2),
        run_scan(
            &context(&dir),
            options(vec![s.port], vec![], &[], 5_000),
            cancel,
        ),
    )
    .await
    .unwrap();
    trigger.await.unwrap();
    assert!(!r.completed);
    assert_eq!(port(&r, s.port, Transport::Tcp).state, PortState::Open);
    assert!(port(&r, s.port, Transport::Tcp).service.is_none());
    assert!(
        r.checks
            .iter()
            .any(|c| c.engine == "fingerprint" && c.status == CheckStatus::Failed)
    );
    assert_eq!(
        r.stats.probes_sent, 3,
        "no follow-up probe after cancellation"
    );
}

#[tokio::test]
async fn cli_opt_in_stays_in_scope_and_obeys_scope_pacing() {
    let http = listen(|mut s| async move {
        let port = s.local_addr()?.port();
        head(&mut s, &format!("127.0.0.1:{port}")).await?;
        s.write_all(format!("HTTP/1.1 302 Found\r\nServer: <fixture>|lab\r\nLocation: http://127.0.0.2:{port}/\r\n\r\n").as_bytes()).await
    }).await;
    let excluded = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), http.port))
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let scope = dir.path().join("scope.toml");
    let markdown = dir.path().join("report.md");
    std::fs::write(&scope, "[engagement]\nname = 'loopback-fixture'\nauthorized_by = 'tests'\n[targets]\nallow = ['127.0.0.0/8']\nexclude = ['127.0.0.2']\n[limits]\nmax_rate = 5\nmax_concurrency = 1\n").unwrap();
    let run = |fingerprint| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_syntrix"));
        cmd.current_dir(dir.path())
            .kill_on_drop(true)
            .args(["--scope"])
            .arg(&scope)
            .args(["--audit-log"])
            .arg(dir.path().join("audit.log"))
            .args([
                "scan",
                "127.0.0.1,127.0.0.2",
                "--skip-discovery",
                "--no-dns",
                "--json",
                "-q",
                "--rate",
                "500",
                "--concurrency",
                "100",
                "-p",
            ])
            .arg(http.port.to_string());
        if fingerprint {
            cmd.arg("--fingerprint").arg("-o").arg(&markdown);
        }
        async move {
            let output = timeout(Duration::from_secs(5), cmd.output())
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice::<ScanReport>(&output.stdout).unwrap()
        }
    };
    let baseline = run(false).await;
    assert_eq!(baseline.stats.probes_sent, 1);
    assert!(port(&baseline, http.port, Transport::Tcp).service.is_none());
    let report = run(true).await;
    assert_eq!(
        report.hosts.len(),
        1,
        "excluded address must not be scanned"
    );
    assert_eq!(report.stats.probes_sent, 3);
    assert!(
        report.stats.duration_secs >= 0.38,
        "{:?}",
        report.stats.duration_secs
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.engine == "fingerprint" && c.status == CheckStatus::Performed)
    );
    assert_eq!(
        service(&report, http.port, Transport::Tcp, ServiceProtocol::Http)
            .http
            .as_ref()
            .unwrap()
            .status_code,
        302
    );
    let text = std::fs::read_to_string(markdown).unwrap();
    assert!(text.contains("http (confidence 100/100)"));
    assert!(text.contains("&#60;fixture&#62;&#124;lab"));
    assert!(syntrix::report::terminal::render(&report).contains("http (confidence 100/100)"));
    assert_eq!(http.accepted.load(Ordering::Relaxed), 4);
    assert!(
        timeout(Duration::from_millis(30), excluded.accept())
            .await
            .is_err(),
        "must not follow redirects or probe an excluded address"
    );
}
