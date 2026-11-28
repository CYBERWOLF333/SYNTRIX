//! Fixed-size loopback benchmarks. Run with `cargo bench --locked --bench loopback`.

use anyhow::{Context, Result, ensure};
use futures::stream::{self, StreamExt};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use syntrix::config::Profile;
use syntrix::discovery::icmp::{self, EchoResult};
use syntrix::model::{Certainty, PortState, Transport};
use syntrix::scan::{ResultSink, ScanEngine};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const WORKERS: usize = 4;
const LIMITS: [usize; 2] = [4, 16];
const PORTS: usize = 128;
const HOSTS: u8 = 64;
const WARMUPS: usize = 2;
const SAMPLES: usize = 11;
// Keep pacing from dominating these small, strictly loopback workloads.
const RATE: u32 = 100_000;
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const UDP_REPLY: &str = "loopback-ok";

fn main() -> Result<()> {
    if cfg!(debug_assertions) {
        eprintln!(
            "Debug build; use `cargo bench --locked --bench loopback` for optimized results."
        );
    }
    println!(
        "Loopback: {WORKERS} Tokio workers, {PORTS} bound ports per transport, {HOSTS} ICMP hosts, \
         {WARMUPS} warm-ups + {SAMPLES} measured runs per limit."
    );
    println!(
        "Fixed concurrency limits {LIMITS:?}, rate {RATE}/s, one attempt per target. \
         Timing excludes setup and validation; CPU time is process-wide, including responders."
    );
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_all()
        .build()?
        .block_on(async {
            bench_ports(Transport::Tcp).await?;
            bench_ports(Transport::Udp).await?;
            bench_discovery().await
        })?;

    match peak_rss_kib() {
        Some(kib) => println!("Whole-process peak RSS (Linux VmHWM, all workloads): {kib} KiB"),
        None => println!("Whole-process peak RSS unavailable (/proc/self/status VmHWM)"),
    }
    Ok(())
}

async fn bench_ports(transport: Transport) -> Result<()> {
    let addr = SocketAddr::new(LOOPBACK, 0);
    let mut ports = Vec::with_capacity(PORTS);
    let mut responders = JoinSet::<io::Result<()>>::new();
    for _ in 0..PORTS {
        match transport {
            Transport::Tcp => {
                let listener = TcpListener::bind(addr).await.context("bind TCP fixture")?;
                ports.push(listener.local_addr()?.port());
                responders.spawn(async move {
                    loop {
                        drop(listener.accept().await?.0);
                    }
                });
            }
            Transport::Udp => {
                let socket = UdpSocket::bind(addr).await.context("bind UDP fixture")?;
                ports.push(socket.local_addr()?.port());
                responders.spawn(async move {
                    let mut buf = [0; 256];
                    loop {
                        let (_, peer) = socket.recv_from(&mut buf).await?;
                        if peer.ip() == LOOPBACK {
                            socket.send_to(UDP_REPLY.as_bytes(), peer).await?;
                        }
                    }
                });
            }
        }
    }
    ports.sort_unstable();
    let ports = ports.as_slice();
    let sink: ResultSink = Arc::new(|_, _| {});

    bench(
        &transport.to_string(),
        "confirmed_open_ports",
        |engine| {
            let sink = Arc::clone(&sink);
            async move {
                match transport {
                    Transport::Tcp => engine.tcp_scan(&[LOOPBACK], ports, sink).await,
                    Transport::Udp => engine.udp_scan(&[LOOPBACK], ports, sink).await,
                }
            }
        },
        |mut results| {
            ensure!(results.len() == ports.len(), "unexpected result count");
            results.sort_unstable_by_key(|(_, result)| result.port);
            for (&port, (ip, result)) in ports.iter().zip(&results) {
                ensure!(
                    *ip == LOOPBACK
                        && result.port == port
                        && result.transport == transport
                        && result.state == PortState::Open
                        && result.certainty == Certainty::Confirmed
                        && result.attempts == 1,
                    "expected confirmed open {LOOPBACK}:{port}, got {ip}: {result:?}"
                );
                if transport == Transport::Udp {
                    ensure!(
                        result.response_preview.as_deref() == Some(UDP_REPLY),
                        "missing fixture reply for UDP port {port}"
                    );
                }
            }
            Ok(results.len())
        },
    )
    .await?;

    responders.abort_all();
    while let Some(result) = responders.join_next().await {
        match result {
            Ok(status) => status.context("loopback responder failed")?,
            Err(err) if err.is_cancelled() => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

async fn bench_discovery() -> Result<()> {
    // Measure the ICMP stage only: discover() can fall back to fixed TCP ports
    // that we do not own. There is no TCP fallback or ARP sampling here.
    if let Err(err) = icmp::available(false) {
        println!("discovery-icmp skipped: IPv4 ping sockets unavailable ({err})");
        return Ok(());
    }
    let mut fixtures = Vec::with_capacity(HOSTS.into());
    let mut hosts = Vec::with_capacity(HOSTS.into());
    for last in 1..=HOSTS {
        let ip = Ipv4Addr::new(127, 0, 0, last);
        let listener = match std::net::TcpListener::bind((ip, 0)) {
            Ok(listener) => listener,
            Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => {
                println!("discovery-icmp skipped: loopback fixture address {ip} unavailable");
                return Ok(());
            }
            Err(err) => return Err(err).with_context(|| format!("bind discovery fixture {ip}")),
        };
        hosts.push(listener.local_addr()?.ip());
        fixtures.push(listener);
    }
    let hosts = hosts.as_slice();
    bench(
        "discovery-icmp",
        "echo_replies",
        |engine| async move {
            let engine = &engine;
            stream::iter(hosts.iter().copied())
                .map(|ip| async move {
                    engine.rate.wait().await;
                    (
                        ip,
                        icmp::echo(ip, engine.tuning.host_discovery_timeout, 1).await,
                    )
                })
                .buffer_unordered(engine.tuning.max_concurrency)
                .collect::<Vec<_>>()
                .await
        },
        |results| {
            ensure!(results.len() == hosts.len(), "unexpected result count");
            for (ip, result) in &results {
                ensure!(
                    matches!(result, Ok(EchoResult::Reply(_))),
                    "ICMP echo to {ip}: {result:?}"
                );
            }
            Ok(results.len())
        },
    )
    .await?;
    drop(fixtures);
    Ok(())
}

async fn bench<T, F: Future<Output = T>>(
    name: &str,
    unit: &str,
    run: impl Fn(ScanEngine) -> F,
    validate: impl Fn(T) -> Result<usize>,
) -> Result<()> {
    for limit in LIMITS {
        let mut wall_times = Vec::with_capacity(SAMPLES);
        let mut cpu_times = Vec::with_capacity(SAMPLES);
        let mut count = 0;
        for i in 0..(WARMUPS + SAMPLES) {
            let mut tuning = Profile::Balanced.tuning();
            tuning.min_concurrency = limit;
            tuning.max_concurrency = limit;
            tuning.rate_per_sec = RATE;
            tuning.retries = 0;
            tuning.udp_retries = 0;
            let engine = ScanEngine::new(tuning, CancellationToken::new());
            ensure!(
                engine.tuning.max_concurrency == limit,
                "requested limit {limit} was capped"
            );
            let future = run(engine);
            let cpu_start = process_cpu_time()?;
            let wall_start = Instant::now();
            let output = future.await;
            let wall = wall_start.elapsed();
            let cpu = process_cpu_time()? - cpu_start;
            count = validate(output)
                .with_context(|| format!("{name}, limit {limit}, run {}", i + 1))?;

            if i >= WARMUPS {
                wall_times.push(wall);
                cpu_times.push(cpu);
            }
        }
        wall_times.sort_unstable();
        cpu_times.sort_unstable();
        let wall = wall_times[SAMPLES / 2].as_secs_f64();
        let cpu = cpu_times[SAMPLES / 2].as_secs_f64();
        println!(
            "{name:<14} limit={limit:>2} {unit}/run={count} median_wall_ms={:.3} \
             median_cpu_ms={:.3} throughput={:.1} {unit}/s",
            wall * 1_000.0,
            cpu * 1_000.0,
            count as f64 / wall,
        );
    }
    Ok(())
}

fn process_cpu_time() -> io::Result<Duration> {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: stamp points to a writable timespec for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut stamp) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Duration::new(stamp.tv_sec as u64, stamp.tv_nsec as u32))
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?;
    let mut fields = value.split_ascii_whitespace();
    let amount = fields.next()?.parse().ok()?;
    // Linux prints "kB" for KiB in procfs.
    (fields.next() == Some("kB")).then_some(amount)
}
