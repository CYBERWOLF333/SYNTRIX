# SYNTRIX Architecture

## Design principles

1. **Scope first.** No packet leaves the host unless the target passes the
   scope engine. Without a scope file, only loopback is allowed. Every
   decision is written to the audit log.
2. **Evidence over assumption.** Results carry a certainty level
   (`Confirmed` / `Inferred` / `Uncertain`). Port numbers never determine service identity.
3. **Provenance.** Every engine appends `CheckRecord`s (performed / skipped /
   failed, with the reason) to the report timeline.
4. **No automatic exploitation.** The pipeline stops at assessment and reporting.
5. **Safe defaults.** Conservative profiles; scope-file rate and concurrency
   caps override the CLI.

## Directory layout

```
syntrix/
├── Cargo.toml
├── README.md
├── docs/ARCHITECTURE.md
├── lab/lab_services.py        # local ground-truth services for testing
├── src/
│   ├── main.rs                # entry point
│   ├── lib.rs                 # module tree
│   ├── cli.rs                 # clap definitions
│   ├── app.rs                 # command dispatch, Ctrl-C handling, output
│   ├── pipeline.rs            # orchestrator (engine ordering + provenance)
│   ├── model.rs               # shared data model (hosts, ports, checks, report)
│   ├── config.rs              # profiles and tuning
│   ├── scope.rs               # engagement scope / authorization
│   ├── audit.rs               # append-only JSONL audit log
│   ├── logging.rs             # tracing setup
│   ├── paths.rs               # data directories
│   ├── net/
│   │   ├── targets.rs         # IP / CIDR / range / hostname parsing and expansion
│   │   └── dns.rs             # forward and reverse DNS (system resolver)
│   ├── discovery/             # ENGINE 1: host discovery
│   │   ├── mod.rs             # ICMP → TCP ping → ARP orchestration
│   │   ├── icmp.rs            # unprivileged ICMP echo (v4/v6)
│   │   └── arp.rs             # kernel neighbour table parser
│   ├── scan/                  # ENGINE 2: port scanning
│   │   ├── mod.rs             # ScanEngine: bounded/rate-limited fan-out
│   │   ├── adaptive.rs        # RTT estimator, AIMD limiter, pacing rate limiter
│   │   ├── tcp.rs             # TCP connect probe + classification
│   │   ├── udp.rs             # UDP probe, protocol payloads, classification
│   │   └── ports.rs           # port specs and profiles
│   ├── fingerprint/           # ENGINE 3: bounded protocol identification
│   └── report/                # ENGINE 7: reporting
│       ├── mod.rs             # format dispatch (by extension)
│       ├── terminal.rs
│       └── markdown.rs
└── tests/                      # TCP and fingerprint integration tests on loopback
```

Planned modules, added in later phases:

| Module | Phase | Responsibility |
|---|---|---|
| `enumerate/` | 5 | Plugin trait `Enumerator { applies_to(&Service), run(&Ctx) }`; HTTP, DNS, SMB, SSH, DB modules with request budgets |
| `vuln/` | 6 | Plugin trait `Detector`; findings classed Confirmed / StronglySuspected / PotentiallyAffected / Informational |
| `intel/` | 7 | SQLx/SQLite store; NVD 2.0, CISA KEV, OSV, GHSA, Exploit-DB adapters; CPE and version-range matching; offline mode |
| `risk/` | 8 | Transparent scoring: CVSS × confidence × KEV × exposure × exploit references |
| `audit_local/` | 9 | Read-only local posture checks; never collects secret values |
| `tui/` | 10 | Ratatui dashboard |
| `state/` | 10 | Persistent / resumable assessments |

## Data flow

```
targets ──► scope filter ──► discovery ──► TCP/UDP scan ──► fingerprint ──► [enumerate]
              │ (audit)        │ evidence     │ PortResult                         │
              ▼                ▼              ▼                                    ▼
           rejected        HostStatus     port_counts          [vuln] ──► [intel] ──► [risk]
                                                                                │
                                              ScanReport ◄──────────────────────┘
                                                  │
                                       terminal / JSON / Markdown
```

## Scan engine

- **Fan-out:** a single producer iterates ports × hosts, so load is spread
  across hosts. Before spawning each probe it acquires an `AdaptiveLimiter`
  permit and a `RateLimiter` slot. Finished tasks are drained continuously,
  keeping memory bounded.
- **Adaptive timeout:** per host, `srtt + 4·rttvar` (RFC 6298), clamped to the
  profile bounds. The initial timeout is used until three samples exist.
- **Adaptive concurrency:** AIMD.
  - +1 for each response.
  - ×0.95 on a timeout from a host that has answered before (probable loss).
  - ×0.5 on local errors (EMFILE, ENOBUFS, ...).
- **Rate limiting:** exact pacing with 2 ms catch-up slack. This keeps the
  average at the cap without being limited by ~1 ms timer resolution.
- **Resources:** RLIMIT_NOFILE is raised to the hard limit, and concurrency is
  capped below it.
- **Local errors** never become port states silently. They are retried with
  backoff and, if they persist, recorded with an explicit `local-error` reason.
- **Cancellation:** Ctrl-C stops new probes and lets in-flight probes finish.
  The partial report is marked `completed: false` and the exit code is 130.

## Discovery engine

1. **ICMP echo:** uses `SOCK_DGRAM`/`IPPROTO_ICMP[V6]` ping sockets. Replies are
   matched by sequence number and payload.
2. **TCP ping:** ports 80, 443, 22, 445, 3389 and 8080, for hosts not yet
   confirmed. Open or RST both count as alive.
3. **ARP:** complete entries in `/proc/net/arp`, populated by steps 1–2 for
   on-link hosts. This provides the MAC address. Active ARP requests need
   CAP_NET_RAW and are not implemented.

## Service fingerprint engine

- **Selection:** opt-in, only on open endpoints from the same scan. TCP probes
  connect to the already-authorized address and port; `Host` and SNI can use
  the user-supplied name for that address, never reverse DNS or redirects.
  Port hints change probe order without contributing to confidence.
- **Budget:** a bounded banner wait and at most four additional connections
  per endpoint. Each attempt uses the scan engine's concurrency limiter and
  pacer, counts as one probe, and shares a deadline across connect, writes,
  and reads. Connection wait uses the configured initial `--timeout-ms`
  budget rather than TCP RTT estimates. Fingerprint I/O is dropped promptly
  on cancellation; earlier port results are retained.
- **Evidence:** passive SSH and MySQL handshakes; explicit FTP/SMTP greetings
  or bounded `FEAT`/`EHLO` exchanges after an ambiguous `220`; HTTP `HEAD`, a
  TLS handshake with optional HTTP response, Redis `PING`, PostgreSQL
  `SSLRequest`, SMB2 NEGOTIATE, RDP negotiation, MongoDB `hello`, LDAP Root
  DSE search with no attributes, and a non-recursive root NS DNS query. UDP
  DNS is identified from a correlated response to the UDP port scan, without
  another datagram. Response sizes are capped; probes do not log in, update
  application data, or request HTTP response bodies.
- **Reporting:** `PortResult.service` stores observed metadata, evidence and
  a 0–100 confidence score separately from port reachability. Failure to
  identify a service does not change the port state, certainty or attempts.
  TLS metadata reports what the peer presented, not a trust decision.

## Known limitations (current phase)

- HTTP uses HTTP/1.x over plain TCP or direct TLS. There is no HTTP/2-only,
  QUIC/HTTP/3 or STARTTLS fingerprinting, and SMB probes use direct SMB2/3
  only. Specialized client-first protocols on nonstandard ports need hints.
- No SYN (half-open) scanning; this would need raw sockets.
- No traceroute/topology mapping yet, and no IPv6 neighbour table.
- UDP closed-port detection depends on the target's ICMP rate limit. Fast scans
  may show closed ports as `open|filtered`; this is reported as uncertainty.
