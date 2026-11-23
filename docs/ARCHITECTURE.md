# SYNTRIX Architecture

## Design principles

1. **Scope first.** No packet leaves the host unless the target passes the
   scope engine. Without a scope file, only loopback is allowed. Every
   decision is written to the audit log.
2. **Evidence over assumption.** Results carry a certainty level
   (`Confirmed` / `Inferred` / `Uncertain`). Port numbers never determine service identity.
3. **Provenance.** Scan engines append `CheckRecord`s (performed / skipped /
   failed, with the reason) to the report timeline. Offline assessment links the
   saved scan, catalog revision and observed evidence.
4. **No automatic exploitation.** Assessment only interprets saved observations.
5. **Safe defaults.** Conservative profiles; scope-file rate and concurrency
   caps override the CLI.

## Directory layout

```
syntrix/
├── Cargo.toml
├── README.md
├── docs/                      # architecture and offline assessment format
├── data/advisories.json       # vetted starter catalog (embedded at build time)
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
│   ├── assess/                # ENGINE 4: offline detectors and advisory matching
│   ├── intel/                 # ENGINE 5: provider adapters, refresh state, SQLite
│   └── report/                # scan report rendering
│       ├── mod.rs             # format dispatch (by extension)
│       ├── terminal.rs
│       └── markdown.rs
└── tests/                     # TCP, fingerprinting and assessment tests on loopback
```

Planned modules, added in later phases:

| Module | Phase | Responsibility |
|---|---|---|
| `enumerate/` | 7 | Scoped service modules for HTTP, DNS, SMB, SSH and databases, with request budgets |
| `risk/` | 8 | Transparent prioritization using advisory severity, evidence strength and policy context |
| `audit_local/` | 9 | Read-only local posture checks; never collects secret values |
| `tui/` | 10 | Ratatui dashboard |
| `state/` | 10 | Persistent / resumable assessments |

## Data flow

```
targets ──► scope filter ──► discovery ──► TCP/UDP scan ──► opt-in fingerprinting
              │ (audit)                   │                          │
              ▼                           └─────────► ScanReport ◄──┘
           rejected                                       │
                                               terminal / JSON / Markdown

official metadata ──► explicit intel update ──► SQLite ──► offline intel queries
                                                  │ (optional read-only snapshot)
saved scan JSON + validated local catalog ────────┴──► assess ──► findings JSON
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

## Offline vulnerability assessment engine

- `assess` accepts a saved `ScanReport`, not target specifications. It has no
  discovery, scanner, DNS, or live verification path.
- `assess/identity.rs` derives a candidate CPE and a comparable release from
  explicit protocol evidence. The catalog validates and indexes applicability
  by CPE vendor/product, release scheme, and exact or bounded version range.
- Passive detector modules consume immutable observations. Confirmed findings
  describe observed configuration properties; version matches remain suspected.
  The versioned findings JSON records the source scan, catalog and coverage
  separately from the original port report.
- `AdvisorySource` and `CatalogDocument` validate local signatures. Cached
  intelligence is optional and follows the same CPE/version validation before
  adding suspected findings. See [Offline vulnerability assessment](OFFLINE_ASSESSMENT.md).

## CVE intelligence cache

- Provider-specific adapters decode official schemas into typed, attributed
  records. Only explicit `intel update` can use the HTTPS transport; scans,
  lookups, and assessments have no route to it.
- SQLite keeps one record per provider ID plus CVE/alias and product indexes.
  Versions and CVSS stay tied to their sources. Freshness, conditional request
  validators and last completed windows are stored independently per provider.
- Paged updates commit valid pages, but advance a high-water mark only after
  success. Complete KEV snapshots are replaced atomically. Readers use the
  cache offline; assessment takes a consistent read-only snapshot.
- A simple positive NVD CPE is a candidate, not a finding until the Stage 5
  product and version validator accepts it. KEV and citations do not promote
  a suspected version match to confirmed. See [CVE intelligence](INTELLIGENCE.md).

## Known limitations (current phase)

- Offline assessment is limited to recorded evidence and cached or local advisory
  data. Banner matches cannot establish vendor backports, runtime applicability,
  or exploitation. Complex NVD applicability and package ecosystem versions are
  not inferred from service banners.
- HTTP uses HTTP/1.x over plain TCP or direct TLS. There is no HTTP/2-only,
  QUIC/HTTP/3 or STARTTLS fingerprinting, and SMB probes use direct SMB2/3
  only. Specialized client-first protocols on nonstandard ports need hints.
- No SYN (half-open) scanning; this would need raw sockets.
- No traceroute/topology mapping yet, and no IPv6 neighbour table.
- UDP closed-port detection depends on the target's ICMP rate limit. Fast scans
  may show closed ports as `open|filtered`; this is reported as uncertainty.
