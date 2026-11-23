# SYNTRIX

Modular network reconnaissance and security assessment framework written in Rust.

> **Authorized use only.** SYNTRIX enforces an engagement scope: without a
> scope file it will only probe loopback addresses. Only scan systems you own
> or have written permission to test.

## Status

SYNTRIX is being built in phases (see `docs/ARCHITECTURE.md`). Every feature
listed as implemented is real, compiled, and tested; nothing is simulated.

| Phase | Area | Status |
|---|---|---|
| 1 | Foundation: data model, profiles, scope control, audit log, CLI | ✅ done |
| 2 | TCP connect scanning, adaptive timing, rate limiting, reports (JSON/MD/terminal) | ✅ done |
| 3 | Host discovery (ICMP, TCP ping, ARP table), reverse DNS, UDP scanning | ✅ done |
| 4 | Service fingerprinting (banners, TLS, HTTP, protocol probes, confidence) | ✅ done |
| 5 | Offline vulnerability detection and configuration checks | ✅ done |
| 6 | CVE intelligence: NVD, CISA KEV, CVE Program, GitHub, OSV, SQLite | ✅ done |
| 7 | Offline risk prioritization and asset summaries | ✅ done |
| 8 | Authorized local Linux posture audit | ✅ done |
| 9 | Ratatui dashboard, offline inventory and JSON/CSV/Markdown/HTML exports | ✅ done |
| 10 | Reliability, benchmarks and release | planned |

## Building

Requires Rust (stable) and a C toolchain (for the `ring` crypto crate):

```bash
sudo apt install build-essential   # Debian/Ubuntu
cargo build --release
./target/release/syntrix --help
```

## Quick start

```bash
# 1. Define the engagement (who authorized it, what is in scope, rate caps).
syntrix scope init                 # writes syntrix-scope.toml; edit it
syntrix scope show
syntrix scope check 192.168.56.0/24   # dry run: which targets are allowed?

# 2. Discover and scan.
syntrix discover 192.168.56.0/24
syntrix scan 192.168.56.10
syntrix scan 192.168.56.10 --ports 1-10000
syntrix scan 192.168.56.10 --udp --udp-ports 53,123,161
syntrix scan 192.168.56.10 --fingerprint -p 22,80,443,5432 -o scan.json
syntrix scan 192.168.56.0/24 --profile safe -o report.json -o report.md

# 3. Assess saved observations offline; this does not contact any target.
syntrix assess scan.json -o findings.json
```

Loopback works without a scope file: `syntrix scan 127.0.0.1 -p 1-1024`.

## Commands

| Command | Purpose |
|---|---|
| `scan <targets>` | Host discovery, port scan (TCP and optional UDP), optional service fingerprinting |
| `discover <targets>` | Host discovery only |
| `assess SCAN.json` | Evaluate saved observations and optional cached intelligence; no network I/O |
| `intel update/search/lookup/kev/status` | Refresh official advisory metadata or query the SQLite cache offline |
| `risk ASSESSMENT.json` | Prioritize remediation work from saved findings; see [risk policy](docs/RISK.md) |
| `audit localhost` | Read-only Linux posture checks with a [separate explicit authorization](docs/LOCAL_AUDIT.md) |
| `enumerate SCAN.json` | Offline protocol inventory from recorded fingerprints |
| `report SCAN.json` / `dashboard SCAN.json` | [Export or browse](docs/REPORTING.md) saved scan, inventory, findings, priorities and checks |
| `scope init/show/check` | Create, display and dry-run the engagement scope |

Targets: `10.0.0.5`, `10.0.0.0/24`, `10.0.0.10-50`, `10.0.0.10-10.0.1.20`,
`host.example`, `2001:db8::1`, comma-separated lists.

Ports: `22,80,443`, `1-1024`, `8000-`, `top100`, `common` (~300 ports),
`common-udp`, `all`.

Key options: `--profile safe|balanced|aggressive`, `--rate`, `--concurrency`,
`--timeout-ms`, `--retries`, `--skip-discovery` (`--Pn`), `--show-closed`,
`--fingerprint`, `--no-dns`, `-o FILE.json|FILE.md`, `--json`, `-q`.

## Service fingerprinting

Add `--fingerprint` to identify services on open ports. Without it, the scan
sends no fingerprint probes. Port numbers only choose probes; if none gets a
recognizable reply, the port stays open and its service is left unknown.

- On TCP, banner detection covers SSH, FTP, SMTP, and MySQL. Open ports also
  have HTTP/1.x, TLS, and Redis fallbacks. On common service ports the stage
  prefers the relevant protocol, including PostgreSQL, SMB2/3, RDP, MongoDB,
  LDAP, and DNS. TCP ports 9100–9107 are passive-only by default to avoid
  sending data to raw printing services.
- Use repeatable `--fingerprint-hint PORT:PROTOCOL` to prioritize a probe on a
  nonstandard **selected** port. For example:
  `syntrix scan 127.0.0.1 -p 15432 --fingerprint --fingerprint-hint 15432:postgresql`.
  UDP DNS uses the port scan's response to a non-recursive query on port 53
  or on a selected UDP port with a `dns` hint. `--no-dns` disables reverse
  lookups; it does not disable DNS service fingerprinting.
- HTTP identification uses `HEAD /` and keeps selected response headers such
  as `Server` and `Content-Type`, not bodies or cookies. Redirects are never
  followed. TLS reports the negotiated version and cipher, ALPN, and leaf
  certificate details (including SHA-256 and SANs) when available. It observes
  self-signed certificates too; it does **not** establish certificate trust.
  A TLS handshake without a valid HTTP reply is reported as `tls`, not `https`.

JSON includes the `service` object with evidence and a confidence score from
0–100; terminal and Markdown reports show a summary. A strong framed reply
scores higher than an explicit banner or PostgreSQL's one-byte SSL negotiation
reply. Scores are not probabilities, and advertised versions are not verified.

## Offline vulnerability assessment

`assess` evaluates a saved fingerprint report. It records confirmed properties
such as expired TLS certificates, suspected CVEs from precise version matches,
and informational observations such as cleartext HTTP responses. Findings carry
severity, confidence, evidence, and remediation. No new connections are made.

The bundled catalog is a small starter set, not a complete CVE feed. Use
`--signatures CATALOG.json` to replace it with a vetted local catalog. See the
[offline assessment guide](docs/OFFLINE_ASSESSMENT.md) for supported CPE and
version formats, JSON output, and coverage limitations.

## Cached CVE intelligence

`intel update` refreshes public advisory metadata into SQLite; `intel search`,
`intel lookup`, `intel kev`, and `intel status` read the local cache. Pass
`--intel-db FILE` to `assess` for optional offline enrichment and conservative
NVD version matching. Public updates require no keys. NVD and GitHub can use
optional environment credentials for higher limits. See the
[intelligence guide](docs/INTELLIGENCE.md) for commands and source coverage.

## Accuracy model

Every observation carries a certainty level: `Confirmed`, `Inferred` or `Uncertain`.

| Observation | Result | Certainty |
|---|---|---|
| TCP handshake completed | open | Confirmed |
| TCP RST | closed | Confirmed |
| ICMP unreachable | filtered | Inferred |
| No answer after retries | filtered | Uncertain |
| UDP response | open | Confirmed |
| ICMP port unreachable (UDP) | closed | Confirmed |
| UDP silence | open\|filtered | Uncertain |

Hosts with no discovery response are reported as `no_response`, never "down".
Every report includes a timeline listing each check as performed, skipped or failed, with the reason.

## Profiles

| | safe | balanced | aggressive |
|---|---|---|---|
| Max concurrency | 64 | 512 | 2048 |
| Rate (probes/s) | 200 | 2000 | 10000 |
| Initial timeout | 1500 ms | 1000 ms | 600 ms |
| TCP retries | 1 | 1 | 0 |
| Connection close | graceful FIN | RST | RST |
| Default ports | top100 | common | common |

Timeouts adapt per host using RFC 6298 RTT estimation. Concurrency adapts using
AIMD: it grows on responses and shrinks on packet loss or local resource errors.
Scope-file limits always override CLI options.

## Privileges

No root is required:
- TCP scanning uses `connect()`.
- ICMP uses unprivileged ping sockets (`net.ipv4.ping_group_range`).
- ARP evidence comes from the kernel neighbor table.

When a method is unavailable, it is recorded as skipped in the report.

## Audit log

Invocations, rejected targets, scan start/finish, assessment summaries and
intelligence refresh outcomes are appended as JSON lines to `~/.local/share/syntrix/audit.log` (override with
`--audit-log`).

## Testing

```bash
cargo test                                  # includes localhost protocol fixtures
python3 lab/lab_services.py --base 20000 &   # local lab services (127.0.0.1 only)
syntrix scan 127.0.0.1 -p 20000-20100 -U --udp-ports 20050-20062 --show-closed
syntrix scan 127.0.0.1 --fingerprint -p 20021,20022,20025,20033,20079,20080
```
