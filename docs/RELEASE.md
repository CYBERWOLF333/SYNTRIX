# Release engineering report

Validation of the Stage 10 release candidate (version 0.1.0), measured on
2026-11-28 with rustc/cargo 1.100.0 on Linux 6.18 (WSL 2, Ubuntu).

## Verification commands

| Command | Exit | Result |
| --- | --- | --- |
| `cargo fmt --check` | 0 | No formatting differences. |
| `cargo check --locked` | 0 | Builds without errors. |
| `cargo test --locked` | 0 | 125 tests passed across 11 test binaries, 0 failed. |
| `cargo build --release --locked` | 0 | Release binary built. |
| `cargo bench --locked --bench loopback` | 0 | All workloads validated (table below). |
| `cargo clippy --locked --all-targets` | 0 | No warnings. |
| `python3 lab/release_smoke.py` | 0 | TCP/UDP, HTTP identification, offline pipeline and all four export formats confirmed. |

The only build warning is a system linker message (`ignoring deprecated
linker optimization setting "1"`) from the host toolchain, not project config.

### Fixed during verification

`tests/tcp_scan.rs::finds_exactly_the_open_ports` failed intermittently. It
scans ±50 ports around ephemeral listeners and required the open set to equal
its own listeners exactly, although listeners from concurrently running tests
can legitimately fall inside that window. It now requires every own listener
to be found (no false negatives) and every result to be confirmed
`Open`/`Closed`, while tolerating foreign listeners.

## Loopback benchmark

4 Tokio workers, 128 ports per transport, 64 ICMP hosts, 2 warm-ups + 11
measured runs. Medians from one run; numbers vary by machine.

| Workload | Limit | Median wall (ms) | Throughput |
| --- | --- | --- | --- |
| TCP | 4 | 8.9 | 14,314 open ports/s |
| TCP | 16 | 4.2 | 30,343 open ports/s |
| UDP | 4 | 9.1 | 14,041 open ports/s |
| UDP | 16 | 4.8 | 26,825 open ports/s |
| ICMP discovery | 4 | 4.2 | 15,120 replies/s |
| ICMP discovery | 16 | 3.3 | 19,546 replies/s |

Peak RSS across all workloads: 4,492 KiB.

## Installation

`install.sh` was tested with a temporary prefix (install, `version`, `--help`,
uninstall, rejection of unknown options) and the default `~/.local/bin`. See
[Installation](../INSTALLATION.md).
