# Changelog

## Stage 10 release candidate (unreleased)

This candidate includes the [loopback benchmark](CONTRIBUTING.md#loopback-benchmark)
and a release smoke harness. It rechecks scope and scope caps at dispatch,
bounds retry/cancellation behavior, folds streaming port results, preserves
SQLite snapshots, and protects scope/audit files from accidental writes.
It adds a user-level `install.sh` (install, PATH guidance, uninstall) and a
`syntrix version` command.
See [Release engineering report](docs/RELEASE.md) for measured validation.

| Stage | Included changes |
| --- | --- |
| 1 | Engagement scope, loopback defaults, scan profiles and JSONL audit logging. |
| 2 | Adaptive, rate-limited TCP connect scanning with cancellation and terminal, JSON and Markdown reports. |
| 3 | ICMP and TCP host discovery, IPv4 neighbor-table evidence, reverse DNS and optional UDP scanning. |
| 4 | Opt-in, bounded service fingerprinting with evidence and confidence. |
| 5 | Offline configuration and suspected version-based findings from saved scans and a local advisory catalog. |
| 6 | Attributed SQLite intelligence from NVD, CISA KEV, CVE Program, GitHub reviewed advisories, OSV and Canonical Ubuntu. Public reads require no credentials. |
| 7 | Offline remediation priorities and asset summaries with optional operator-supplied context. |
| 8 | Explicitly authorized read-only Linux `audit localhost`, with optional cached Ubuntu package checks. |
| 9 | Live terminal scan progress, offline protocol inventory and dashboard history, plus JSON, CSV, Markdown and HTML exports. |

Findings guide verification and remediation. The candidate does not include
exploit correlation or links, active vulnerability verification, remote audit
sessions or post-compromise features.
