# Usage

Use only systems you own or have written permission to assess. The examples
use numeric loopback in an isolated lab and assume `syntrix` is on `PATH`
(see [Installation](INSTALLATION.md)). Use a private working directory with
fresh output names; see [Security](SECURITY.md).

## Scope, discovery and scanning

Run `syntrix scope init lab-scope.toml` to write a template. Replace its
placeholder engagement and target rules before use. For a local lab:

```toml
[engagement]
name = "Local lab"
authorized_by = "Lab owner"
reference = "LAB-001"

[targets]
allow = ["127.0.0.1/32"]

[limits]
max_rate = 25
max_concurrency = 4
```

Use actual authorization details. `--scope FILE` selects the scope;
`SYNTRIX_SCOPE` or `./syntrix-scope.toml` can also configure it. Without a file,
the built-in rules are for loopback. Keep the allowlist narrow, set exclusions
and an expiry where applicable, and confirm the scope before probing.

```sh
syntrix --scope lab-scope.toml scope show
syntrix --scope lab-scope.toml scope check 127.0.0.1
syntrix --scope lab-scope.toml discover 127.0.0.1 --profile safe --no-dns -o hosts.json
syntrix --scope lab-scope.toml scan 127.0.0.1 --profile safe --no-dns \
  --skip-discovery -p 20022,20080 --udp-ports 20053 --fingerprint -o scan.json
```

- Targets can be IPs, CIDRs, IPv4 ranges, hostnames or comma-separated lists.
  `scope check` sends no probes, but it resolves any hostnames supplied. On
  `scan` and `discover`, `--no-dns` disables reverse lookups, not forward
  resolution or DNS service probes.
- `discover` uses unprivileged ICMP echo, TCP fallback and the IPv4 kernel
  neighbor table, without a port scan. By default, `scan` port-scans only
  hosts confirmed by discovery. `--skip-discovery` (`--Pn`) skips that stage,
  not the scope check. TCP discovery ports are separate from `-p` (`--ports`).
- `scan` uses TCP connect. `--udp` (`-U`) adds `common-udp` by default;
  `--udp-ports SPEC` selects UDP ports and implies `--udp`. Use only ports
  covered by the lab or engagement. Scope caps constrain `--rate` and
  `--concurrency`.
- `--fingerprint` adds bounded service identification on open endpoints;
  UDP identification is limited to DNS replies. Use the repeatable
  `--fingerprint-hint PORT:PROTOCOL` to prefer a protocol on a selected port.
  A hint is not proof of identity, and TLS metadata does not validate trust.
- `-o` is repeatable for `.json` and `.md` scan/discovery files. `--json`
  prints JSON to stdout; `--show-closed` retains non-open port details in a
  scan. `no_response` is not proof that a host is down, and UDP silence is
  `open|filtered`, not confirmed open. Review skipped checks and `completed`.

## Work with saved evidence offline

```sh
syntrix enumerate scan.json -o inventory.json
syntrix assess scan.json -o findings.json
syntrix risk findings.json -o priorities.json
syntrix report scan.json --inventory inventory.json --findings findings.json \
  --risk priorities.json --format html -o assessment.html
syntrix dashboard scan.json --findings findings.json --risk priorities.json \
  --export dashboard-export.html
```

`enumerate` interprets recorded fingerprints, not new queries. `assess` uses a
small bundled catalog unless `--signatures CATALOG.json` supplies a vetted
replacement; `--intel-db FILE` adds a read-only cache. `risk --policy FILE`
optionally adds operator-verified asset and fix context. Version matches are
suspected findings; priority is for remediation, not exploit likelihood.

`report --format json|csv|markdown|html` exports a view, not another scan
snapshot. Inventory is derived if `--inventory` is omitted. Supply findings
and priorities from the same scan and assessment. `--local-audit FILE` can
attach a separately authorized local audit to either saved view.

Both dashboard modes need an interactive terminal. The saved `dashboard`
can list prior scans with `--history-dir DIR`; `e` exports only with `--export`.
`scan --dashboard` shows live progress and conflicts with `--json` and
`--quiet`. In live mode, `q` or Ctrl-C cancels, retains partial evidence and
returns exit status 130 if output succeeds. See [Reporting](docs/REPORTING.md),
[Offline assessment](docs/OFFLINE_ASSESSMENT.md) and [Risk](docs/RISK.md).

## Public advisory cache

Only `intel update` contacts advisory providers. It defaults to all six sources;
repeat `--source` to select from `nvd` (NVD), `kev` (CISA KEV), `cve`
(CVE Program, alias `mitre`), `github` (GitHub reviewed advisories), `osv`
(OSV) and `ubuntu` (Canonical Ubuntu). No credentials are required for public
access. `NVD_API_KEY` and `GITHUB_TOKEN` are optional environment variables for
higher limits with the respective providers.

- `intel update --id CVE_ID` (alias `--cve`) refreshes an identifier; KEV
  still uses an entire snapshot. For non-CVE IDs, select only `--source osv`.
  Use `--since YYYY-MM-DD` instead of `--id` for NVD/GitHub date windows and
  `--window-days` to bound each window. `--enrich-limit` caps the batch of
  cached IDs for CVE Program, OSV and Ubuntu; these are not complete mirrors.
  `--force` bypasses freshness timers.
- `intel status`, `intel search CVE_ID`, `intel lookup PRODUCT` and `intel kev`
  read SQLite offline and emit JSON. `lookup` and `kev` support `--limit` and
  `--offset`. Use `status` to check freshness and failures before depending on
  a cache.
- All `intel` subcommands accept `--db FILE`. The default is
  `$XDG_DATA_HOME/syntrix/intelligence.sqlite3`, or
  `~/.local/share/syntrix/intelligence.sqlite3` if `XDG_DATA_HOME` is unset.
  See [Intelligence](docs/INTELLIGENCE.md) for coverage and refresh behavior.

## Read-only Linux posture audit

Create a scope for this collection with a named authorizer, an address rule
allowing `127.0.0.1` (not just the name `localhost`), and an engagement
reference. Pass the scope explicitly and match its reference exactly:

```sh
syntrix --scope local-scope.toml audit localhost --authorize LOCAL-001 -o local-audit.json
```

Replace `LOCAL-001` with the actual reference. Only the local Linux system is
supported; there are no remote sessions or changes to audited paths. Optional
`--intel-db FILE` checks Ubuntu package revisions against cached vendor data
without fetching anything. See [Local audit](docs/LOCAL_AUDIT.md) for the scope
example, collected metadata and limitations.
