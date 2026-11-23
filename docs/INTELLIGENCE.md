# CVE intelligence cache

Only `intel update` contacts providers. It retrieves public advisory metadata;
it does not take scan targets, read findings, or probe a service. Searches and
assessment use SQLite without contacting the network.

```bash
syntrix intel update
syntrix intel update --id CVE-2023-32681
syntrix intel search CVE-2023-32681
syntrix intel lookup apache:http_server --limit 25
syntrix intel kev --offset 0 --limit 50
syntrix intel status
```

The default cache is `$XDG_DATA_HOME/syntrix/intelligence.sqlite3` (or
`~/.local/share/syntrix/intelligence.sqlite3` if `XDG_DATA_HOME` is unset).
All `intel` subcommands accept `--db FILE`. Outputs are JSON. `status` reports
per-source coverage, checkpoints, successful attempts and recent failures;
`search` returns separate attributed records rather than merging disagreements.
`lookup` uses an exact case-insensitive product name, `vendor:product` or
`ecosystem:package`. `lookup` and `kev` support bounded `--limit`/`--offset`
pagination and report `has_more`.

## Sources

| `--source` | Official source | Credentials for public reads |
|---|---|---|
| `nvd` | [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities), paged by modified date or CVE ID | Optional `NVD_API_KEY` for higher limits |
| `kev` | [CISA KEV JSON snapshot](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), conditionally refreshed | None |
| `cve` (alias `mitre`) | [CVE Program public record API](https://cveawg.mitre.org/api/cve/CVE-2025-55753), by CVE ID | None |
| `github` | [GitHub global reviewed advisories](https://docs.github.com/en/rest/security-advisories/global-advisories), paged by modification date or CVE ID | Optional `GITHUB_TOKEN` for higher limits |
| `osv` | [OSV API](https://google.github.io/osv.dev/get-v1-vulns/), by exact record ID | None |
| `ubuntu` | [Canonical Ubuntu CVE records](https://ubuntu.com/security/cves/CVE-2025-55753.json) with Ubuntu Security Notice links and release-specific package status | None |

CVE Program, OSV and Ubuntu default to a bounded batch of unchecked or stale IDs
already known to the cache, prioritizing unchecked records. These are not bulk
mirrors. An explicit `--id` refreshes one identifier; non-CVE identifiers such
as a GHSA ID require `--source osv`. KEV always downloads or conditionally
revalidates its entire snapshot. Exploit-DB is not integrated; the cache does
not source or link exploit entries.

## Incremental refresh

- NVD and GitHub first fetch recent changes (seven days by default). An
  explicit `--since YYYY-MM-DD` starts a UTC window; `--window-days` bounds
  each NVD/GitHub refresh. Run without `--since` to continue from the stored
  checkpoint. A backfill never moves an existing checkpoint backward.
- Checkpoints advance only after a complete paginated window. Valid pages are
  committed atomically and can be replayed without duplicate records. A failed
  page leaves the prior checkpoint intact. A short overlap handles updates at
  window boundaries. A five-minute lag allows time for upstream indexing.
- A current feed checkpoint is reused for six hours. KEV snapshots are reused
  for twelve hours, and individual advisory lookups (including confirmed API
  misses) for 24 hours. `--force` bypasses time-based freshness while keeping
  ETag/Last-Modified revalidation where supported. A malformed KEV replacement
  never removes a previous snapshot.
- The HTTP client limits response size and request time, uses verified HTTPS
  to official API origins only, and does not follow redirects or use proxy
  environment settings. It paces provider requests and respects throttling
  hints within its retry budget. Tokens are sent only to their respective
  providers in sensitive headers; they are not written into URLs, logs or
  the cache. Exit status `1` indicates one or more source failures; other
  providers are still attempted and valid cached data remains readable.

## Reading and assessment

Records retain their source ID, canonical provider permalink, normalized CVE
aliases, release criteria and available CVSS metrics with attribution.
Recognized advisory and patch references are preserved as originally provided;
references are not followed and exploit references and raw descriptions are
not imported. Package-ecosystem expressions and OSV Git events are retained
as metadata, not treated as interchangeable with CPE versions. Vector-only
CVSS data is stored without inventing a numeric score. Ubuntu fixed package
revisions use `ubuntu:CODENAME:PACKAGE` lookup keys and are never compared to
upstream service banners.

To supplement Stage 5 with cached metadata, pass the local SQLite file:

```bash
syntrix assess scan.json --intel-db /path/to/intelligence.sqlite3 -o findings.json
```

Only simple, positive, supported NVD application CPE criteria can produce a
new service-version match. Platform predicates and complex Boolean criteria
are not assumed true. Packages and Git commits cannot be identified by a
service banner. Matches are **suspected**, even when the related CVE is in
KEV. A known KEV entry indicates the CVE is in the cached CISA snapshot, not
that this specific service was exploited. `in_cached_kev: null` means there
is no cached KEV snapshot; `false` means no entry in the available snapshot.
The assessment opens the database read-only and does not refresh it. Missing
records or an empty match list are not evidence of safety.
