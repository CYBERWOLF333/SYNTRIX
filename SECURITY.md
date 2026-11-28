# Security

## Authorization and network boundaries

- Keep written approval for the targets, methods, timing and rate of each
  engagement. Use narrow IP/CIDR rules, exclusions and rate/concurrency caps.
  Scope files record authorization; they do not grant it. Inspect the active
  scope and use `scope check` before probing. A scan can proceed with the
  allowed subset of a mixed target list.
- Scope checks govern target probes, not all network traffic. Hostname
  expansion can reach the system resolver before filtering. Prefer numeric
  targets and `--no-dns` for an isolated lab. Confirm discovery and active
  fingerprinting are authorized as well as the port scan.
- The Linux posture audit is local and unprivileged. Pass `--scope FILE`
  explicitly and match its `engagement.reference` with `--authorize`; the
  scope must allow `127.0.0.1` by address. The audit collects metadata, not
  credential file contents or environment values, and writes only its own
  output and log. SYNTRIX has no remote sessions, post-compromise actions,
  exploit correlation or exploit link collection.

## Trust and coverage

`intel update` fetches public metadata from validated official HTTPS API
origins without following redirects or using proxy environment settings. It
is independent of scans and does not send scan results to providers. Optional
`NVD_API_KEY` and `GITHUB_TOKEN` go only to their respective providers in
request headers; do not place tokens in command lines or evidence.

Use trusted scan snapshots, vetted catalogs and known local cache files.
Format and attachment consistency checks do not authenticate those inputs.
Read the coverage and completion fields; absent or stale evidence is not a
clean bill of health. Confirm version-based findings against vendor advisories,
installed revisions and applicable configuration. KEV membership is advisory
context, not evidence that the assessed endpoint was exploited.

## Protect output and scope files

- Use a private directory outside the checkout (on Linux, set `umask 077`
  before creating artifacts). Keep outputs, logs and caches separate from
  source inputs, existing scope files and `.git`, including paths that alias
  them. Do not commit credentials, scopes or generated evidence.
- `scan` and `discover` can replace existing `-o` files. Offline result files,
  including audit JSON and dashboard exports, use create-new output. Neither
  behavior protects against unsafe shell redirection. Use fresh filenames.
- Raw scans and the JSONL audit log can include command lines, targets and
  engagement metadata. The log defaults to `$XDG_DATA_HOME/syntrix/audit.log`
  or `~/.local/share/syntrix/audit.log`; `--audit-log FILE` overrides it.
  Export views omit some raw fields, escape HTML and neutralize formula-like
  CSV cells, but redaction is not anonymization. Review all artifacts before
  sharing, including local posture evidence.

## Reporting a vulnerability

Contact a maintainer privately. If no private channel is listed, ask for one
without posting sensitive details. Include the affected revision and platform,
impact, and a minimal sanitized reproduction using saved evidence or loopback
fixtures. Do not attach real engagement data or credentials.
