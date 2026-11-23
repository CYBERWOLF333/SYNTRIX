# Inventory, dashboard and reports

```sh
syntrix scan 127.0.0.1 --fingerprint --dashboard -p 22,80,443 -o scan.json
syntrix enumerate scan.json -o inventory.json
syntrix assess scan.json -o findings.json
syntrix risk findings.json -o priorities.json
syntrix report scan.json --inventory inventory.json --findings findings.json \
  --risk priorities.json --format html -o assessment.html
syntrix dashboard scan.json --findings findings.json --risk priorities.json \
  --history-dir ./history --export dashboard-export.html
```

`--dashboard` is a live scan presentation (not compatible with `--json` or
`--quiet`). It shows discovery, stage progress and recent open endpoints. Press
`q` / Ctrl-C to cancel and keep completed evidence. A separate `dashboard`
command displays saved reports, with details, recorded CVE citations and KEV
status under Findings and the score distribution under Priorities. Use
Tab / arrow keys to navigate, Page Up/Down to scroll details, `e` to export
when `--export` is supplied, and `q` to quit. Both dashboard modes require an
interactive terminal. History inspects at most 128 directory entries and only
scan JSON files of at most 1 MiB; it does not initiate scans.

`enumerate` is offline: it decodes retained protocol observations (HTTP status,
TLS handshake, SSH identification, database handshakes, DNS response codes,
SMB/RDP negotiation and LDAP outcomes). It neither infers these from ports nor
retrieves additional data from hosts. An omitted fact was not safely recorded;
that is not a claim that the capability is absent.

`report --format json|csv|markdown|html` produces the same assessment views in
four formats. Inventory is derived if not supplied; a supplied inventory must
match the scan evidence. Findings and risk attachments must belong to the same
scan and assessment. `--local-audit` optionally attaches a separately scoped
local audit. Export files are created without overwriting an existing file.

Exports keep structured observations, timestamps, attribution and remediation
without copying input command lines, raw response bytes, cookie headers or
certificate names. HTML is static and escaped; CSV formula-like cells are
neutralized. Known configured API tokens and obvious credential-like text are
redacted in the rendered views. Do not store secrets in custom evidence or
operator metadata, and review reports before sharing externally.
