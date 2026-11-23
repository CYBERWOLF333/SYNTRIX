# Offline vulnerability assessment

```bash
syntrix scan 127.0.0.1 --fingerprint -p 22,80,443 -o scan.json
syntrix assess scan.json -o findings.json
syntrix assess scan.json --signatures data/advisories.json
```

`assess` reads a saved SYNTRIX JSON report and a local catalog (or the
[bundled starter](../data/advisories.json)). It does not resolve targets,
open sockets, fetch references, or verify a vulnerability against a service.
It retains the scan's scope and completion flag. It writes JSON to stdout
or creates a new file with `-o`; it does not replace existing files. Supply
only trusted scan snapshots and vetted catalogs. Neither file is authenticated
by the engine.

## Interpreting findings

| Status | Basis | Example |
|---|---|---|
| `confirmed` | The recorded observation directly demonstrates the stated property. | A TLS leaf expired before the scan began. |
| `suspected` | A precisely advertised application release matches a catalog CVE. | An HTTP `Server` header identifies a release inside a published affected range. |
| `informational` | An observed property is useful context but not necessarily insecure. | An endpoint answered an unencrypted HTTP request. |

Configuration checks include expired or not-yet-valid TLS leaf certificates,
legacy SSHv1 announcements, and deprecated TLS versions if the input actually
recorded negotiation of one. Stage 4 negotiates TLS 1.2 and 1.3 only; it does
not establish which older versions a server might also support. Certificate
checks use the source scan's time window, not the date of reassessment. They
do not validate chains, infer self-signing from matching names, or assess
certificate hostname trust. SSH identification does not prove an SSHv1 session
can be established.

Every finding has an endpoint, stable policy/CVE identifier, severity,
confidence, structured evidence and a recommendation. Severity comes from
policy or the advisory catalog; it is not a newly calculated CVSS score.
Confirmed and informational findings inherit the strength of the fingerprint
(90–100). Advisory findings are capped at 60 for HTTP headers and 75 for SSH
or MariaDB greetings. None of these scores is a probability.

## Catalog format v1

The normalized catalog is a JSON object with `schema_version: 1`, `id`,
`revision`, and `advisories`. Each advisory requires a `cve`, `title`,
`severity` (`low`, `medium`, `high`, or `critical`), `remediation`, and a
nonempty `affected` array. `reference` (HTTPS, not fetched) and
`applicability_note` are optional. Use the applicability note to record
prerequisites such as module or platform requirements that must be checked
separately. Each `affected` entry has a `cpe`, `version_scheme`, and optional
`version_range`.

- CPEs are application names in CPE 2.3 formatted-string syntax, with
  literal vendor and product names. Partial wildcards and escaped names,
  constrained edition/language/platform attributes, and CPE 2.2 are not
  supported. They are rejected rather than broadened into a match.
- Exact releases use an exact CPE and no range, e.g.
  `cpe:2.3:a:apache:http_server:2.4.63:*:*:*:*:*:*:*` for `dotted_triplet`,
  or `cpe:2.3:a:openbsd:openssh:9.8:p1:*:*:*:*:*:*` for `openssh_portable`.
  Other update qualifiers are not supported.
- Ranges require CPE version and update `*`, and at least one bound.
  Choose at most one of `start_including` and `start_excluding`, and at most
  one of `end_including` and `end_excluding`. For example,
  `{"start_including":"2.4.17","end_including":"2.4.63"}` includes both
  endpoints. Numeric components are compared numerically, including the `pN`
  component in portable OpenSSH releases. The supported release formats are
  `major.minor.patch` and OpenSSH portable `major.minorpN`; prereleases,
  distro package versions, and partial advertised versions are not coerced.
- Entries under `affected` are alternatives. Overlaps produce at most one
  finding per endpoint and CVE. A raw NVD configuration tree is not a catalog;
  do not discard its prerequisites, exclusions, or Boolean conditions when
  preparing normalized data. The engine cannot confirm such conditions.

HTTP attribution uses a single explicit `Server` value naming Apache HTTP
Server or nginx, not inferred backends or advertised product versions on a
response with `Via`. Portable OpenSSH uses its SSH identification string;
MariaDB must identify itself explicitly in the MySQL handshake. A plain MySQL
protocol version does not establish a product. Only confirmed open TCP
endpoints with a fingerprint confidence of at least 90 are evaluated. A
release match is a lead for package/vendor verification: proxies, spoofed
banners, hardening, and silent backported patches may change applicability.

An empty report does not mean a system is secure. Review `scan.completed`,
`coverage`, identity support, and the catalog revision/count. The bundled
catalog contains two vendor advisories and is not a complete or current feed.
The CLI accepts scan files up to 64 MiB, catalogs up to 16 MiB, and errors
rather than silently truncating at 25,000 findings.

## Optional cached intelligence

Stage 6 can supplement the local catalog with cached NVD application criteria
and provider citations. Use `assess scan.json --intel-db FILE` to opt in.
The cache is read-only during assessment; this does not run `intel update`.
Complex NVD applicability is not inferred, and KEV membership does not turn a
suspected match into a confirmed one. See [CVE intelligence](INTELLIGENCE.md)
for refresh and source coverage. There are no executable signatures.
