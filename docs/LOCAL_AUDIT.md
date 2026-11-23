# Authorized local Linux audit

Create a dedicated TOML scope with an authorizer, reference, and a loopback
address rule. For example, replace these values with your own authorization:

```toml
[engagement]
name = "Local workstation posture"
authorized_by = "System owner"
reference = "LOCAL-001"

[targets]
allow = ["127.0.0.1/32"]
```

```sh
syntrix --scope local-scope.toml audit localhost --authorize LOCAL-001 -o audit.json
```

No remote targets, remote session imports, shell execution, writes to audited
paths, or elevated privileges are required. The scope gates local collection;
expiry and exclusions still apply. Output is a new private JSON file or stdout.
Each check carries a time, source, status and evidence. Confirmed findings
are observed metadata; optional package findings are suspected.

Checks cover distribution ID/codename, kernel release, effective user/group
IDs and supplementary group count, selected kernel controls, fixed-path file
ownership/modes (including sudo and credential locations), local bound TCP and
UDP socket summaries, counts of allowlisted service process names, dpkg
package inventory, and environment **flags**. Sensitive file contents,
account/member lists, remote connections, process arguments, environment
values, firewall rule contents and sudo policy contents are not collected.
Socket reports omit peer and local addresses (only port and binding category).
A process name or configuration file is not proof that a service or firewall
rule is active. Inaccessible checks are marked skipped.

`--intel-db FILE` optionally compares installed Ubuntu package revisions with
explicit fixed revisions for the same release and name from the local cache.
It uses Debian revision ordering and makes no network requests. Other package
managers, partial caches, and local vendor overrides are not coverage claims.
Verify the package origin and update channel before acting on a comparison.
