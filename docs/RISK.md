# Offline remediation priority

```sh
syntrix risk findings.json --policy risk-policy.json -o priorities.json
```

Use a saved `syntrix assess` JSON document. This command never contacts
hosts or downloads intelligence. Duplicate findings for the same endpoint and
CVE/policy ID are grouped, keeping every source observation. The strongest
observed status and confidence determine the representative finding.

Optional JSON policy (omit fields to leave them unknown):

```json
{
  "assets": {"127.0.0.1": {"importance": "standard", "exposure": "local"}},
  "fixes": {}
}
```

Importance can be `unknown`, `standard`, `important` or `critical`; exposure
can be `unknown`, `local`, `internal` or `external`. Exposure other than
loopback is not guessed from an address. `fixes` maps CVEs to operator-verified
`update_available`, `mitigation_only`, `no_known_fix`, or `unknown`. A
remediation recommendation alone does not establish that a fix is available.

Every item explains the score. Base impact is CVSS × 8 when an active,
attributed CVE-level score is available (NVD preferred); otherwise the
original assessment severity supplies a fallback. Cached KEV membership adds
12 points, declared external exposure adds 10, local exposure subtracts 6,
and important/critical assets add 6/12. Confidence subtracts one point per
five points below 100; a suspected match subtracts another five. Scores are
clamped to 0–100 (critical ≥85, high ≥65, medium ≥40, otherwise low).
Informational observations stay informational. Asset summaries cover assets
with findings. No exploit availability or exploit-specific data is used.

Priority is for remediation workload, not likelihood of successful exploitation.
The original severity, confidence, evidence, remediation text and citations
remain attached. KEV membership does not prove exposure or installed
applicability. Suspected matches recommend verification first.
