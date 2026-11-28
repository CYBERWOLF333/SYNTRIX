#!/usr/bin/env python3
"""Regenerate data/advisories.json from the curated table below.

Each entry is a well-documented CVE with a precisely published affected range.
`severity` is the NVD qualitative rating; CVSS vectors and scores are supplied
at assessment time by the intelligence cache (`syntrix intel update`), never
hand-typed here. Run from the repository root:  python3 tools/gen_catalog.py
"""
import json

HTTPD = "https://httpd.apache.org/security/vulnerabilities_24.html#"
OPENSSH = "https://www.openssh.com/security.html"
NGINX = "https://nginx.org/en/security_advisories.html"


def cpe(vendor, product, version="*", update="*"):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


def rng(scheme, vendor, product, **bounds):
    return {"cpe": cpe(vendor, product), "version_scheme": scheme, "version_range": bounds}


def exact(scheme, vendor, product, version, update="*"):
    return {"cpe": cpe(vendor, product, version, update), "version_scheme": scheme}


def adv(cve, title, severity, remediation, affected, reference, fixed=None, note=None):
    a = {
        "cve": cve,
        "title": title,
        "severity": severity,
        "reference": reference,
        "remediation": remediation,
        "affected": affected,
        "references": [f"https://nvd.nist.gov/vuln/detail/{cve}"],
    }
    if note:
        a["applicability_note"] = note
    if fixed:
        a["fixed_version"] = fixed
    return a


T, P, R = "dotted_triplet", "openssh_portable", "dotted_release"
upgrade = "Verify the installed package and its vendor security status. If affected, upgrade to upstream {} or later, or install the vendor's fixed package."

ADVISORIES = [
    # --- Apache HTTP Server -------------------------------------------------
    adv("CVE-2025-55753", "Apache HTTP Server ACME certificate renewal advisory", "low",
        upgrade.format("2.4.66"), [rng(T, "apache", "http_server", start_including="2.4.30", end_excluding="2.4.66")],
        HTTPD + "CVE-2025-55753", "2.4.66",
        "The vendor advisory concerns automatic certificate renewal with mod_md. Module use and installed package fixes are not verified by an HTTP fingerprint."),
    adv("CVE-2025-53020", "Apache HTTP Server HTTP/2 availability advisory", "medium",
        upgrade.format("2.4.64"), [rng(T, "apache", "http_server", start_including="2.4.17", end_including="2.4.63")],
        HTTPD + "CVE-2025-53020", "2.4.64",
        "This concerns the HTTP/2 module. Version evidence here does not establish that HTTP/2 is enabled or that the installed package lacks a vendor fix."),
    adv("CVE-2024-38476", "Apache HTTP Server: backend response headers can trigger information disclosure, SSRF or local script execution", "critical",
        upgrade.format("2.4.60"), [rng(T, "apache", "http_server", start_including="2.4.0", end_including="2.4.59")],
        HTTPD + "CVE-2024-38476", "2.4.60",
        "Exploitation depends on a malicious or compromised backend/application emitting crafted response headers."),
    adv("CVE-2024-38474", "Apache HTTP Server mod_rewrite substitution encoding issue", "critical",
        upgrade.format("2.4.60"), [rng(T, "apache", "http_server", start_including="2.4.0", end_including="2.4.59")],
        HTTPD + "CVE-2024-38474", "2.4.60",
        "Requires RewriteRule substitutions that use backreferences or variables as the first path segment."),
    adv("CVE-2023-25690", "Apache HTTP Server mod_proxy HTTP request smuggling", "critical",
        upgrade.format("2.4.56"), [rng(T, "apache", "http_server", start_including="2.4.0", end_including="2.4.55")],
        HTTPD + "CVE-2023-25690", "2.4.56",
        "Requires mod_proxy with a RewriteRule or ProxyPassMatch that re-inserts user-supplied URL data into the proxied request."),
    adv("CVE-2022-31813", "Apache HTTP Server mod_proxy X-Forwarded-* header bypass", "critical",
        upgrade.format("2.4.54"), [rng(T, "apache", "http_server", end_including="2.4.53")],
        HTTPD + "CVE-2022-31813", "2.4.54",
        "Requires mod_proxy and a backend that relies on X-Forwarded-* headers for authentication or authorization."),
    adv("CVE-2021-44790", "Apache HTTP Server mod_lua multipart parser buffer overflow", "critical",
        upgrade.format("2.4.52"), [rng(T, "apache", "http_server", end_including="2.4.51")],
        HTTPD + "CVE-2021-44790", "2.4.52",
        "Requires mod_lua with a script that calls r:parsebody()."),
    adv("CVE-2021-42013", "Apache HTTP Server path traversal and remote code execution (incomplete fix for CVE-2021-41773)", "critical",
        upgrade.format("2.4.51"), [rng(T, "apache", "http_server", start_including="2.4.49", end_including="2.4.50")],
        HTTPD + "CVE-2021-42013", "2.4.51",
        "Requires directories outside the document root that are not protected by 'Require all denied'; code execution additionally requires CGI scripts enabled for aliased paths."),
    adv("CVE-2021-41773", "Apache HTTP Server 2.4.49 path traversal and file disclosure", "high",
        upgrade.format("2.4.51"), [exact(T, "apache", "http_server", "2.4.49")],
        HTTPD + "CVE-2021-41773", "2.4.51",
        "Requires files outside the document root that are not protected by 'Require all denied'."),
    adv("CVE-2021-40438", "Apache HTTP Server mod_proxy server-side request forgery", "critical",
        upgrade.format("2.4.49"), [rng(T, "apache", "http_server", end_including="2.4.48")],
        HTTPD + "CVE-2021-40438", "2.4.49",
        "Requires mod_proxy to be enabled."),
    adv("CVE-2019-0211", "Apache HTTP Server scoreboard local privilege escalation", "high",
        upgrade.format("2.4.39"), [rng(T, "apache", "http_server", start_including="2.4.17", end_including="2.4.38")],
        HTTPD + "CVE-2019-0211", "2.4.39",
        "Requires an attacker able to execute code in a child process (e.g. a CGI or mod_php script) on Unix MPMs event, worker or prefork."),
    # --- OpenSSH ------------------------------------------------------------
    adv("CVE-2024-6387", "OpenSSH sshd signal-handler race condition (regreSSHion) enabling unauthenticated remote code execution", "high",
        upgrade.format("9.8p1"),
        [rng(P, "openbsd", "openssh", start_including="8.5p1", end_excluding="9.8p1"),
         rng(P, "openbsd", "openssh", end_excluding="4.4p1")],
        OPENSSH, "9.8p1",
        "Affects glibc-based Linux sshd builds; practical exploitation is timing-dependent. Setting LoginGraceTime 0 mitigates RCE at the cost of a denial-of-service risk."),
    adv("CVE-2023-48795", "SSH transport prefix truncation (Terrapin) affecting OpenSSH", "medium",
        upgrade.format("9.6p1"), [rng(P, "openbsd", "openssh", end_excluding="9.6p1")],
        OPENSSH, "9.6p1",
        "Requires the chacha20-poly1305@openssh.com cipher or an Encrypt-then-MAC mode to be negotiated, and an on-path attacker."),
    adv("CVE-2021-41617", "OpenSSH sshd AuthorizedKeysCommand/AuthorizedPrincipalsCommand privilege escalation", "high",
        upgrade.format("8.8p1"), [rng(P, "openbsd", "openssh", start_including="6.2p1", end_excluding="8.8p1")],
        OPENSSH, "8.8p1",
        "Requires a non-default AuthorizedKeysCommand or AuthorizedPrincipalsCommand configured to run as a different user."),
    adv("CVE-2018-15473", "OpenSSH username enumeration via timing of malformed public-key packets", "medium",
        upgrade.format("7.8p1"), [rng(P, "openbsd", "openssh", end_excluding="7.8p1")],
        OPENSSH, "7.8p1"),
    # --- nginx --------------------------------------------------------------
    adv("CVE-2021-23017", "nginx DNS resolver off-by-one memory overwrite", "high",
        "Verify the installed package and its vendor security status. If affected, upgrade to nginx 1.20.1 / 1.21.0 or later, or install the vendor's fixed package.",
        [rng(T, "f5", "nginx", start_including="0.6.18", end_excluding="1.20.1")],
        NGINX, "1.20.1",
        "Requires the 'resolver' directive to be configured and an attacker able to spoof DNS responses."),
    adv("CVE-2022-41741", "nginx ngx_http_mp4_module memory corruption", "high",
        "Verify the installed package and its vendor security status. If affected, upgrade to nginx 1.22.1 / 1.23.2 or later, or install the vendor's fixed package.",
        [rng(T, "f5", "nginx", start_including="1.0.7", end_including="1.0.15"),
         rng(T, "f5", "nginx", start_including="1.1.3", end_excluding="1.22.1"),
         rng(T, "f5", "nginx", start_including="1.23.0", end_excluding="1.23.2")],
        NGINX, "1.23.2",
        "Requires nginx built with ngx_http_mp4_module and the 'mp4' directive enabled for attacker-supplied files."),
    # --- Mail / FTP ---------------------------------------------------------
    adv("CVE-2019-10149", "Exim deliver_message() remote command execution ('Return of the WIZard')", "critical",
        upgrade.format("4.92"), [rng(R, "exim", "exim", start_including="4.87", end_including="4.91")],
        "https://www.exim.org/static/doc/security/CVE-2019-10149.txt", "4.92",
        "Remote exploitation in default configurations may require keeping a connection open for several days; some non-default configurations are exploitable quickly."),
    adv("CVE-2011-2523", "vsftpd 2.3.4 distributed with a malicious backdoor", "critical",
        "Treat the host as potentially compromised. Rebuild vsftpd from a verified source release or vendor package and investigate the system.",
        [exact(T, "vsftpd_project", "vsftpd", "2.3.4")],
        "https://nvd.nist.gov/vuln/detail/CVE-2011-2523", None,
        "Only the tampered 2.3.4 source archive distributed in mid-2011 contained the backdoor; legitimate 2.3.4 builds and distribution packages are not affected."),
    adv("CVE-2015-3306", "ProFTPD mod_copy unauthenticated file copy", "critical",
        "Verify the installed package and its vendor security status. Upgrade to ProFTPD 1.3.5a or later, or disable mod_copy.",
        [exact(T, "proftpd", "proftpd", "1.3.5")],
        "https://nvd.nist.gov/vuln/detail/CVE-2015-3306", "1.3.5a",
        "Requires the mod_copy module to be loaded (it is in many default builds)."),
]

SNAPSHOT = json.load(open("tools/nvd_snapshot.json"))
AUTHORITIES = {"nvd@nist.gov": "NIST NVD", "134c704f-9b21-4f2e-91b3-4a467353bcc0": "CISA-ADP"}

# Vendor rating, extra vendor sources, and documented caveats per CVE.
VERIFY = {
    "CVE-2025-55753": ("low", [HTTPD + "CVE-2025-55753"],
        "Apache rates this 'low'; NVD shows only a CISA-ADP CVSS 3.1 score of 7.5 (High). Catalog severity follows CVSS."),
    "CVE-2025-53020": ("moderate", [HTTPD + "CVE-2025-53020"],
        "Apache rates this 'moderate'; NVD shows only a CISA-ADP CVSS 3.1 score of 7.5 (High). Catalog severity follows CVSS."),
    "CVE-2024-38476": ("important", [HTTPD + "CVE-2024-38476"],
        "Apache rates this 'important'; NIST CVSS 3.1 is 9.8. Range 2.4.0-2.4.59 agrees between vendor and NVD."),
    "CVE-2024-38474": ("important", [HTTPD + "CVE-2024-38474"],
        "Apache rates this 'important'; NIST CVSS 3.1 is 9.8 while the Apache CNA scores 8.1. Catalog uses the NIST primary score."),
    "CVE-2023-25690": ("important", [HTTPD + "CVE-2023-25690"], None),
    "CVE-2022-31813": ("low", [HTTPD + "CVE-2022-31813"],
        "Large disagreement: Apache rates this 'low'; NIST CVSS 3.1 is 9.8. Impact depends on the origin server trusting X-Forwarded-* headers."),
    "CVE-2021-44790": ("important", [HTTPD + "CVE-2021-44790"], None),
    "CVE-2021-42013": ("critical", [HTTPD + "CVE-2021-42013"],
        "NVD lists exact versions 2.4.49 and 2.4.50; equivalent to the catalog range."),
    "CVE-2021-41773": ("critical", [HTTPD + "CVE-2021-41773"],
        "Corrected from 'high' to 'critical': NIST CVSS 3.1 is 9.8 (the Apache CNA score is 7.5) and Apache rates it critical."),
    "CVE-2021-40438": ("important", [HTTPD + "CVE-2021-40438"], None),
    "CVE-2019-0211": ("important", [HTTPD + "CVE-2019-0211"],
        "Apache lists the individual affected releases 2.4.17-2.4.38; unreleased numbers in between do not matter for matching."),
    "CVE-2024-6387": (None, ["https://www.openssh.com/txt/release-9.8", "https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt"],
        "OpenSSH: portable 8.5p1-9.7p1 inclusive are affected; Qualys and NVD also list versions before 4.4p1. NVD's CPE configuration is irregular (it lists 8.6 through 9.8 using OpenBSD-native version numbers); the catalog follows the vendor's portable numbering, so 9.8p1 is not matched."),
    "CVE-2023-48795": (None, ["https://www.openssh.com/txt/release-9.6", "https://terrapin-attack.com/"],
        "NVD also lists ProFTPD <= 1.3.8b (mod_sftp). That is not applied: SYNTRIX identifies ProFTPD from the FTP greeting, which does not show mod_sftp."),
    "CVE-2021-41617": (None, ["https://www.openssh.com/txt/release-8.8"], None),
    "CVE-2018-15473": (None, ["https://www.openssh.com/txt/release-7.8"],
        "NVD says 'through 7.7'; the OpenSSH 7.8 release notes do not list it as a security fix. The catalog treats 7.8p1 as the first fixed portable release, matching NVD's boundary."),
    "CVE-2021-23017": (None, [NGINX], None),
    "CVE-2022-41741": (None, [NGINX],
        "nginx.org lists 1.0.7-1.0.15 and 1.1.3-1.23.1 as vulnerable (1.22.1+ and 1.23.2+ fixed). NVD's configuration omits 1.0.7-1.0.15; the catalog follows the vendor."),
    "CVE-2019-10149": (None, ["https://www.exim.org/static/doc/security/CVE-2019-10149.txt"], None),
    "CVE-2011-2523": (None, ["https://www.openwall.com/lists/oss-security/2011/07/11/5"],
        "Only the tampered 2.3.4 archive (distributed around 2011-06-30 to 2011-07-03) was backdoored, so a 2.3.4 banner is not proof of compromise. NVD's CPE vendor is vsftpd_project. No fixed version applies."),
    "CVE-2015-3306": (None, ["https://raw.githubusercontent.com/proftpd/proftpd/v1.3.5a/NEWS"],
        "Fixed in 1.3.5a (ProFTPD Bug 4169). NVD has no NIST v3 score; CVSS 10.0 is the CISA-ADP score."),
}

for a in ADVISORIES:
    snap = SNAPSHOT["records"][a["cve"]]
    c = snap["cvss"]
    a["severity"] = c["base_severity"]
    a["cvss"] = {
        "version": c["version"], "vector": c["vector"], "base_score": c["base_score"],
        "authority": AUTHORITIES.get(c["authority"], c["authority"]), "primary": c["primary"],
    }
    vendor, sources, notes = VERIFY[a["cve"]]
    if vendor:
        a["vendor_severity"] = vendor
    if snap["cisa_kev_date_added"]:
        a["cisa_kev_date_added"] = snap["cisa_kev_date_added"]
    v = {"verified_on": SNAPSHOT["retrieved"],
         "sources": [f"https://nvd.nist.gov/vuln/detail/{a['cve']}"] + sources}
    if notes:
        v["notes"] = notes
    a["verification"] = v

doc = {"schema_version": 1, "id": "syntrix-curated", "revision": "2026.11.28-verified", "advisories": ADVISORIES}
with open("data/advisories.json", "w") as f:
    json.dump(doc, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"wrote {len(ADVISORIES)} advisories")

# Human-readable verification record, generated from the same data.
lines = [
    "# Bundled catalog: sources and verification",
    "",
    f"Generated by `tools/gen_catalog.py` from `tools/nvd_snapshot.json` (NVD CVE API 2.0, retrieved {SNAPSHOT['retrieved']}).",
    "Do not edit by hand. To refresh: re-fetch the NVD records, update the snapshot, rerun the script.",
    "",
    "Severity policy: `severity` is the CVSS v3.x qualitative rating shown by NVD, preferring the NIST primary",
    "score and otherwise the secondary (CNA or CISA-ADP) score. The vendor's own rating is kept separately",
    "because it often differs. The loader rejects an entry whose severity disagrees with its CVSS score.",
    "Version-only matches are never reported as confirmed; see docs/OFFLINE_ASSESSMENT.md.",
    "",
    "| CVE | Affected (catalog) | Fixed | CVSS (source) | Vendor rating | CISA KEV |",
    "|---|---|---|---|---|---|",
]
for a in ADVISORIES:
    ranges = []
    for x in a["affected"]:
        f = x["cpe"].split(":")
        r = x.get("version_range")
        if not r:
            ranges.append(f"{f[4]} {f[5]}{'' if f[6] == '*' else f[6]}")
        else:
            lo = (f"{r['start_including']} ≤ " if "start_including" in r else "")
            hi = (f" ≤ {r['end_including']}" if "end_including" in r else f" < {r['end_excluding']}" if "end_excluding" in r else "")
            ranges.append(f"{f[4]} {lo}v{hi}")
    c = a["cvss"]
    lines.append(
        f"| {a['cve']} | {'; '.join(ranges)} | {a.get('fixed_version', '—')} | {c['base_score']} {a['severity']} ({c['authority']}) "
        f"| {a.get('vendor_severity', '—')} | {a.get('cisa_kev_date_added', '—')} |"
    )
lines += ["", "## Sources and notes per entry", ""]
for a in ADVISORIES:
    v = a["verification"]
    lines.append(f"### {a['cve']}: {a['title']}")
    lines.append("")
    lines += [f"- {u}" for u in v["sources"]]
    if v.get("notes"):
        lines += ["", f"**Note:** {v['notes']}"]
    lines.append("")
with open("docs/CATALOG_SOURCES.md", "w") as f:
    f.write("\n".join(lines))
print("wrote docs/CATALOG_SOURCES.md")
