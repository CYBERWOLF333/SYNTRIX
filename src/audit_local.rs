//! Local, read-only Linux posture checks. No remote sessions, shell commands,
//! process arguments, authentication databases, or credential file contents.

use crate::assess::model::{FindingStatus, Severity};
use crate::intel::{
    model::{Product, RecordStatus},
    store::Store,
};
use crate::model::{CheckStatus, ScopeSummary};
use crate::scope::{Authorization, Scope};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr},
    path::Path,
};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub id: Uuid,
    pub target: String,
    pub scope: ScopeSummary,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub checks: Vec<Observation>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub at: DateTime<Utc>,
    pub source: String,
    pub status: CheckStatus,
    pub detail: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Finding {
    pub check: String,
    pub title: String,
    pub status: FindingStatus,
    pub severity: Severity,
    pub remediation: String,
    pub advisory: Option<String>,
}

pub fn authorize(scope: &Scope, reference: &str) -> Result<()> {
    ensure!(
        scope.authorized_by.is_some()
            && !reference.trim().is_empty()
            && scope.reference.as_deref() == Some(reference),
        "local audit requires an explicit scope with a matching engagement reference"
    );
    ensure!(
        matches!(
            scope.check(IpAddr::V4(Ipv4Addr::LOCALHOST), &["localhost".into()]),
            Ok(Authorization::ByAddress)
        ),
        "scope must authorize localhost by address"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn collect(scope: &Scope, reference: &str, cache: Option<&Store>) -> Result<Report> {
    authorize(scope, reference)?;
    collect_linux(Path::new("/"), scope.summary(), cache)
}

#[cfg(not(target_os = "linux"))]
pub fn collect(_scope: &Scope, _reference: &str, _cache: Option<&Store>) -> Result<Report> {
    anyhow::bail!("local posture auditing is supported on Linux only")
}

impl Report {
    fn check(&mut self, id: &str, source: &str, status: CheckStatus, detail: Value) {
        self.checks.push(Observation {
            id: id.into(),
            at: Utc::now(),
            source: source.into(),
            status,
            detail,
        });
    }
    fn observed(&mut self, id: &str, source: &str, detail: Value) {
        self.check(id, source, CheckStatus::Performed, detail);
    }
    fn skipped(&mut self, id: &str, source: &str, reason: &str) {
        self.check(id, source, CheckStatus::Skipped, json!({"reason":reason}));
    }
    fn issue(&mut self, check: &str, title: &str, severity: Severity, remediation: &str) {
        self.findings.push(Finding {
            check: check.into(),
            title: title.into(),
            status: FindingStatus::Confirmed,
            severity,
            remediation: remediation.into(),
            advisory: None,
        });
    }
}

#[cfg(target_os = "linux")]
fn collect_linux(root: &Path, scope: ScopeSummary, cache: Option<&Store>) -> Result<Report> {
    let mut report = Report {
        schema_version: 1,
        id: Uuid::new_v4(),
        target: "localhost".into(),
        scope,
        started_at: Utc::now(),
        finished_at: Utc::now(),
        checks: vec![],
        findings: vec![],
    };
    let os_path = if root.join("usr/lib/os-release").is_file() {
        "usr/lib/os-release"
    } else {
        "etc/os-release"
    };
    let os = read(root, os_path, 16 * 1024).ok().map(|s| parse_os(&s));
    if let Some(os) = &os {
        report.observed("os", os_path, json!(os));
    } else {
        report.skipped("os", os_path, "OS release metadata unavailable");
    }
    match read(root, "proc/sys/kernel/osrelease", 1024)
        .ok()
        .and_then(|s| label(s.trim()))
    {
        Some(v) => report.observed("kernel", "proc/sys/kernel/osrelease", json!({"release":v})),
        None => report.skipped(
            "kernel",
            "proc/sys/kernel/osrelease",
            "kernel release unavailable",
        ),
    }
    // SAFETY: these libc queries use no memory except getgroups(0,NULL), which returns a count.
    let (uid, gid, group_count) = unsafe {
        (
            libc::geteuid(),
            libc::getegid(),
            libc::getgroups(0, std::ptr::null_mut()),
        )
    };
    report.observed("effective-identity","geteuid/getegid/getgroups",json!({"effective_uid":uid,"effective_gid":gid,"supplementary_group_count":u32::try_from(group_count).ok()}));
    report.skipped(
        "account-directory",
        "local identity",
        "user and group lists and credential databases are not collected",
    );
    for (path, mask, dir) in [
        ("etc/shadow", 0o027, false),
        ("etc/gshadow", 0o027, false),
        ("etc/sudoers", 0o022, false),
        ("etc/sudoers.d", 0o022, true),
        ("etc/ssh/sshd_config", 0o022, false),
        ("etc/nftables.conf", 0o022, false),
        ("etc/ufw/ufw.conf", 0o022, false),
    ] {
        inspect_permissions(root, &mut report, path, mask, dir);
    }
    report.skipped(
        "firewall-enforcement",
        "firewall metadata",
        "configuration file metadata is not proof of active kernel firewall policy",
    );
    for (id, path, weak, fix) in [
        (
            "aslr",
            "proc/sys/kernel/randomize_va_space",
            0,
            "Enable address space randomization after checking workload requirements.",
        ),
        (
            "dmesg",
            "proc/sys/kernel/dmesg_restrict",
            0,
            "Restrict unprivileged kernel log access if it is not needed.",
        ),
        (
            "ptrace-policy",
            "proc/sys/kernel/yama/ptrace_scope",
            0,
            "Review local process tracing policy and restrict it where practical.",
        ),
    ] {
        match read(root, path, 64)
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
        {
            Some(v) => {
                report.observed(id, path, json!({"value":v}));
                if v == weak {
                    report.issue(
                        id,
                        "Kernel hardening control is disabled or permissive",
                        Severity::Low,
                        fix,
                    );
                }
            }
            None => report.skipped(id, path, "control unavailable or unsupported"),
        }
    }
    record_sockets(root, &mut report);
    record_processes(root, &mut report);
    // Only booleans; names of other variables and all values stay out of reports.
    let path_relative = std::env::var_os("PATH")
        .is_some_and(|s| std::env::split_paths(&s).any(|p| !p.is_absolute()));
    report.observed("environment-hygiene","current process environment (flags only)",json!({"relative_or_empty_path_component":path_relative,
        "ld_preload_set":std::env::var_os("LD_PRELOAD").is_some(),"ld_library_path_set":std::env::var_os("LD_LIBRARY_PATH").is_some()}));
    if path_relative {
        report.issue(
            "environment-hygiene",
            "PATH contains a relative or empty component",
            Severity::Low,
            "Use an explicit absolute PATH for administrative workloads.",
        );
    }
    match read(root, "var/lib/dpkg/status", 32 * 1024 * 1024) {
        Ok(status) => {
            let installed = packages(&status);
            let codename = os
                .as_ref()
                .filter(|o| o.get("ID").is_some_and(|s| s == "ubuntu"))
                .and_then(|o| o.get("VERSION_CODENAME"));
            if let (Some(cache), Some(release)) = (cache, codename) {
                cache.snapshot(|| compare_packages(cache, release, &installed, &mut report))?;
            } else {
                report.skipped(
                    "package-updates",
                    "local Ubuntu advisory cache",
                    "requires Ubuntu release metadata and --intel-db",
                );
            }
            report.observed(
                "package-inventory",
                "var/lib/dpkg/status",
                json!({"installed":installed}),
            );
        }
        Err(_) => {
            report.skipped(
                "package-inventory",
                "var/lib/dpkg/status",
                "dpkg inventory unavailable",
            );
            report.skipped(
                "package-updates",
                "local Ubuntu advisory cache",
                "no comparable installed package inventory",
            );
        }
    }
    report.finished_at = Utc::now();
    Ok(report)
}

#[cfg(target_os = "linux")]
fn read(root: &Path, path: &str, limit: u64) -> io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(path))?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut data = String::new();
    file.take(limit + 1).read_to_string(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "read limit exceeded",
        ));
    }
    Ok(data)
}

fn label(s: &str) -> Option<String> {
    (!s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+:~-".contains(&b)))
    .then(|| s.to_owned())
}

fn parse_os(s: &str) -> BTreeMap<String, String> {
    s.lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| matches!(*k, "ID" | "VERSION_ID" | "VERSION_CODENAME"))
        .filter_map(|(k, v)| Some((k.into(), label(v.trim_matches('"'))?)))
        .collect()
}

#[cfg(target_os = "linux")]
fn inspect_permissions(root: &Path, report: &mut Report, path: &str, mask: u32, directory: bool) {
    use std::os::unix::fs::MetadataExt;
    // Never follow symlinks or open sensitive files, even as root.
    match fs::symlink_metadata(root.join(path)) {
        Ok(m) => {
            let kind_ok = if directory { m.is_dir() } else { m.is_file() };
            report.observed(path,path,json!({"mode":format!("{:04o}",m.mode()&0o7777),"owner_is_root":m.uid()==0,"expected_type":kind_ok}));
            if !kind_ok || m.uid() != 0 || m.mode() & mask != 0 {
                report.issue(path,"Unexpected ownership, file type, or permission bits",Severity::Medium,"Verify package defaults and restore appropriate ownership and access restrictions; no changes were applied.");
            }
        }
        Err(_) => report.skipped(path, path, "path absent or metadata not accessible"),
    }
}

#[cfg(target_os = "linux")]
fn record_sockets(root: &Path, report: &mut Report) {
    for (name, udp, v6) in [
        ("tcp", false, false),
        ("tcp6", false, true),
        ("udp", true, false),
        ("udp6", true, true),
    ] {
        let path = format!("proc/net/{name}");
        let Ok(data) = read(root, &path, 4 * 1024 * 1024) else {
            report.skipped(name, &path, "local socket table unavailable");
            continue;
        };
        let mut entries = BTreeSet::new();
        for line in data.lines().skip(1) {
            if let Some(entry) = socket(line, udp, v6) {
                entries.insert(entry);
            }
        }
        let total = entries.len();
        let ports: Vec<_> = entries
            .into_iter()
            .take(1024)
            .map(|(port, binding)| json!({"port":port,"binding":binding}))
            .collect();
        report.observed(
            name,
            &path,
            json!({"ports":ports,"total_distinct":total,"truncated":total>ports.len()}),
        );
    }
}

fn socket(line: &str, udp: bool, v6: bool) -> Option<(u16, &'static str)> {
    let mut f = line.split_ascii_whitespace();
    let (_, local, peer, state) = (f.next()?, f.next()?, f.next()?, f.next()?);
    if !((!udp && state == "0A")
        || (udp && state == "07" && peer.bytes().all(|b| matches!(b, b'0' | b':'))))
    {
        return None;
    }
    let (hex, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if port == 0 {
        return None;
    }
    let addr = if v6 {
        if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut bytes = [0; 16];
        for (i, out) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            out.copy_from_slice(
                &u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16)
                    .ok()?
                    .to_ne_bytes(),
            );
        }
        IpAddr::V6(bytes.into())
    } else {
        if hex.len() != 8 {
            return None;
        }
        IpAddr::V4(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes().into())
    };
    Some((
        port,
        if addr.is_unspecified() {
            "wildcard"
        } else if addr.is_loopback() {
            "loopback"
        } else {
            "non_loopback"
        },
    ))
}

#[cfg(target_os = "linux")]
fn record_processes(root: &Path, report: &mut Report) {
    const SERVICES: &[&str] = &[
        "sshd",
        "nginx",
        "apache2",
        "httpd",
        "redis-server",
        "mysqld",
        "mariadbd",
        "postgres",
        "mongod",
        "smbd",
        "slapd",
        "named",
    ];
    let Ok(items) = fs::read_dir(root.join("proc")) else {
        report.skipped(
            "service-processes",
            "proc/*/comm",
            "process names unavailable",
        );
        return;
    };
    let mut counts = BTreeMap::new();
    let mut visited = 0;
    let mut readable = 0;
    for entry in items.take(8192).flatten() {
        visited += 1;
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if let Ok(process) = read(root, &format!("proc/{pid}/comm"), 128) {
            readable += 1;
            if let Some(name) = SERVICES.iter().find(|s| **s == process.trim()) {
                *counts.entry(*name).or_insert(0) += 1;
            }
        }
    }
    report.observed(
        "service-processes",
        "proc/*/comm (allowlisted names only)",
        json!({"counts":counts,"readable":readable,"visit_limit_hit":visited==8192}),
    );
}

#[derive(Debug, Serialize)]
struct Package {
    name: String,
    version: String,
    architecture: Option<String>,
}
fn packages(text: &str) -> Vec<Package> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut name = None;
            let mut version = None;
            let mut architecture = None;
            let mut installed = false;
            for line in block.lines() {
                let Some((k, v)) = line.split_once(": ") else {
                    continue;
                };
                match k {
                    "Status" => installed = v == "install ok installed",
                    "Package" => name = label(v),
                    "Version" => version = label(v),
                    "Architecture" => architecture = label(v),
                    _ => {}
                }
            }
            installed.then_some(())?;
            Some(Package {
                name: name?,
                version: version?,
                architecture,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn compare_packages(
    cache: &Store,
    release: &str,
    installed: &[Package],
    report: &mut Report,
) -> Result<()> {
    let mut by_name = BTreeMap::<&str, Vec<&Package>>::new();
    for p in installed {
        by_name.entry(p.name.as_str()).or_default().push(p);
    }
    let source = format!("SQLite Canonical Ubuntu metadata ({release})");
    let key = format!("ubuntu:{release}");
    let mut count = 0;
    for r in cache.ubuntu_records(release)? {
        if r.status != RecordStatus::Active {
            continue;
        }
        for t in &r.affected {
            let Product::Package {
                ecosystem, name, ..
            } = &t.product
            else {
                continue;
            };
            let Some(fixed) =
                t.versions.fixed.as_deref().filter(|_| {
                    ecosystem == &key && t.versions.status.as_deref() == Some("released")
                })
            else {
                continue;
            };
            for p in by_name.get(name.as_str()).into_iter().flatten() {
                let Some(order) = deb_cmp(&p.version, fixed) else {
                    continue;
                };
                count += 1;
                if order == Ordering::Less {
                    ensure!(
                        report.findings.len() < 5000,
                        "too many local package findings; narrow the intel cache"
                    );
                    let check = format!(
                        "package-update:{}:{}:{}",
                        p.name,
                        p.architecture.as_deref().unwrap_or("unknown"),
                        r.id
                    );
                    report.observed(&check,&source,json!({"installed":p.version,"fixed":fixed,"package":p.name,"advisory":r.url}));
                    report.findings.push(Finding{check,title:"Installed package revision is below the recorded Ubuntu fix".into(),status:FindingStatus::Suspected,severity:r.severity.unwrap_or(Severity::Unknown),remediation:"Verify package origin, Ubuntu release and vendor update channel before applying the supported update.".into(),advisory:Some(r.id.clone())});
                }
            }
        }
    }
    report.observed("package-updates",&source,json!({"comparisons":count,"coverage":"only explicit released fixes and matching installed package names"}));
    Ok(())
}

fn deb_cmp(a: &str, b: &str) -> Option<Ordering> {
    fn components(v: &str) -> Option<(u64, &str, &str)> {
        let (epoch, rest) = if let Some((e, r)) = v.split_once(':') {
            (e.parse().ok()?, r)
        } else {
            (0, v)
        };
        let (up, rev) = rest.rsplit_once('-').unwrap_or((rest, "0"));
        if !up.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || rev.is_empty()
            || !up
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+:~-".contains(&b))
            || !rev
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+~".contains(&b))
        {
            return None;
        }
        Some((epoch, up, rev))
    }
    let (ea, ua, ra) = components(a)?;
    let (eb, ub, rb) = components(b)?;
    Some(
        ea.cmp(&eb)
            .then_with(|| deb_part(ua.as_bytes(), ub.as_bytes()))
            .then_with(|| deb_part(ra.as_bytes(), rb.as_bytes())),
    )
}

fn deb_part(mut a: &[u8], mut b: &[u8]) -> Ordering {
    fn rank(c: Option<u8>) -> i16 {
        match c {
            Some(b'~') => -1,
            None => 0,
            Some(b) if b.is_ascii_digit() => 0,
            Some(b) if b.is_ascii_alphabetic() => i16::from(b),
            Some(b) => 256 + i16::from(b),
        }
    }
    while !a.is_empty() || !b.is_empty() {
        while a.first().is_some_and(|b| !b.is_ascii_digit())
            || b.first().is_some_and(|b| !b.is_ascii_digit())
        {
            let va = a.first().copied();
            let vb = b.first().copied();
            let ordering = rank(va).cmp(&rank(vb));
            if ordering != Ordering::Equal {
                return ordering;
            }
            if va.is_some_and(|b| !b.is_ascii_digit()) {
                a = &a[1..];
            }
            if vb.is_some_and(|b| !b.is_ascii_digit()) {
                b = &b[1..];
            }
        }
        let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
        let (ad, ar) = a.split_at(digits(a));
        let (bd, br) = b.split_at(digits(b));
        let ad = ad.trim_ascii_start_matches_zero();
        let bd = bd.trim_ascii_start_matches_zero();
        let ordering = ad.len().cmp(&bd.len()).then_with(|| ad.cmp(bd));
        if ordering != Ordering::Equal {
            return ordering;
        }
        a = ar;
        b = br;
    }
    Ordering::Equal
}

trait TrimZero {
    fn trim_ascii_start_matches_zero(&self) -> &[u8];
}
impl TrimZero for [u8] {
    fn trim_ascii_start_matches_zero(&self) -> &[u8] {
        &self[self.iter().take_while(|&&b| b == b'0').count()..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn debian_versions_compare_epochs_tildes_and_numeric_runs() {
        for (a, b) in [
            ("1.9", "1.10"),
            ("1.1~rc1", "1.1"),
            ("2.1-2ubuntu0.9", "2.1-2ubuntu0.10"),
            ("9999", "1:1.0"),
            ("1.0-1~esm1", "1.0-1"),
        ] {
            assert_eq!(deb_cmp(a, b), Some(Ordering::Less), "{a}");
        }
        assert_eq!(deb_cmp("1.01", "1.1-0"), Some(Ordering::Equal));
        assert!(deb_cmp("garbage", "1.1").is_none());
    }
    #[test]
    fn socket_metadata_omits_peer_and_local_addresses() {
        assert_eq!(
            socket("0: 0100007F:01BB 00000000:0000 0A", false, false),
            Some((
                443,
                if cfg!(target_endian = "little") {
                    "loopback"
                } else {
                    "non_loopback"
                }
            ))
        );
        assert!(socket("0: 00000000:01BB 12345678:FFFF 01", false, false).is_none());
        assert!(socket("0: 00000000:01BB 12345678:FFFF 07", true, false).is_none());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn fixture_audits_sensitive_metadata_without_reading_contents() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("etc")).unwrap();
        fs::write(temp.path().join("etc/shadow"), "SYNTRIX_TEST_SECRET").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                temp.path().join("etc/shadow"),
                fs::Permissions::from_mode(0o666),
            )
            .unwrap();
        }
        let report =
            collect_linux(temp.path(), Scope::implicit_loopback().summary(), None).unwrap();
        assert!(report.findings.iter().any(|f| f.check == "etc/shadow"));
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("SYNTRIX_TEST_SECRET")
        );
    }
}
