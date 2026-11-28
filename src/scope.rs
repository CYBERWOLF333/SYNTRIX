//! Engagement scope and authorization control.
//!
//! Every network action is checked against a scope. Without a scope file only
//! loopback targets are permitted, so nothing leaves the local machine unless
//! an operator has explicitly recorded an authorized engagement.

use crate::model::ScopeSummary;
use crate::net::targets::{Target, is_valid_hostname};
use anyhow::{Context, Result, bail};
use chrono::NaiveDate;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// On-disk scope file format (TOML).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeFile {
    pub engagement: Engagement,
    pub targets: TargetRules,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engagement {
    pub name: String,
    /// Person or organisation that granted written authorization.
    pub authorized_by: String,
    /// Ticket, contract or statement-of-work reference.
    #[serde(default)]
    pub reference: Option<String>,
    /// Last day (inclusive, YYYY-MM-DD) on which testing is authorized.
    #[serde(default)]
    pub expires: Option<NaiveDate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRules {
    /// Addresses, CIDRs or hostnames (`*.example.com` wildcards allowed).
    pub allow: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Hard cap on probes per second, regardless of CLI options.
    pub max_rate: Option<u32>,
    /// Hard cap on concurrent probes.
    pub max_concurrency: Option<usize>,
}

/// A compiled, validated scope.
#[derive(Debug, Clone)]
pub struct Scope {
    pub engagement: String,
    pub authorized_by: Option<String>,
    pub reference: Option<String>,
    pub source: String,
    pub limits: Limits,
    expires: Option<NaiveDate>,
    allow_nets: Vec<IpNet>,
    allow_hosts: Vec<String>,
    exclude_nets: Vec<IpNet>,
    exclude_hosts: Vec<String>,
}

/// Targets split into (allowed, rejected).
pub type ScopePartition = (Vec<(Target, Authorization)>, Vec<(Target, ScopeViolation)>);

/// Why a target was allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorization {
    ByAddress,
    ByHostname(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeViolation {
    #[error("{0} is explicitly excluded by the scope")]
    Excluded(String),
    #[error("{0} is not in the authorized scope")]
    NotAuthorized(String),
}

impl Scope {
    /// Built-in scope used when no scope file is supplied: loopback only.
    pub fn implicit_loopback() -> Self {
        Self {
            engagement: "implicit-loopback".into(),
            authorized_by: None,
            reference: None,
            source: "built-in (no scope file; loopback targets only)".into(),
            limits: Limits::default(),
            expires: None,
            allow_nets: vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
            // A name resolving to a non-loopback address cannot expand the default scope.
            allow_hosts: vec![],
            exclude_nets: vec![],
            exclude_hosts: vec![],
        }
    }

    /// Load a scope from an explicit path, or `./syntrix-scope.toml` if present,
    /// falling back to the implicit loopback scope.
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        match explicit {
            Some(p) => Self::from_file(p),
            None => {
                let default = PathBuf::from(crate::paths::DEFAULT_SCOPE_FILE);
                if default.exists() {
                    Self::from_file(&default)
                } else {
                    Ok(Self::implicit_loopback())
                }
            }
        }
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = crate::document::read_local_file(path, 1024 * 1024)
            .with_context(|| format!("reading scope file {}", path.display()))?;
        let text = std::str::from_utf8(&bytes).context("scope file must be UTF-8")?;
        let file: ScopeFile = toml::from_str(text)
            .with_context(|| format!("parsing scope file {}", path.display()))?;
        Self::compile(
            file,
            path.display().to_string(),
            chrono::Local::now().date_naive(),
        )
    }

    /// Validate and compile a scope file. `today` is injected for testability.
    pub fn compile(file: ScopeFile, source: String, today: NaiveDate) -> Result<Self> {
        if file.engagement.name.trim().is_empty() {
            bail!("scope: engagement.name must not be empty");
        }
        if file.engagement.authorized_by.trim().is_empty() {
            bail!("scope: engagement.authorized_by must name who authorized the test");
        }
        if let Some(exp) = file.engagement.expires
            && today > exp
        {
            bail!(
                "scope: authorization for '{}' expired on {exp}",
                file.engagement.name
            );
        }
        if file.targets.allow.is_empty() {
            bail!("scope: targets.allow must contain at least one entry");
        }
        let (allow_nets, allow_hosts) = split_rules(&file.targets.allow, "allow")?;
        let (exclude_nets, exclude_hosts) = split_rules(&file.targets.exclude, "exclude")?;
        Ok(Self {
            engagement: file.engagement.name,
            authorized_by: Some(file.engagement.authorized_by),
            reference: file.engagement.reference,
            source,
            limits: file.limits,
            expires: file.engagement.expires,
            allow_nets,
            allow_hosts,
            exclude_nets,
            exclude_hosts,
        })
    }

    pub fn summary(&self) -> ScopeSummary {
        ScopeSummary {
            engagement: self.engagement.clone(),
            authorized_by: self.authorized_by.clone(),
            reference: self.reference.clone(),
            source: self.source.clone(),
        }
    }

    pub(crate) fn current(&self) -> bool {
        self.expires
            .is_none_or(|day| chrono::Local::now().date_naive() <= day)
    }

    /// Check one address, optionally reached via user-supplied hostnames.
    pub fn check(&self, ip: IpAddr, hostnames: &[String]) -> Result<Authorization, ScopeViolation> {
        let label = if hostnames.is_empty() {
            ip.to_string()
        } else {
            format!("{} ({ip})", hostnames.join(", "))
        };
        let canonical = ip.to_canonical();
        if self
            .exclude_nets
            .iter()
            .any(|n| n.contains(&ip) || n.contains(&canonical))
            || hostnames
                .iter()
                .any(|h| self.exclude_hosts.iter().any(|r| host_matches(r, h)))
        {
            return Err(ScopeViolation::Excluded(label));
        }
        if self
            .allow_nets
            .iter()
            .any(|n| n.contains(&ip) || n.contains(&canonical))
        {
            return Ok(Authorization::ByAddress);
        }
        if let Some(h) = hostnames
            .iter()
            .find(|h| self.allow_hosts.iter().any(|r| host_matches(r, h)))
        {
            return Ok(Authorization::ByHostname(h.clone()));
        }
        Err(ScopeViolation::NotAuthorized(label))
    }

    /// Partition targets into allowed and rejected.
    pub fn filter(&self, targets: Vec<Target>) -> ScopePartition {
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        for t in targets {
            match self.check(t.ip, &t.hostnames) {
                Ok(a) => ok.push((t, a)),
                Err(e) => bad.push((t, e)),
            }
        }
        (ok, bad)
    }

    /// Human-readable rule listing.
    pub fn describe(&self) -> String {
        let mut s = format!(
            "Engagement : {}\nSource     : {}\n",
            self.engagement, self.source
        );
        if let Some(a) = &self.authorized_by {
            s += &format!("Authorized : {a}\n");
        }
        if let Some(r) = &self.reference {
            s += &format!("Reference  : {r}\n");
        }
        let allow: Vec<String> = self
            .allow_nets
            .iter()
            .map(|n| n.to_string())
            .chain(self.allow_hosts.iter().cloned())
            .collect();
        let excl: Vec<String> = self
            .exclude_nets
            .iter()
            .map(|n| n.to_string())
            .chain(self.exclude_hosts.iter().cloned())
            .collect();
        s += &format!("Allow      : {}\n", allow.join(", "));
        s += &format!(
            "Exclude    : {}\n",
            if excl.is_empty() {
                "-".into()
            } else {
                excl.join(", ")
            }
        );
        if let Some(r) = self.limits.max_rate {
            s += &format!("Max rate   : {r} probes/s\n");
        }
        if let Some(c) = self.limits.max_concurrency {
            s += &format!("Max conc.  : {c}\n");
        }
        s
    }
}

fn split_rules(rules: &[String], field: &str) -> Result<(Vec<IpNet>, Vec<String>)> {
    let mut nets = Vec::new();
    let mut hosts = Vec::new();
    for r in rules {
        let r = r.trim();
        if let Ok(ip) = r.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else if let Ok(n) = r.parse::<IpNet>() {
            nets.push(n.trunc());
        } else {
            let h = r.trim_end_matches('.').to_ascii_lowercase();
            let base = h.strip_prefix("*.").unwrap_or(&h);
            if !is_valid_hostname(base) {
                bail!("scope: invalid entry in targets.{field}: {r:?}");
            }
            hosts.push(h);
        }
    }
    Ok((nets, hosts))
}

/// `*.example.com` matches any subdomain (not the apex); otherwise exact match.
fn host_matches(rule: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match rule.strip_prefix("*.") {
        Some(suffix) => host.len() > suffix.len() && host.ends_with(&format!(".{suffix}")),
        None => rule == host,
    }
}

/// Template written by `syntrix scope init`.
pub const SCOPE_TEMPLATE: &str = r#"# SYNTRIX engagement scope.
# SYNTRIX refuses to probe any address that is not allowed here.
# Keep a copy of the written authorization referenced below.

[engagement]
name = "Example lab assessment"
authorized_by = "Name of the person who signed the authorization"
reference = "SOW-0000"          # optional: ticket / contract reference
expires = "2099-12-31"          # optional: last authorized day (YYYY-MM-DD)

[targets]
# IP addresses, CIDR ranges, or hostnames (*.example.com wildcards allowed).
allow = ["192.168.56.0/24"]
# Excluded entries always win over allowed entries.
exclude = ["192.168.56.1"]

[limits]
max_rate = 500          # optional hard cap: probes per second
max_concurrency = 256   # optional hard cap: concurrent probes
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(allow: &[&str], exclude: &[&str]) -> Scope {
        let f = ScopeFile {
            engagement: Engagement {
                name: "t".into(),
                authorized_by: "me".into(),
                reference: None,
                expires: None,
            },
            targets: TargetRules {
                allow: allow.iter().map(|s| s.to_string()).collect(),
                exclude: exclude.iter().map(|s| s.to_string()).collect(),
            },
            limits: Limits::default(),
        };
        Scope::compile(
            f,
            "test".into(),
            NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn allow_and_exclude() {
        let s = scope(
            &["10.0.0.0/24", "*.lab.internal", "db.corp"],
            &["10.0.0.1", "secret.lab.internal"],
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(s.check(ip("10.0.0.5"), &[]), Ok(Authorization::ByAddress));
        assert!(matches!(
            s.check(ip("10.0.0.1"), &[]),
            Err(ScopeViolation::Excluded(_))
        ));
        assert!(matches!(
            s.check(ip("10.0.1.5"), &[]),
            Err(ScopeViolation::NotAuthorized(_))
        ));
        assert!(matches!(
            s.check(ip("172.16.0.9"), &["web.lab.internal".into()]),
            Ok(Authorization::ByHostname(_))
        ));
        assert!(
            s.check(ip("172.16.0.9"), &["lab.internal".into()]).is_err(),
            "wildcard must not match apex"
        );
        assert!(matches!(
            s.check(ip("10.0.0.7"), &["secret.lab.internal".into()]),
            Err(ScopeViolation::Excluded(_))
        ));
        assert!(s.check(ip("172.16.0.10"), &["DB.corp.".into()]).is_ok());
    }

    #[test]
    fn implicit_scope_is_loopback_only() {
        let s = Scope::implicit_loopback();
        assert!(s.check("127.0.0.1".parse().unwrap(), &[]).is_ok());
        assert!(s.check("::1".parse().unwrap(), &[]).is_ok());
        assert!(s.check("192.168.1.1".parse().unwrap(), &[]).is_err());
        assert!(s.check("8.8.8.8".parse().unwrap(), &[]).is_err());
    }

    #[test]
    fn rejects_expired_and_incomplete() {
        let mut f: ScopeFile = toml::from_str(SCOPE_TEMPLATE).unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        assert!(Scope::compile(f.clone(), "t".into(), today).is_ok());
        f.engagement.expires = NaiveDate::from_ymd_opt(2025, 12, 31);
        assert!(
            Scope::compile(f.clone(), "t".into(), today)
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
        f.engagement.expires = None;
        f.engagement.authorized_by = " ".into();
        assert!(Scope::compile(f.clone(), "t".into(), today).is_err());
        f.engagement.authorized_by = "x".into();
        f.targets.allow = vec!["not a host!".into()];
        assert!(Scope::compile(f, "t".into(), today).is_err());
    }

    #[test]
    fn unknown_fields_rejected() {
        let bad = SCOPE_TEMPLATE.replace("[limits]", "[limits]\nturbo = true");
        assert!(toml::from_str::<ScopeFile>(&bad).is_err());
    }
}
