//! Normalized, attributed advisory metadata. No executable content.

use crate::assess::model::Severity;
use crate::assess::version::VersionRange;
use anyhow::{Result, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use clap::ValueEnum;
use reqwest::Url;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Nvd,
    Kev,
    #[value(alias = "mitre")]
    Cve,
    Github,
    Osv,
    Ubuntu,
}

impl Source {
    pub const ALL: [Self; 6] = [
        Self::Nvd,
        Self::Kev,
        Self::Github,
        Self::Cve,
        Self::Osv,
        Self::Ubuntu,
    ];

    pub(super) fn record_url(self, id: &str) -> String {
        let suffix = if self == Self::Ubuntu { ".json" } else { "" };
        format!("{}{id}{suffix}", self.endpoint())
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nvd => "nvd",
            Self::Kev => "kev",
            Self::Cve => "cve",
            Self::Github => "github",
            Self::Osv => "osv",
            Self::Ubuntu => "ubuntu",
        }
    }

    pub(super) fn endpoint(self) -> &'static str {
        match self {
            Self::Nvd => "https://services.nvd.nist.gov/rest/json/cves/2.0",
            Self::Kev => {
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            }
            Self::Cve => "https://cveawg.mitre.org/api/cve/",
            Self::Github => "https://api.github.com/advisories",
            Self::Osv => "https://api.osv.dev/v1/vulns/",
            Self::Ubuntu => "https://ubuntu.com/security/cves/",
        }
    }

    fn permalink(self, id: &str) -> String {
        match self {
            Self::Nvd => format!("https://nvd.nist.gov/vuln/detail/{id}"),
            Self::Kev => self.endpoint().to_owned(),
            Self::Cve => format!("https://www.cve.org/CVERecord?id={id}"),
            Self::Github => format!("https://github.com/advisories/{id}"),
            Self::Osv => format!("https://osv.dev/vulnerability/{id}"),
            Self::Ubuntu => format!("https://ubuntu.com/security/{id}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Active,
    Rejected,
    Withdrawn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub source: Source,
    pub id: String,
    pub url: String,
    pub cves: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub status: RecordStatus,
    pub title: Option<String>,
    pub publisher: Option<String>,
    pub published: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub severity: Option<Severity>,
    pub cvss: Vec<Cvss>,
    pub affected: Vec<Affected>,
    pub references: Vec<Reference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev: Option<KevEntry>,
}

impl Record {
    pub(super) fn new(source: Source, id: String) -> Self {
        let url = source.permalink(&id);
        Self {
            source,
            url,
            cves: normalize_cve(&id).into_iter().collect(),
            id,
            aliases: vec![],
            status: RecordStatus::Active,
            title: None,
            publisher: None,
            published: None,
            modified: None,
            severity: None,
            cvss: vec![],
            affected: vec![],
            references: vec![],
            kev: None,
        }
    }

    /// Validate normalized data, not upstream free-form descriptions. Bad records
    /// fail a refresh rather than silently advancing a page/checkpoint past them.
    pub(super) fn validate(&mut self, source: Source) -> Result<()> {
        ensure!(self.source == source, "record source mismatch");
        ensure!(valid_id(&self.id), "invalid advisory identifier");
        if matches!(
            source,
            Source::Nvd | Source::Cve | Source::Kev | Source::Ubuntu
        ) {
            ensure!(
                normalize_cve(&self.id).as_deref() == Some(self.id.as_str()),
                "expected a canonical CVE identifier"
            );
        }
        ensure!(
            self.kev.is_some() == (source == Source::Kev),
            "invalid KEV record"
        );
        ensure!(
            self.affected.len() <= 32_768
                && self.cvss.len() <= 128
                && self.references.len() <= 256
                && self.aliases.len() <= 1024,
            "advisory has too many metadata entries"
        );
        self.cves
            .extend(self.aliases.iter().filter_map(|s| normalize_cve(s)));
        self.cves = self
            .cves
            .iter()
            .map(|s| normalize_cve(s).ok_or_else(|| anyhow::anyhow!("invalid CVE alias")))
            .collect::<Result<Vec<_>>>()?;
        self.cves.sort_unstable();
        self.cves.dedup();
        self.aliases.sort_unstable();
        self.aliases.dedup();
        self.references
            .sort_unstable_by(|a, b| (&a.url, &a.kind).cmp(&(&b.url, &b.kind)));
        self.references
            .dedup_by(|a, b| a.url == b.url && a.kind == b.kind);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub url: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevEntry {
    pub catalog_version: String,
    pub vendor: String,
    pub product: String,
    pub date_added: NaiveDate,
    pub due_date: NaiveDate,
    pub required_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cvss {
    pub version: String,
    pub vector: String,
    pub base_score: Option<f64>,
    pub authority: Option<String>,
    pub primary: bool,
}

impl Cvss {
    pub(crate) fn severity(&self) -> Option<Severity> {
        Some(match self.base_score? {
            0.0 => Severity::Informational,
            score if score < 4.0 => Severity::Low,
            score if score < 7.0 => Severity::Medium,
            score if self.version == "2.0" || score < 9.0 => Severity::High,
            _ => Severity::Critical,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Affected {
    pub product: Product,
    pub versions: VersionData,
    /// Only true for a vulnerable CPE in a simple, positive NVD expression.
    /// The Stage 5 CPE and version validator still must accept the criterion.
    #[serde(default)]
    pub service_candidate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Product {
    Cpe {
        criteria: String,
        vendor: Option<String>,
        product: Option<String>,
    },
    Package {
        ecosystem: String,
        name: String,
        purl: Option<String>,
    },
    Named {
        vendor: Option<String>,
        product: String,
    },
    Unspecified,
}

impl Product {
    pub(super) fn keys(&self) -> Vec<String> {
        let (namespace, name) = match self {
            Self::Cpe {
                vendor,
                product: Some(product),
                ..
            }
            | Self::Named { vendor, product } => (vendor.as_deref(), product.as_str()),
            Self::Package {
                ecosystem, name, ..
            } => (Some(ecosystem.as_str()), name.as_str()),
            _ => return vec![],
        };
        let mut keys = vec![lookup_key(name)];
        if let Some(namespace) = namespace {
            keys.push(format!("{}:{}", lookup_key(namespace), keys[0]));
        }
        keys
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<VersionRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<VersionEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionEvent {
    pub kind: String,
    pub version: String,
}

pub fn normalize_cve(value: &str) -> Option<String> {
    let upper = value.trim().to_ascii_uppercase();
    let (year, id) = upper.strip_prefix("CVE-")?.split_once('-')?;
    (year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=16).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.bytes().any(|b| b != b'0'))
    .then_some(upper)
}

pub(super) fn valid_id(value: &str) -> bool {
    (1..=120).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

pub(super) fn clean_text(value: &str, max: usize) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_owned())
}

pub(super) fn lookup_key(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

pub(super) fn parse_date(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.to_utc())
        .ok()
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
                .ok()
                .map(|dt| dt.and_utc())
        })
}

pub(super) fn named_severity(s: &str) -> Option<Severity> {
    Some(match s.to_ascii_lowercase().as_str() {
        "low" => Severity::Low,
        "medium" | "moderate" => Severity::Medium,
        "high" | "important" => Severity::High,
        "critical" => Severity::Critical,
        "none" => Severity::Informational,
        _ => return None,
    })
}

pub(super) fn score(
    vector: &str,
    numeric: Option<f64>,
    authority: Option<String>,
    primary: bool,
) -> Option<Cvss> {
    let (version, body) = if let Some(v) = vector.strip_prefix("CVSS:") {
        v.split_once('/')?
    } else {
        ("2.0", vector)
    };
    if !matches!(version, "2.0" | "3.0" | "3.1" | "4.0")
        || body.len() > 512
        || !body.starts_with("AV:")
        || !body.split('/').all(|p| {
            p.split_once(':').is_some_and(|(k, v)| {
                !k.is_empty()
                    && !v.is_empty()
                    && k.bytes()
                        .chain(v.bytes())
                        .all(|b| b.is_ascii_alphanumeric())
            })
        })
        || numeric.is_some_and(|n| !(0.0..=10.0).contains(&n))
    {
        return None;
    }
    Some(Cvss {
        version: version.into(),
        vector: vector.into(),
        base_score: numeric,
        authority,
        primary,
    })
}

/// Keep only defense-tagged references (the adapter applies tag policy) or
/// references to recognized advisory/patch locations. Never follow these URLs.
pub(super) fn reference(url: &str, kind: &str, trusted_tag: bool) -> Option<Reference> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let path = parsed.path().to_ascii_lowercase();
    if url.len() > 2048
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
        || !matches!(parsed.scheme(), "https" | "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || host.contains("exploit-db")
        || host == "packetstormsecurity.com"
        || host.ends_with(".packetstormsecurity.com")
        || host == "gist.github.com"
        || path.contains("/exploit")
        || path.contains("/poc")
    {
        return None;
    }
    let advisory_location = matches!(host, "nvd.nist.gov" | "www.cve.org" | "cve.org" | "osv.dev")
        || host == "github.com"
            && (path.starts_with("/advisories/")
                || path.contains("/security/advisories/")
                || path.contains("/commit/")
                || path.contains("/releases/tag/"));
    (trusted_tag || advisory_location).then(|| Reference {
        url: url.into(),
        kind: kind.into(),
    })
}

/// Index only literal CPE vendor/product components. Keep the criteria exactly
/// as the publisher supplied it, including any wildcards or platform fields.
pub(super) fn cpe(criteria: &str) -> Option<Product> {
    if criteria.len() > 2048
        || criteria
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    // A colon preceded by an unpaired backslash belongs to the preceding
    // component. Do not accidentally index part of an escaped vendor as a product.
    let mut fields = Vec::with_capacity(13);
    let (mut start, mut escaped) = (0, false);
    for (i, c) in criteria.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            b'\\' => escaped = true,
            b':' => {
                fields.push(&criteria[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if escaped {
        return None;
    }
    fields.push(&criteria[start..]);
    let [
        "cpe",
        "2.3",
        "a" | "o" | "h" | "*" | "-",
        vendor,
        product,
        ..,
    ] = fields.as_slice()
    else {
        return None;
    };
    if fields.len() != 13 || fields.iter().any(|s| s.is_empty()) {
        return None;
    }
    let literal = |v: &str| valid_id(v).then(|| lookup_key(v));
    Some(Product::Cpe {
        criteria: criteria.into(),
        vendor: literal(vendor),
        product: literal(product),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpe_index_does_not_split_escaped_components() {
        let ordinary = cpe("cpe:2.3:a:Apache:Http_Server:*:*:*:*:*:*:*:*").unwrap();
        assert_eq!(ordinary.keys(), ["http_server", "apache:http_server"]);
        let escaped = cpe(r"cpe:2.3:a:vendor\:escaped:product:*:*:*:*:*:*:*:*").unwrap();
        assert_eq!(escaped.keys(), ["product"]);
        assert!(cpe("cpe:2.3:a:vendor:product:*").is_none());
    }
}
