//! Deterministic offline remediation priorities. Priority is not severity,
//! confidence, reachability, or a prediction of successful exploitation.

use crate::assess::model::{AssessmentReport, Finding, FindingStatus, ScanSnapshot, Severity};
use crate::intel::model::{Cvss, RecordStatus, Source, normalize_cve};
use crate::model::Transport;
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Importance {
    #[default]
    Unknown,
    Standard,
    Important,
    Critical,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    #[default]
    Unknown,
    Local,
    Internal,
    External,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fix {
    #[default]
    Unknown,
    UpdateAvailable,
    MitigationOnly,
    NoKnownFix,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AssetPolicy {
    pub exposure: Exposure,
    pub importance: Importance,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub assets: BTreeMap<IpAddr, AssetPolicy>,
    pub fixes: BTreeMap<String, Fix>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub assessed_at: DateTime<Utc>,
    pub scan: ScanSnapshot,
    pub assets: Vec<AssetSummary>,
    pub distribution: BTreeMap<Priority, usize>,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetSummary {
    pub ip: IpAddr,
    pub highest: Priority,
    pub distribution: BTreeMap<Priority, usize>,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub priority: Priority,
    pub score: u8,
    pub exposure: Exposure,
    pub importance: Importance,
    pub in_cached_kev: Option<bool>,
    pub fix: Fix,
    pub base_cvss: Option<f64>,
    pub factors: Vec<Factor>,
    pub next_step: String,
    /// First observation is the representative; the rest are preserved.
    pub observations: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Factor {
    pub reason: String,
    pub points: i16,
}

pub fn prioritize(input: AssessmentReport, policy: &Policy) -> Result<Report> {
    ensure!(
        crate::assess::supported_schema(input.schema_version),
        "unsupported assessment schema"
    );
    ensure!(
        input.findings.len() <= 25_000,
        "assessment exceeds the supported finding limit"
    );
    let mut fixes = BTreeMap::new();
    for (id, fix) in &policy.fixes {
        let cve = normalize_cve(id)
            .ok_or_else(|| anyhow::anyhow!("invalid CVE identifier in fix policy"))?;
        ensure!(
            fixes.insert(cve, *fix).is_none(),
            "duplicate normalized CVE in fix policy"
        );
    }
    let mut groups: BTreeMap<(IpAddr, Transport, u16, String), Vec<Finding>> = BTreeMap::new();
    for finding in input.findings {
        ensure!(
            finding.confidence <= 100
                && finding.endpoint.port != 0
                && (1..=120).contains(&finding.id.len())
                && finding
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "invalid assessment finding identity, port, or confidence"
        );
        groups
            .entry((
                finding.endpoint.ip,
                finding.endpoint.transport,
                finding.endpoint.port,
                normalize_cve(&finding.id).unwrap_or_else(|| finding.id.clone()),
            ))
            .or_default()
            .push(finding);
    }
    let mut items = Vec::with_capacity(groups.len());
    let mut assets = BTreeMap::<IpAddr, AssetSummary>::new();
    let mut distribution = BTreeMap::new();
    for ((ip, _, _, id), mut observations) in groups {
        // Stronger evidence wins the representative slot, not a scarier label.
        observations.sort_by_key(|f| std::cmp::Reverse((f.status.rank(), f.confidence)));
        let context = policy.assets.get(&ip).copied().unwrap_or_default();
        let item = score(
            id.clone(),
            observations,
            context,
            fixes.get(&id).copied().unwrap_or_default(),
        );
        *distribution.entry(item.priority).or_default() += 1;
        let asset = assets.entry(ip).or_insert(AssetSummary {
            ip,
            highest: Priority::Informational,
            distribution: BTreeMap::new(),
            findings: 0,
        });
        asset.highest = asset.highest.max(item.priority);
        *asset.distribution.entry(item.priority).or_default() += 1;
        asset.findings += 1;
        items.push(item);
    }
    items.sort_by(|a, b| {
        (b.priority, b.score)
            .cmp(&(a.priority, a.score))
            .then_with(|| {
                let a_endpoint = a.observations[0].endpoint;
                let b_endpoint = b.observations[0].endpoint;
                (a_endpoint.ip, a_endpoint.transport, a_endpoint.port, &a.id).cmp(&(
                    b_endpoint.ip,
                    b_endpoint.transport,
                    b_endpoint.port,
                    &b.id,
                ))
            })
    });
    Ok(Report {
        schema_version: 1,
        generated_at: Utc::now(),
        assessed_at: input.assessed_at,
        scan: input.scan,
        assets: assets.into_values().collect(),
        distribution,
        items,
    })
}

fn score(id: String, observations: Vec<Finding>, context: AssetPolicy, fix: Fix) -> Item {
    let finding = &observations[0];
    let exposure =
        if matches!(context.exposure, Exposure::Unknown) && finding.endpoint.ip.is_loopback() {
            Exposure::Local
        } else {
            context.exposure
        };
    let (mut kev_yes, mut kev_no) = (false, false);
    if normalize_cve(&id).is_some() {
        for value in observations
            .iter()
            .filter_map(|f| f.intelligence.as_ref()?.in_cached_kev)
        {
            kev_yes |= value;
            kev_no |= !value;
        }
    }
    let in_cached_kev = match (kev_yes, kev_no) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    };
    // Without live cache evidence, fall back to the verified catalog snapshot.
    let catalog_kev = observations
        .iter()
        .find_map(|f| f.catalog_facts.as_ref()?.cisa_kev_date_added);
    let cvss = linked_score(finding);
    let base_cvss = cvss.and_then(|s| s.base_score);
    let mut factors = Vec::new();
    let factor = |reason: &str, points| Factor {
        reason: reason.into(),
        points,
    };
    if finding.status == FindingStatus::Informational {
        factors.push(factor(
            "Informational evidence is not a vulnerability assertion",
            0,
        ));
    } else {
        if let Some(cvss) = cvss.and_then(|c| c.base_score.map(|s| (c, s))) {
            factors.push(factor(
                &format!(
                    "Attributed CVSS {} base impact ({:.1}/10)",
                    cvss.0.version, cvss.1
                ),
                (cvss.1 * 8.0).round() as i16,
            ));
        } else {
            let points = match finding.severity {
                Severity::Critical => 78,
                Severity::High => 63,
                Severity::Medium => 43,
                Severity::Low => 23,
                Severity::Informational => 10,
                Severity::Unknown => 15,
            };
            factors.push(factor(
                if finding.severity == Severity::Unknown {
                    "Impact unknown; verify before assigning severity"
                } else {
                    "Finding severity fallback (no usable CVSS base score)"
                },
                points,
            ));
        }
        factors.push(match (in_cached_kev, catalog_kev) {
            (Some(true), _) => factor("CVE appears in the cached CISA KEV catalog", 12),
            (Some(false), _) => factor("CVE not listed in available KEV snapshot", 0),
            (None, Some(date)) => factor(
                &format!("CVE listed in CISA KEV since {date} (verified catalog snapshot)"),
                12,
            ),
            (None, None) => factor("KEV evidence unavailable or conflicting", 0),
        });
        factors.push(match exposure {
            Exposure::External => factor("Operator-declared external exposure", 10),
            Exposure::Internal => factor("Operator-declared internal exposure", 0),
            Exposure::Local => factor("Local exposure classification", -6),
            Exposure::Unknown => factor("Exposure not established", 0),
        });
        factors.push(match context.importance {
            Importance::Critical => factor("Operator-declared critical asset", 12),
            Importance::Important => factor("Operator-declared important asset", 6),
            _ => factor("No additional asset criticality weight", 0),
        });
        let penalty = i16::from(100 - finding.confidence) / 5
            + match finding.status {
                FindingStatus::Probable => 5,
                FindingStatus::Potential => 12,
                _ => 0,
            };
        factors.push(factor(match finding.status {
            FindingStatus::Probable => "Applicability needs verification; advertised versions do not establish installed fixes",
            FindingStatus::Potential => "Distribution build: vendor backports may already fix this; verify the package revision",
            _ => "Evidence confidence adjustment",
        },-penalty));
    }
    let score = factors.iter().map(|f| f.points).sum::<i16>().clamp(0, 100) as u8;
    let priority = if finding.status == FindingStatus::Informational {
        Priority::Informational
    } else {
        match score {
            85..=100 => Priority::Critical,
            65..=84 => Priority::High,
            40..=64 => Priority::Medium,
            _ => Priority::Low,
        }
    };
    let next_step = match (finding.status, fix) {
        (FindingStatus::Informational, _) => "Review against local policy.",
        (FindingStatus::Probable, _) => {
            "Verify installed package, prerequisites and vendor fixes before acting."
        }
        (FindingStatus::Potential, _) => {
            "Check the distribution package changelog/security tracker for a backported fix."
        }
        (_, Fix::UpdateAvailable) => "Schedule the operator-verified update.",
        (_, Fix::MitigationOnly | Fix::NoKnownFix) => {
            "Review compensating controls and vendor guidance."
        }
        _ => "Review the recorded recommendation and confirm remediation availability.",
    }
    .to_owned();
    Item {
        id,
        priority,
        score,
        exposure,
        importance: context.importance,
        in_cached_kev,
        fix,
        base_cvss,
        factors,
        next_step,
        observations,
    }
}

fn linked_score(finding: &Finding) -> Option<&Cvss> {
    cached_score(finding).or_else(|| {
        finding
            .catalog_facts
            .as_ref()?
            .cvss
            .as_ref()
            .filter(|s| s.base_score.is_some_and(|n| (0.0..=10.0).contains(&n)))
    })
}

fn cached_score(finding: &Finding) -> Option<&Cvss> {
    let id = normalize_cve(&finding.id)?;
    finding
        .intelligence
        .as_ref()?
        .citations
        .iter()
        .filter(|c| {
            c.status == RecordStatus::Active && normalize_cve(&c.record_id).as_ref() == Some(&id)
        })
        .filter_map(|c| Some((c.source, c.cvss.as_ref()?)))
        .filter(|(_, score)| {
            score.base_score.is_some_and(|n| (0.0..=10.0).contains(&n))
                && matches!(score.version.as_str(), "2.0" | "3.0" | "3.1" | "4.0")
        })
        .max_by_key(|(source, score)| {
            (
                *source == Source::Nvd,
                score.primary,
                score.version.as_str(),
            )
        })
        .map(|(_, score)| score)
}
