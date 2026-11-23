//! Canonical's per-CVE Ubuntu package status. Never match a distro package
//! revision to an upstream service banner.

use super::super::model::*;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
struct Wire {
    id: String,
    priority: Option<String>,
    status: String,
    published: Option<String>,
    updated_at: Option<String>,
    #[serde(default)]
    notices_ids: Vec<String>,
    #[serde(default)]
    packages: Vec<Package>,
    impact: Option<Impact>,
}

#[derive(Deserialize)]
struct Impact {
    #[serde(rename = "baseMetricV3")]
    v3: Option<Metric>,
}
#[derive(Deserialize)]
struct Metric {
    #[serde(rename = "cvssV3")]
    cvss: Option<Vector>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    vector_string: String,
    base_score: f64,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    statuses: Vec<PackageStatus>,
}
#[derive(Deserialize)]
struct PackageStatus {
    release_codename: String,
    status: String,
    description: Option<String>,
}

pub(crate) fn parse(body: &[u8], expected: &str) -> Result<Record> {
    let wire: Wire = serde_json::from_slice(body).context("invalid Ubuntu CVE JSON")?;
    ensure!(
        wire.id == expected && normalize_cve(&wire.id).as_deref() == Some(expected),
        "Ubuntu CVE ID mismatch"
    );
    let mut record = Record::new(Source::Ubuntu, wire.id);
    record.publisher = Some("Canonical".into());
    record.severity = wire.priority.as_deref().and_then(named_severity);
    let date = |v: &str| parse_date(v).context("invalid Ubuntu CVE date");
    record.published = wire.published.as_deref().map(date).transpose()?;
    record.modified = wire.updated_at.as_deref().map(date).transpose()?;
    record.status = match wire.status.as_str() {
        // Retired means archived by Ubuntu; do not infer CVE Program rejection.
        "active" | "retired" => RecordStatus::Active,
        "rejected" => RecordStatus::Rejected,
        "withdrawn" => RecordStatus::Withdrawn,
        _ => anyhow::bail!("unexpected Ubuntu CVE status"),
    };
    if record.status != RecordStatus::Active {
        return Ok(record);
    }
    if let Some(metric) = wire.impact.and_then(|i| i.v3).and_then(|m| m.cvss)
        && let Some(s) = score(
            &metric.vector_string,
            Some(metric.base_score),
            Some("Canonical".into()),
            true,
        )
    {
        record.cvss.push(s);
    }
    for notice in wire.notices_ids.into_iter().filter(|id| notice_id(id)) {
        if let Some(link) = reference(
            &format!("https://ubuntu.com/security/notices/{notice}"),
            "vendor-advisory",
            true,
        ) {
            record.references.push(link);
        }
    }
    for package in wire.packages {
        let name = clean_text(&package.name, 128).context("invalid Ubuntu package name")?;
        ensure!(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-+.".contains(&b)),
            "invalid Ubuntu package name"
        );
        for row in package.statuses {
            if row.release_codename == "upstream" {
                continue;
            }
            ensure!(
                valid_id(&row.release_codename) && !row.release_codename.contains(':'),
                "invalid Ubuntu release name"
            );
            let status = clean_text(&row.status, 64).context("invalid Ubuntu package status")?;
            let fixed = if status == "released" {
                row.description.filter(|v| package_version(v))
            } else {
                None
            };
            record.affected.push(Affected {
                product: Product::Package {
                    ecosystem: format!("ubuntu:{}", row.release_codename),
                    name: name.clone(),
                    purl: None,
                },
                versions: VersionData {
                    scheme: Some("deb".into()),
                    status: Some(status),
                    fixed,
                    ..VersionData::default()
                },
                service_candidate: false,
            });
        }
    }
    record.validate(Source::Ubuntu)?;
    Ok(record)
}

fn notice_id(id: &str) -> bool {
    id.strip_prefix("USN-")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(n, r)| {
            [n, r]
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn package_version(v: &str) -> bool {
    v.len() <= 256
        && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+:~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_release_specific_fix_without_matching_banners() {
        // Synthetic response metadata only.
        let raw = json!({"id":"CVE-2099-1234","status":"active","priority":"medium","updated_at":"2099-01-02T13:00:00Z","notices_ids":["USN-9876-1","../other"],"packages":[{"name":"fixture","statuses":[
            {"release_codename":"noble","status":"released","description":"1:2.3.4-1ubuntu0.2~esm1"},
            {"release_codename":"jammy","status":"needed","description":"2.3.4"}]}]});
        assert!(parse(&serde_json::to_vec(&raw).unwrap(), "CVE-2099-1235").is_err());
        let record = parse(&serde_json::to_vec(&raw).unwrap(), "CVE-2099-1234").unwrap();
        assert_eq!(record.references.len(), 1);
        assert_eq!(
            record.affected[0].product.keys(),
            ["fixture", "ubuntu:noble:fixture"]
        );
        assert_eq!(
            record.affected[0].versions.fixed.as_deref(),
            Some("1:2.3.4-1ubuntu0.2~esm1")
        );
        assert!(record.affected[1].versions.fixed.is_none());
        assert!(record.affected.iter().all(|a| !a.service_candidate));
    }
}
