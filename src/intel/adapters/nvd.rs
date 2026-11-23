//! Normalize NVD CVE API 2.0 response metadata without following references.

use super::super::model::*;
use crate::assess::version::VersionRange;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug)]
pub(crate) struct Page {
    pub total: usize,
    pub start: usize,
    pub records: Vec<Record>,
}

pub(crate) fn parse(body: &[u8]) -> Result<Page> {
    let page: Response = serde_json::from_slice(body).context("invalid NVD CVE API 2.0 page")?;
    ensure!(
        page.format == "NVD_CVE" && page.version == "2.0",
        "unsupported NVD response format"
    );
    ensure!(
        page.vulnerabilities.len() <= page.results_per_page,
        "NVD page exceeds its declared resultsPerPage"
    );
    let records = page
        .vulnerabilities
        .into_iter()
        .map(|item| item.cve.normalize())
        .collect::<Result<_>>()?;
    Ok(Page {
        total: page.total_results,
        start: page.start_index,
        records,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    format: String,
    version: String,
    total_results: usize,
    start_index: usize,
    results_per_page: usize,
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct Vulnerability {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    source_identifier: Option<String>,
    published: String,
    last_modified: String,
    vuln_status: Option<String>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    configurations: Vec<Configuration>,
    #[serde(default)]
    references: Vec<SourceReference>,
}

impl Cve {
    fn normalize(self) -> Result<Record> {
        let id = normalize_cve(&self.id).context("invalid NVD CVE identifier")?;
        let mut record = Record::new(Source::Nvd, id);
        record.publisher = self.source_identifier.and_then(|v| clean_text(&v, 256));
        record.published = Some(parse_date(&self.published).context("invalid NVD published date")?);
        record.modified =
            Some(parse_date(&self.last_modified).context("invalid NVD lastModified date")?);
        record.status = match self.vuln_status.as_deref().map(str::trim) {
            Some(s) if s.eq_ignore_ascii_case("rejected") => RecordStatus::Rejected,
            Some(s) if s.eq_ignore_ascii_case("withdrawn") => RecordStatus::Withdrawn,
            _ => RecordStatus::Active,
        };
        record.cvss = self.metrics.normalize();
        record.severity = record
            .cvss
            .iter()
            .filter(|metric| metric.base_score.is_some())
            .max_by_key(|metric| {
                (
                    metric.primary,
                    metric.version.as_str(),
                    metric.authority.as_deref() == Some("nvd@nist.gov"),
                )
            })
            .and_then(Cvss::severity);
        for configuration in self.configurations {
            configuration.retain(record.status == RecordStatus::Active, &mut record.affected)?;
        }
        // A second source may repeat a URL with different tags. An exclusion
        // applies to that URL even when another copy is tagged as defensive.
        let excluded: HashSet<_> = self
            .references
            .iter()
            .filter(|entry| entry.has_exploit_tag())
            .map(|entry| entry.url.as_str())
            .collect();
        record.references = self
            .references
            .iter()
            .filter(|entry| !excluded.contains(entry.url.as_str()))
            .filter_map(SourceReference::normalize)
            .collect();
        record.validate(Source::Nvd)?;
        Ok(record)
    }
}

#[derive(Deserialize, Default)]
struct Metrics {
    #[serde(default, rename = "cvssMetricV2")]
    v2: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV40")]
    v40: Vec<Metric>,
}

impl Metrics {
    fn normalize(self) -> Vec<Cvss> {
        [
            ("2.0", self.v2),
            ("3.0", self.v30),
            ("3.1", self.v31),
            ("4.0", self.v40),
        ]
        .into_iter()
        .flat_map(|(version, metrics)| {
            metrics
                .into_iter()
                .filter_map(move |metric| metric.normalize(version))
        })
        .collect()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    source: String,
    #[serde(rename = "type")]
    kind: String,
    cvss_data: MetricData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetricData {
    version: String,
    vector_string: String,
    base_score: Option<f64>,
}

impl Metric {
    fn normalize(self, version: &str) -> Option<Cvss> {
        let data = self.cvss_data;
        if data.version != version {
            return None;
        }
        score(
            &data.vector_string,
            data.base_score,
            clean_text(&self.source, 256),
            self.kind == "Primary",
        )
        .filter(|metric| metric.version == version)
    }
}

#[derive(Deserialize)]
struct SourceReference {
    url: String,
    #[serde(default)]
    tags: Vec<String>,
}

impl SourceReference {
    fn has_exploit_tag(&self) -> bool {
        self.tags.iter().any(|tag| {
            let tag = tag.to_ascii_lowercase().replace(['-', '_'], " ");
            tag.contains("exploit")
                || tag.contains("proof of concept")
                || tag.split_ascii_whitespace().any(|word| word == "poc")
        })
    }

    fn normalize(&self) -> Option<Reference> {
        let defense_kind = [
            ("Patch", "patch"),
            ("Vendor Advisory", "vendor-advisory"),
            ("Mitigation", "mitigation"),
        ]
        .into_iter()
        .find_map(|(tag, kind)| {
            self.tags
                .iter()
                .any(|t| t.trim().eq_ignore_ascii_case(tag))
                .then_some(kind)
        });
        reference(
            &self.url,
            defense_kind.unwrap_or("advisory"),
            defense_kind.is_some(),
        )
    }
}

// Do not equate missing conditions with explicit null conditions or bounds.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct Configuration {
    #[serde(default, deserialize_with = "present")]
    operator: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    negate: Option<Value>,
    nodes: Vec<Node>,
    #[serde(flatten)]
    extensions: BTreeMap<String, Value>,
}

impl Configuration {
    fn retain(self, active: bool, affected: &mut Vec<Affected>) -> Result<()> {
        let simple_or = active
            && self.nodes.len() == 1
            && self
                .operator
                .as_ref()
                .is_none_or(|op| op.as_str() == Some("OR"))
            && positive(self.negate.as_ref())
            && self.extensions.is_empty();
        for node in self.nodes {
            node.retain(simple_or, affected)?;
        }
        retain_extensions(self.extensions, affected)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    operator: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    negate: Option<Value>,
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
    #[serde(flatten)]
    extensions: BTreeMap<String, Value>,
}

impl Node {
    fn retain(self, simple_configuration: bool, affected: &mut Vec<Affected>) -> Result<()> {
        let simple_or = simple_configuration
            && self.operator.as_ref().and_then(Value::as_str) == Some("OR")
            && positive(self.negate.as_ref())
            && self.extensions.is_empty();
        retain_matches(self.cpe_match, simple_or, affected)?;
        retain_extensions(self.extensions, affected)
    }
}

fn positive(negate: Option<&Value>) -> bool {
    negate.is_none_or(|v| v.as_bool() == Some(false))
}

fn retain_extensions(
    mut extensions: BTreeMap<String, Value>,
    affected: &mut Vec<Affected>,
) -> Result<()> {
    // The official layout is configuration -> nodes -> cpeMatch. Preserve
    // recognizable terms in extended layouts for lookup, never for matching.
    if let Some(matches @ Value::Array(_)) = extensions.remove("cpeMatch") {
        let terms = serde_json::from_value(matches).context("invalid NVD cpeMatch array")?;
        retain_matches(terms, false, affected)?;
    }
    for key in ["nodes", "children"] {
        if let Some(Value::Array(children)) = extensions.remove(key) {
            for child in children.into_iter().filter(Value::is_object) {
                let node: Node = serde_json::from_value(child).context("invalid NVD child node")?;
                node.retain(false, affected)?;
            }
        }
    }
    Ok(())
}

fn retain_matches(
    terms: Vec<CpeMatch>,
    simple_or: bool,
    affected: &mut Vec<Affected>,
) -> Result<()> {
    // One platform or nonvulnerable/extended term makes the entire
    // configuration lookup-only, not just that term.
    let service_candidate = simple_or
        && terms.iter().all(|term| {
            term.vulnerable && term.criteria.starts_with("cpe:2.3:a:") && term.extensions.is_empty()
        });
    for term in terms {
        affected.push(term.normalize(service_candidate)?);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    vulnerable: bool,
    criteria: String,
    #[serde(rename = "matchCriteriaId")]
    _match_criteria_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    version_start_including: Option<String>,
    #[serde(default, deserialize_with = "present")]
    version_start_excluding: Option<String>,
    #[serde(default, deserialize_with = "present")]
    version_end_including: Option<String>,
    #[serde(default, deserialize_with = "present")]
    version_end_excluding: Option<String>,
    #[serde(flatten)]
    extensions: BTreeMap<String, IgnoredAny>,
}

impl CpeMatch {
    fn normalize(self, service_candidate: bool) -> Result<Affected> {
        let product = cpe(&self.criteria).context("invalid NVD CPE criteria")?;
        let bounds = VersionRange {
            start_including: self.version_start_including,
            start_excluding: self.version_start_excluding,
            end_including: self.version_end_including,
            end_excluding: self.version_end_excluding,
        };
        let mut has_bounds = false;
        for bound in [
            &bounds.start_including,
            &bounds.start_excluding,
            &bounds.end_including,
            &bounds.end_excluding,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                bound.len() <= 512
                    && !bound.trim().is_empty()
                    && !bound.chars().any(char::is_control),
                "invalid NVD version bound"
            );
            has_bounds = true;
        }
        Ok(Affected {
            product,
            versions: VersionData {
                ranges: has_bounds.then_some(bounds).into_iter().collect(),
                status: Some(if self.vulnerable {
                    "vulnerable".into()
                } else {
                    "not_vulnerable".into()
                }),
                ..VersionData::default()
            },
            service_candidate,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::model::Severity;
    use serde_json::json;

    // Synthetic metadata only; no actual CVEs or reference targets.
    const APP: &str = "cpe:2.3:a:example:mock_service:*:*:*:*:*:*:*:*";
    const PLATFORM: &str = "cpe:2.3:o:example:mock_platform:*:*:*:*:*:*:*:*";

    fn synthetic_cve() -> Value {
        json!({
            "id": "CVE-2099-900001",
            "sourceIdentifier": "advisories@vendor.example",
            "published": "2099-02-03T04:05:06.000",
            "lastModified": "2099-02-04T04:05:06.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "synthetic description to discard"}],
            "references": []
        })
    }

    fn synthetic_page(cve: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "format": "NVD_CVE", "version": "2.0", "startIndex": 7,
            "totalResults": 8, "resultsPerPage": 1, "vulnerabilities": [{"cve": cve}]
        }))
        .unwrap()
    }

    #[test]
    fn normalizes_page_provenance_cvss_and_only_defensive_references() {
        let mut cve = synthetic_cve();
        cve["metrics"] = json!({
            "cvssMetricV2": [{
                "source": "nvd@nist.gov", "type": "Primary",
                "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N", "baseScore": 5.0}
            }],
            "cvssMetricV31": [{
                "source": "nvd@nist.gov", "type": "Primary", "exploitabilityScore": 3.9,
                "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "baseScore": 7.5}
            }],
            "cvssMetricV40": [{
                "source": "advisories@vendor.example", "type": "Secondary",
                "cvssData": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "baseScore": 9.3}
            }]
        });
        cve["references"] = json!([
            {"url": "https://vendor.example/mitigation", "tags": ["Mitigation"]},
            {"url": "https://vendor.example/patch", "tags": ["Patch"]},
            {"url": "https://vendor.example/advisory", "tags": ["Vendor Advisory"]},
            {"url": "https://vendor.example/article", "tags": ["Third Party Advisory"]},
            {"url": "https://vendor.example/excluded", "tags": ["Patch"]},
            {"url": "https://vendor.example/excluded", "tags": ["eXploit"]},
            {"url": "https://github.com/advisories/GHSA-cfgh-jmpq-rvwx", "tags": ["Vendor Advisory", "Exploit"]}
        ]);

        let page = parse(&synthetic_page(cve)).unwrap();
        assert_eq!((page.start, page.total, page.records.len()), (7, 8, 1));
        let record = &page.records[0];
        assert_eq!(record.source, Source::Nvd);
        assert_eq!(record.cves, ["CVE-2099-900001"]);
        assert!(record.url.ends_with("/CVE-2099-900001"));
        assert_eq!(
            record.publisher.as_deref(),
            Some("advisories@vendor.example")
        );
        assert_eq!(record.published, parse_date("2099-02-03T04:05:06Z"));
        assert_eq!(record.modified, parse_date("2099-02-04T04:05:06Z"));
        assert_eq!(record.status, RecordStatus::Active);
        assert_eq!(record.severity, Some(Severity::High));
        assert_eq!(record.cvss.len(), 3);
        assert_eq!(record.cvss[0].version, "2.0");
        assert_eq!(record.cvss[1].base_score, Some(7.5));
        assert_eq!(record.cvss[1].authority.as_deref(), Some("nvd@nist.gov"));
        assert!(record.cvss[1].primary);
        assert_eq!(record.cvss[2].version, "4.0");
        assert!(!record.cvss[2].primary);
        let kinds: Vec<_> = record.references.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(kinds, ["vendor-advisory", "mitigation", "patch"]);
        assert!(
            !serde_json::to_string(record)
                .unwrap()
                .contains("synthetic description")
        );
    }

    #[test]
    fn retains_all_four_bounds_for_simple_positive_application_terms() {
        let mut cve = synthetic_cve();
        cve["configurations"] = json!([{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [
            {"vulnerable": true, "criteria": APP, "matchCriteriaId": "00000000-0000-4000-8000-000000000001",
             "versionStartIncluding": "1.0.0", "versionEndExcluding": "1.2.0"},
            {"vulnerable": true, "criteria": APP,
             "versionStartExcluding": "2.0.0", "versionEndIncluding": "2.1.0"}
        ]}]}]);
        let page = parse(&synthetic_page(cve)).unwrap();
        let affected = &page.records[0].affected;
        assert_eq!(affected.len(), 2);
        assert!(affected.iter().all(|entry| entry.service_candidate));
        assert!(matches!(&affected[0].product, Product::Cpe { criteria, .. } if criteria == APP));
        let first = &affected[0].versions.ranges[0];
        let second = &affected[1].versions.ranges[0];
        assert_eq!(first.start_including.as_deref(), Some("1.0.0"));
        assert_eq!(first.end_excluding.as_deref(), Some("1.2.0"));
        assert_eq!(second.start_excluding.as_deref(), Some("2.0.0"));
        assert_eq!(second.end_including.as_deref(), Some("2.1.0"));
    }

    #[test]
    fn complex_nvd_configurations_keep_criteria_but_never_match_services() {
        let app = json!({"vulnerable": true, "criteria": APP});
        let platform = json!({"vulnerable": true, "criteria": PLATFORM});
        let not_vulnerable = json!({"vulnerable": false, "criteria": APP});
        let node = json!({"operator": "OR", "cpeMatch": [app]});
        for (configuration, count) in [
            (json!({"operator": "AND", "nodes": [node]}), 1),
            (json!({"negate": true, "nodes": [node]}), 1),
            (json!({"nodes": [node, node]}), 2),
            (
                json!({"nodes": [{"operator": "AND", "cpeMatch": [app]}]}),
                1,
            ),
            (
                json!({"nodes": [{"operator": "OR", "negate": true, "cpeMatch": [app]}]}),
                1,
            ),
            (
                json!({"nodes": [{"operator": "OR", "cpeMatch": [app, platform]}]}),
                2,
            ),
            (
                json!({"nodes": [{"operator": "OR", "cpeMatch": [app, not_vulnerable]}]}),
                2,
            ),
            (
                json!({"nodes": [{"operator": "OR", "cpeMatch": [app], "children": [node]}]}),
                2,
            ),
            (
                json!({"nodes": [{"operator": "OR", "cpeMatch": [app], "children": []}]}),
                1,
            ),
            (json!({"nodes": [node], "futureCondition": {}}), 1),
            (json!({"nodes": [node], "operator": null}), 1),
            (
                json!({"nodes": [{"operator": "OR", "negate": null, "cpeMatch": [app]}]}),
                1,
            ),
            (
                json!({"nodes": [{"operator": "OR", "cpeMatch": [app, {
                    "vulnerable": true, "criteria": APP, "futureCondition": null
                }]}]}),
                2,
            ),
        ] {
            let mut cve = synthetic_cve();
            cve["configurations"] = json!([configuration, {"operator": "OR", "nodes": [node]}]);
            let page = parse(&synthetic_page(cve)).unwrap();
            let affected = &page.records[0].affected;
            assert_eq!(affected.len(), count + 1);
            assert!(affected[..count].iter().all(|term| !term.service_candidate));
            assert!(affected[count].service_candidate);
        }
    }

    #[test]
    fn rejected_records_are_not_candidates_and_malformed_pages_fail() {
        let mut cve = synthetic_cve();
        cve["vulnStatus"] = json!("Rejected");
        cve["configurations"] = json!([{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": true, "criteria": APP}
        ]}]}]);
        let page = parse(&synthetic_page(cve)).unwrap();
        assert_eq!(page.records[0].status, RecordStatus::Rejected);
        assert!(!page.records[0].affected[0].service_candidate);
        assert!(parse(br#"{"totalResults":0,"startIndex":0,"vulnerabilities":[]}"#).is_err());
        let mut page: Value = serde_json::from_slice(&synthetic_page(synthetic_cve())).unwrap();
        page["resultsPerPage"] = json!(0);
        assert!(parse(&serde_json::to_vec(&page).unwrap()).is_err());

        let mut cve = synthetic_cve();
        cve["id"] = json!("not-a-cve");
        assert!(parse(&synthetic_page(cve)).is_err());
    }

    #[test]
    fn does_not_turn_a_null_bound_or_duplicate_condition_into_a_match() {
        let mut cve = synthetic_cve();
        cve["configurations"] = json!([{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": true, "criteria": APP, "versionEndExcluding": null}
        ]}]}]);
        assert!(parse(&synthetic_page(cve)).is_err());

        let mut cve = synthetic_cve();
        cve["configurations"] = json!([{"negate": false, "nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": true, "criteria": APP}
        ]}]}]);
        let duplicate = String::from_utf8(synthetic_page(cve))
            .unwrap()
            .replace("\"negate\":false", "\"negate\":true,\"negate\":false");
        assert!(parse(duplicate.as_bytes()).is_err());
    }
}
