//! Normalize GitHub's global advisory REST metadata without following references.

use super::super::model::*;
use crate::assess::version::VersionRange;
use anyhow::{Context, Result, ensure};
use reqwest::Url;
use serde::Deserialize;

const PUBLISHER: &str = "GitHub";

pub(crate) fn parse(body: &[u8]) -> Result<Vec<Record>> {
    let advisories: Vec<Advisory> =
        serde_json::from_slice(body).context("invalid GitHub global advisories page")?;
    advisories.into_iter().map(Advisory::normalize).collect()
}

#[derive(Deserialize)]
struct Advisory {
    ghsa_id: String,
    cve_id: Option<String>,
    summary: String,
    severity: String,
    published_at: String,
    updated_at: String,
    withdrawn_at: Option<String>,
    identifiers: Option<Vec<Identifier>>,
    vulnerabilities: Option<Vec<Vulnerability>>,
    references: Option<Vec<String>>,
    cvss: Option<Metric>,
    cvss_severities: Option<Metrics>,
}

impl Advisory {
    fn normalize(self) -> Result<Record> {
        ensure!(valid_ghsa(&self.ghsa_id), "invalid GitHub advisory ID");
        let mut record = Record::new(Source::Github, self.ghsa_id);
        record.title = clean_text(&self.summary, 512);
        record.publisher = Some(PUBLISHER.into());
        record.severity = named_severity(&self.severity);
        record.published =
            Some(parse_date(&self.published_at).context("invalid GitHub advisory published_at")?);
        record.modified =
            Some(parse_date(&self.updated_at).context("invalid GitHub advisory updated_at")?);
        if let Some(withdrawn) = self.withdrawn_at {
            parse_date(&withdrawn).context("invalid GitHub advisory withdrawn_at")?;
            record.status = RecordStatus::Withdrawn;
        }
        if let Some(value) = self.cve_id {
            record
                .aliases
                .push(normalize_cve(&value).context("invalid GitHub advisory cve_id")?);
        }
        for identifier in self.identifiers.unwrap_or_default() {
            match identifier.kind.as_str() {
                "CVE" => record.aliases.push(
                    normalize_cve(&identifier.value)
                        .context("invalid GitHub advisory CVE alias")?,
                ),
                "GHSA" => ensure!(
                    identifier.value == record.id,
                    "mismatched GitHub advisory identifier"
                ),
                _ => {}
            }
        }
        record.affected = self
            .vulnerabilities
            .unwrap_or_default()
            .into_iter()
            .map(Vulnerability::normalize)
            .collect::<Result<_>>()?;
        record.references = self
            .references
            .unwrap_or_default()
            .iter()
            .filter_map(|url| reference(url, "advisory", false))
            .collect();
        record.cvss = self
            .cvss_severities
            .unwrap_or_default()
            .normalize(self.cvss);
        record.validate(Source::Github)?;
        Ok(record)
    }
}

fn valid_ghsa(value: &str) -> bool {
    let Some(value) = value.strip_prefix("GHSA-") else {
        return false;
    };
    // GitHub uses three groups of four characters from its GHSA alphabet.
    let mut groups = value.split('-');
    (0..3).all(|_| {
        groups.next().is_some_and(|group| {
            group.len() == 4 && group.bytes().all(|b| b"23456789cfghjmpqrvwx".contains(&b))
        })
    }) && groups.next().is_none()
}

#[derive(Deserialize)]
struct Identifier {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct Vulnerability {
    package: Option<Package>,
    vulnerable_version_range: Option<String>,
    first_patched_version: Option<String>,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: Option<String>,
    name: Option<String>,
}

impl Package {
    fn normalize(self) -> Result<Product> {
        let ecosystem = self
            .ecosystem
            .map(|value| {
                ensure!(valid_id(&value), "invalid GitHub package ecosystem");
                Ok(value.to_ascii_lowercase())
            })
            .transpose()?;
        let name = self
            .name
            .map(|value| clean_text(&value, 512).context("invalid GitHub package name"))
            .transpose()?;
        Ok(match (ecosystem, name) {
            (Some(ecosystem), Some(name)) => Product::Package {
                ecosystem,
                name,
                purl: None,
            },
            // The REST schema allows incomplete package metadata; do not invent keys.
            _ => Product::Unspecified,
        })
    }
}

impl Vulnerability {
    fn normalize(self) -> Result<Affected> {
        let product = self
            .package
            .map(Package::normalize)
            .transpose()?
            .unwrap_or(Product::Unspecified);
        let mut versions = VersionData {
            fixed: self
                .first_patched_version
                .map(|value| {
                    clean_text(&value, 512).context("invalid GitHub first_patched_version")
                })
                .transpose()?,
            expression: self
                .vulnerable_version_range
                .map(|value| clean_text(&value, 2048).context("invalid GitHub version range"))
                .transpose()?,
            status: Some("affected".into()),
            ..VersionData::default()
        };
        match versions.expression.as_deref().and_then(comparators) {
            Some(Comparison::Range(range)) => versions.ranges.push(range),
            Some(Comparison::Exact(version)) => versions.exact.push(version),
            None => {}
        }
        Ok(Affected {
            product,
            versions,
            service_candidate: false,
        })
    }
}

enum Comparison {
    Range(VersionRange),
    Exact(String),
}

fn comparators(expression: &str) -> Option<Comparison> {
    let mut range = VersionRange::default();
    for clause in expression.split(',').map(str::trim) {
        let (op, version) = [">=", "<=", "==", ">", "<", "="]
            .into_iter()
            .find_map(|op| clause.strip_prefix(op).map(|rest| (op, rest.trim())))?;
        if !simple_version(version) {
            return None;
        }
        let no_lower = range.start_including.is_none() && range.start_excluding.is_none();
        let no_upper = range.end_including.is_none() && range.end_excluding.is_none();
        let bound = match op {
            ">=" if no_lower => &mut range.start_including,
            ">" if no_lower => &mut range.start_excluding,
            "<=" if no_upper => &mut range.end_including,
            "<" if no_upper => &mut range.end_excluding,
            "=" | "==" if !expression.contains(',') => {
                return Some(Comparison::Exact(version.into()));
            }
            _ => return None,
        };
        *bound = Some(version.into());
    }
    Some(Comparison::Range(range))
}

fn simple_version(value: &str) -> bool {
    // Bound operands are opaque release tokens, not an ordering scheme or a
    // guess at the meaning of ecosystem-specific range syntax.
    let release = value.strip_prefix(['v', 'V']).unwrap_or(value);
    release.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && release
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+!".contains(&b))
        && !release
            .split('.')
            .any(|part| part.eq_ignore_ascii_case("x"))
}

#[derive(Default, Deserialize)]
struct Metrics {
    cvss_v3: Option<Metric>,
    cvss_v4: Option<Metric>,
}

impl Metrics {
    fn normalize(self, legacy: Option<Metric>) -> Vec<Cvss> {
        let mut cvss: Vec<_> = [
            self.cvss_v3.and_then(Metric::normalize).filter(is_v3),
            self.cvss_v4
                .and_then(Metric::normalize)
                .filter(|metric| metric.version == "4.0"),
        ]
        .into_iter()
        .flatten()
        .collect();
        // The older `cvss` object often repeats `cvss_severities.cvss_v3`.
        if let Some(metric) = legacy.and_then(Metric::normalize)
            && !cvss
                .iter()
                .any(|existing| is_v3(existing) == is_v3(&metric))
        {
            cvss.push(metric);
        }
        cvss.sort_unstable_by(|a, b| a.version.cmp(&b.version));
        cvss
    }
}

fn is_v3(metric: &Cvss) -> bool {
    matches!(metric.version.as_str(), "3.0" | "3.1")
}

#[derive(Deserialize)]
struct Metric {
    vector_string: Option<String>,
    score: Option<f64>,
}

impl Metric {
    fn normalize(self) -> Option<Cvss> {
        // GitHub can send score 0 with no vector. This is not a CVSS result.
        score(
            self.vector_string.as_deref()?,
            self.score,
            Some(PUBLISHER.into()),
            true,
        )
        .filter(|metric| is_v3(metric) || metric.version == "4.0")
    }
}

/// Read the next-page URL from GitHub's Link header; never fetch it here.
pub(crate) fn next_link(header: &str) -> Result<Option<Url>> {
    ensure!(
        header.len() <= 16_384 && header.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')),
        "invalid GitHub Link header"
    );
    let mut links = header.trim();
    let mut next = None;
    while !links.is_empty() {
        let (target, tail) = links
            .strip_prefix('<')
            .and_then(|link| link.split_once('>'))
            .context("invalid GitHub Link target")?;
        ensure!(
            !target.is_empty() && !target.contains([' ', '\t', '<']),
            "invalid GitHub Link target"
        );
        let mut params = tail.trim_start();
        let mut relation = None;
        while let Some(field) = params.strip_prefix(';') {
            let (name, rest) = link_token(field.trim_start());
            ensure!(!name.is_empty(), "invalid GitHub Link parameter");
            let value = rest
                .trim_start()
                .strip_prefix('=')
                .context("missing GitHub Link parameter value")?;
            let (value, rest) = link_value(value.trim_start())?;
            if name.eq_ignore_ascii_case("rel") {
                ensure!(
                    relation.is_none() && !value.trim().is_empty() && !value.contains('\\'),
                    "invalid GitHub Link relation"
                );
                relation = Some(
                    value
                        .split_ascii_whitespace()
                        .any(|r| r.eq_ignore_ascii_case("next")),
                );
            }
            params = rest.trim_start();
        }
        if relation.context("missing GitHub Link relation")? {
            ensure!(next.is_none(), "multiple GitHub next-page links");
            // Validate the literal authority and path, before URL normalization
            // can remove explicit default ports, dot segments or empty userinfo.
            ensure!(
                target
                    .strip_prefix(Source::Github.endpoint())
                    .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('?'))
                    && !target.contains(['#', '\\']),
                "invalid GitHub next-page URL"
            );
            next = Some(Url::parse(target).context("invalid GitHub next-page URL")?);
        }
        if params.is_empty() {
            break;
        }
        links = params
            .strip_prefix(',')
            .context("malformed GitHub Link header")?
            .trim_start();
        ensure!(!links.is_empty(), "malformed GitHub Link header");
    }
    Ok(next)
}

fn link_token(value: &str) -> (&str, &str) {
    let end = value
        .find(|c: char| !(c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)))
        .unwrap_or(value.len());
    value.split_at(end)
}

fn link_value(value: &str) -> Result<(&str, &str)> {
    if let Some(quoted) = value.strip_prefix('"') {
        let mut escaped = false;
        let end = quoted
            .find(|c| {
                if escaped {
                    escaped = false;
                    false
                } else if c == '\\' {
                    escaped = true;
                    false
                } else {
                    c == '"'
                }
            })
            .context("unterminated GitHub Link parameter")?;
        return Ok((&quoted[..end], &quoted[end + 1..]));
    }
    let (token, rest) = link_token(value);
    ensure!(!token.is_empty(), "missing GitHub Link parameter value");
    Ok((token, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::model::Severity;
    use serde_json::{Value, json};

    // Synthetic advisory metadata only; no endpoints are contacted.
    const GHSA: &str = "GHSA-cfgh-jmpq-rvwx";
    const TITLE: &str = "Synthetic Example Widget security update";
    const V3: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
    const V4: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

    fn synthetic_advisory() -> Value {
        json!({
            "ghsa_id": GHSA,
            "cve_id": "CVE-2099-900002",
            "identifiers": [
                {"type": "GHSA", "value": GHSA},
                {"type": "CVE", "value": "CVE-2099-900002"},
                {"type": "CVE", "value": "cve-2099-900003"}
            ],
            "summary": TITLE,
            "description": "Unmapped synthetic description",
            "severity": "high",
            "published_at": "2099-02-03T04:05:06Z",
            "updated_at": "2099-02-04T04:05:06Z",
            "withdrawn_at": null,
            "vulnerabilities": [{
                "package": {"name": "@example/mock-widget", "ecosystem": "npm"},
                "vulnerable_version_range": ">= 1.0.0, < 1.1.0",
                "first_patched_version": "1.1.0",
                "vulnerable_functions": ["ignoredSyntheticFunction"]
            }],
            "references": [
                "https://github.com/synthetic-mock/widget/commit/0000000000000000000000000000000000000000",
                "https://nvd.nist.gov/vuln/detail/CVE-2099-900002",
                "https://vendor.example/patch",
                "https://github.com/synthetic-mock/widget/issues/1"
            ],
            "cvss": {"vector_string": V3, "score": 7.5},
            "cvss_severities": {
                "cvss_v3": {"vector_string": V3, "score": 7.6},
                "cvss_v4": {"vector_string": V4, "score": 9.3}
            }
        })
    }

    fn read_fixture(advisory: Value) -> Result<Vec<Record>> {
        parse(&serde_json::to_vec(&json!([advisory])).unwrap())
    }

    #[test]
    fn normalizes_global_advisory_metadata_and_uses_provider_severity() {
        let parsed = read_fixture(synthetic_advisory()).unwrap();
        let record = &parsed[0];
        assert_eq!(record.id, GHSA);
        assert_eq!(record.source, Source::Github);
        assert!(record.url.ends_with(GHSA));
        assert_eq!(record.title.as_deref(), Some(TITLE));
        assert_eq!(record.severity, Some(Severity::High));
        assert_eq!(record.status, RecordStatus::Active);
        assert_eq!(record.published, parse_date("2099-02-03T04:05:06Z"));
        assert_eq!(record.modified, parse_date("2099-02-04T04:05:06Z"));
        assert_eq!(record.cves, ["CVE-2099-900002", "CVE-2099-900003"]);
        assert_eq!(record.aliases, record.cves);
        assert_eq!(record.cvss.len(), 2);
        assert_eq!(record.cvss[0].version, "3.1");
        assert_eq!(record.cvss[0].base_score, Some(7.6));
        assert_eq!(record.cvss[1].version, "4.0");
        assert_eq!(record.cvss[1].authority.as_deref(), Some(PUBLISHER));
        let affected = &record.affected[0];
        assert!(
            matches!(&affected.product, Product::Package { ecosystem, name, .. }
            if ecosystem == "npm" && name == "@example/mock-widget")
        );
        assert!(!affected.service_candidate);
        assert_eq!(affected.versions.fixed.as_deref(), Some("1.1.0"));
        let range = &affected.versions.ranges[0];
        assert_eq!(range.start_including.as_deref(), Some("1.0.0"));
        assert_eq!(range.end_excluding.as_deref(), Some("1.1.0"));
        assert_eq!(record.references.len(), 2);
        assert!(record.references[0].url.contains("/commit/"));
        assert!(record.references[1].url.contains("nvd.nist.gov"));
        let serialized = serde_json::to_string(record).unwrap();
        assert!(!serialized.contains("Unmapped synthetic description"));
        assert!(!serialized.contains("ignoredSyntheticFunction"));
    }

    #[test]
    fn marks_withdrawn_and_does_not_convert_null_vector_scores_into_zeroes() {
        let mut advisory = synthetic_advisory();
        advisory["withdrawn_at"] = json!("2099-02-05T04:05:06Z");
        advisory["severity"] = json!("unknown");
        advisory["cvss_severities"] = json!({
            "cvss_v3": {"vector_string": null, "score": 0.0},
            "cvss_v4": {"vector_string": null, "score": 0.0}
        });
        let parsed = read_fixture(advisory.clone()).unwrap();
        assert_eq!(parsed[0].status, RecordStatus::Withdrawn);
        assert_eq!(parsed[0].cvss.len(), 1);
        assert_eq!(parsed[0].cvss[0].base_score, Some(7.5));
        assert_eq!(parsed[0].severity, None);
        advisory["cvss"] = json!({"vector_string": null, "score": 0.0});
        assert!(read_fixture(advisory).unwrap()[0].cvss.is_empty());
    }

    #[test]
    fn recognizes_simple_comparators_without_partially_compiling_other_expressions() {
        let Some(Comparison::Range(range)) = comparators("> 2.0.0, <= 2.1.0") else {
            panic!("expected a bounded interval");
        };
        assert_eq!(range.start_excluding.as_deref(), Some("2.0.0"));
        assert_eq!(range.end_including.as_deref(), Some("2.1.0"));
        assert!(
            matches!(comparators("= 1.0.0-rc.1"), Some(Comparison::Exact(v)) if v == "1.0.0-rc.1")
        );
        for expression in [
            ">= 1.0.0, < 1.1.0 || >= 2.0.0",
            ">= 1, > 2",
            ">= 1.2.x",
            "^1.2.3",
            "1.2.3",
        ] {
            let mut advisory = synthetic_advisory();
            advisory["vulnerabilities"][0]["vulnerable_version_range"] = json!(expression);
            let parsed = read_fixture(advisory).unwrap();
            let versions = &parsed[0].affected[0].versions;
            assert!(versions.ranges.is_empty());
            assert!(versions.exact.is_empty());
            assert_eq!(versions.expression.as_deref(), Some(expression));
        }
    }

    #[test]
    fn rejects_malformed_identifiers_and_structured_data() {
        assert!(parse(br#"{"advisories":[]}"#).is_err());
        for (field, invalid) in [
            ("/ghsa_id", json!("GHSA-cfgh-jmpq-rvw0")),
            ("/identifiers/0/value", json!("GHSA-cfgh-jmpq-rvw2")),
            ("/identifiers/1/value", json!("not-a-cve")),
            ("/updated_at", json!("yesterday")),
            ("/withdrawn_at", json!("yesterday")),
            ("/vulnerabilities/0/package/name", json!(false)),
            (
                "/vulnerabilities/0/first_patched_version",
                json!({"identifier": "1.1.0"}),
            ),
        ] {
            let mut advisory = synthetic_advisory();
            *advisory.pointer_mut(field).unwrap() = invalid;
            assert!(read_fixture(advisory).is_err(), "{field}");
        }
    }

    #[test]
    fn finds_only_the_next_link_and_does_not_split_quoted_parameters_or_targets() {
        let link = concat!(
            r#"<https://api.github.com/advisories?before=mock>; rel="prev"; title="prev, not next; link", "#,
            r#"<https://api.github.com/advisories?after=mock,example>; rel="next related""#,
        );
        assert_eq!(
            next_link(link).unwrap().unwrap().as_str(),
            "https://api.github.com/advisories?after=mock,example"
        );
        assert!(
            next_link("<https://api.github.com/advisories?before=mock>; rel=prev")
                .unwrap()
                .is_none()
        );
        assert!(next_link("").unwrap().is_none());
    }

    #[test]
    fn rejects_wrong_origin_path_port_credentials_and_ambiguous_next_links() {
        for url in [
            "/advisories?after=mock",
            "http://api.github.com/advisories?after=mock",
            "https://api.github.com.example/advisories?after=mock",
            "https://mock@api.github.com/advisories?after=mock",
            "https://@api.github.com/advisories?after=mock",
            "https://api.github.com:443/advisories?after=mock",
            "https://api.github.com:1234/advisories?after=mock",
            "https://api.github.com/repos?after=mock",
            "https://api.github.com/another/../advisories?after=mock",
            "https://api.github.com/advisories/?after=mock",
            "https://api.github.com/advisories?after=mock#fragment",
        ] {
            assert!(
                next_link(&format!("<{url}>; rel=\"next\"")).is_err(),
                "{url}"
            );
        }
        let next = "<https://api.github.com/advisories?after=mock>; rel=next";
        assert!(next_link(&format!("{next}, {next}")).is_err());
        assert!(next_link("<https://api.github.com/advisories?after=mock>; rel=\"next").is_err());
    }
}
