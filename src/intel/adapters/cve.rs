//! Defensive metadata from a CVE Program 5.x record response.

use super::super::model::*;
use crate::assess::version::VersionRange;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRecord {
    data_type: String,
    data_version: String,
    cve_metadata: Metadata,
    containers: Containers,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    cve_id: String,
    state: State,
    date_published: Option<String>,
    date_updated: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum State {
    Published,
    Rejected,
}

#[derive(Deserialize)]
struct Containers {
    cna: Cna,
    adp: Option<Vec<Adp>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cna {
    provider_metadata: Provider,
    title: Option<String>,
    affected: Option<Vec<WireAffected>>,
    metrics: Option<Value>,
    references: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Adp {
    provider_metadata: Option<Provider>,
    metrics: Option<Value>,
    references: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Provider {
    short_name: Option<String>,
    org_id: Option<String>,
}

impl Provider {
    fn authority(&self) -> Option<String> {
        self.short_name
            .as_deref()
            .and_then(|name| clean_text(name, 128))
            .or_else(|| self.org_id.as_ref().filter(|id| valid_id(id)).cloned())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAffected {
    vendor: Option<String>,
    product: Option<String>,
    package_name: Option<String>,
    cpes: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    default_status: Option<Status>,
    #[serde(default, deserialize_with = "present")]
    versions: Option<Vec<Statement>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    version: String,
    status: Status,
    #[serde(default, deserialize_with = "present")]
    version_type: Option<String>,
    #[serde(default, deserialize_with = "present")]
    less_than: Option<String>,
    #[serde(default, deserialize_with = "present")]
    less_than_or_equal: Option<String>,
    #[serde(default, deserialize_with = "present")]
    changes: Option<Vec<Change>>,
}

#[derive(Deserialize)]
struct Change {
    at: String,
    status: Status,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Affected,
    Unaffected,
    Unknown,
}

impl Status {
    fn label(self) -> String {
        match self {
            Self::Affected => "affected",
            Self::Unaffected => "unaffected",
            Self::Unknown => "unknown",
        }
        .into()
    }
}

// A missing field and a malformed null field must not have the same meaning
// for version statements: treating a null bound as absent can change a range.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

pub(crate) fn parse(body: &[u8], expected_id: &str) -> Result<Record> {
    let wire: WireRecord = serde_json::from_slice(body).context("invalid CVE record JSON")?;
    ensure!(
        wire.data_type == "CVE_RECORD" && supported_version(&wire.data_version),
        "unsupported CVE record format"
    );
    let expected = normalize_cve(expected_id).context("invalid requested CVE identifier")?;
    let metadata = wire.cve_metadata;
    ensure!(
        metadata.cve_id == expected,
        "unexpected CVE record identifier"
    );
    let mut record = Record::new(Source::Cve, metadata.cve_id);
    record.published = metadata.date_published.as_deref().and_then(parse_date);
    record.modified = metadata.date_updated.as_deref().and_then(parse_date);

    let Cna {
        provider_metadata,
        title,
        affected,
        metrics,
        references,
    } = wire.containers.cna;
    let authority = provider_metadata
        .authority()
        .context("missing CVE CNA attribution")?;
    record.publisher = Some(authority.clone());
    if matches!(metadata.state, State::Rejected) {
        record.status = RecordStatus::Rejected;
        return Ok(record);
    }
    record.title = title.as_deref().and_then(|s| clean_text(s, 512));
    map_affected(
        &mut record.affected,
        affected.context("missing CNA affected products")?,
    )?;
    map_scores(&mut record, array(metrics.as_ref()), &authority, true);

    let adp = wire.containers.adp.unwrap_or_default();
    for container in &adp {
        if let Some(authority) = container
            .provider_metadata
            .as_ref()
            .and_then(Provider::authority)
        {
            map_scores(
                &mut record,
                array(container.metrics.as_ref()),
                &authority,
                false,
            );
        }
    }
    let refs = array(references.as_ref())
        .iter()
        .chain(adp.iter().flat_map(|c| array(c.references.as_ref())));
    // Restrictive tags take precedence even if a second container repeats the URL.
    let excluded: HashSet<_> = refs.clone().filter_map(excluded_url).collect();
    record
        .references
        .extend(refs.filter_map(|entry| map_reference(entry, &excluded)));
    record.validate(Source::Cve)?;
    Ok(record)
}

fn supported_version(value: &str) -> bool {
    let Some(version) = value.strip_prefix("5.") else {
        return false;
    };
    let mut components = version.split('.');
    let valid = |component: &str| {
        !component.is_empty()
            && component.bytes().all(|b| b.is_ascii_digit())
            && (component.len() == 1 || !component.starts_with('0'))
    };
    components.next().is_some_and(valid)
        && components.next().is_none_or(valid)
        && components.next().is_none()
}

fn array(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn map_affected(out: &mut Vec<Affected>, rows: Vec<WireAffected>) -> Result<()> {
    ensure!(!rows.is_empty(), "empty CNA affected products");
    let mut units = 0usize;
    for row in rows {
        let mut products = Vec::new();
        let named = row
            .product
            .as_deref()
            .and_then(|name| clean_text(name, 2048))
            .or_else(|| {
                row.package_name
                    .as_deref()
                    .and_then(|name| clean_text(name, 2048))
            });
        if let Some(product) = named {
            products.push(Product::Named {
                vendor: row.vendor.as_deref().and_then(|s| clean_text(s, 512)),
                product,
            });
        }
        products.extend(
            array(row.cpes.as_ref())
                .iter()
                .filter_map(Value::as_str)
                .filter_map(explicit_cpe),
        );
        ensure!(
            !products.is_empty(),
            "missing explicit CNA product identifier"
        );

        let default_status = row.default_status.map(Status::label);
        let versions = match row.versions {
            Some(statements) => {
                ensure!(!statements.is_empty(), "empty CNA version statements");
                statements
                    .into_iter()
                    .map(|s| map_version(s, default_status.clone()))
                    .collect::<Result<Vec<_>>>()?
            }
            None => {
                ensure!(default_status.is_some(), "missing CNA version status");
                vec![VersionData {
                    default_status,
                    ..VersionData::default()
                }]
            }
        };
        // One source product may have many identifiers and statements. Bound
        // the resulting rows and their duplicated events before cloning them.
        let units_per_product: usize = versions.iter().map(|v| 1 + v.events.len()).sum();
        units = units.saturating_add(products.len().saturating_mul(units_per_product));
        ensure!(units <= 32_768, "too many CNA product/version statements");
        for product in products {
            out.extend(versions.iter().cloned().map(|versions| Affected {
                product: product.clone(),
                versions,
                service_candidate: false,
            }));
        }
    }
    Ok(())
}

fn explicit_cpe(value: &str) -> Option<Product> {
    if value.len() > 2048 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    if let Some(uri) = value.strip_prefix("cpe:/") {
        // Keep a legacy URI binding opaque; don't turn it into a CPE 2.3 match.
        let mut fields = uri.split(':');
        if !matches!(fields.next()?, "a" | "h" | "o" | "A" | "H" | "O" | "")
            || fields.clone().count() > 6
            || !fields.all(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-~%".contains(&b))
            })
        {
            return None;
        }
        return Some(Product::Cpe {
            criteria: value.into(),
            vendor: None,
            product: None,
        });
    }
    let fields = value.strip_prefix("cpe:2.3:")?;
    if !matches!(fields.split_once(':')?.0, "a" | "h" | "o" | "*" | "-") {
        return None;
    }
    // An escaped delimiter is data, not a new component. Avoid indexing escaped
    // bindings using the shared helper's simple literal-component lookup.
    let (mut separators, mut escaped) = (0, false);
    for byte in fields.bytes() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b':' {
            separators += 1;
        }
    }
    if separators != 10 || escaped {
        return None;
    }
    if fields.contains('\\') {
        Some(Product::Cpe {
            criteria: value.into(),
            vendor: None,
            product: None,
        })
    } else if fields.split(':').any(str::is_empty) {
        None
    } else {
        cpe(value)
    }
}

fn map_version(wire: Statement, default_status: Option<String>) -> Result<VersionData> {
    let version = clean_text(&wire.version, 1024).context("invalid CNA version")?;
    let bound = |s: String| clean_text(&s, 1024).context("invalid CNA version bound");
    let end_excluding = wire.less_than.map(bound).transpose()?;
    let end_including = wire.less_than_or_equal.map(bound).transpose()?;
    ensure!(
        end_excluding.is_none() || end_including.is_none(),
        "CNA version range has two upper bounds"
    );
    let mut data = VersionData {
        scheme: wire
            .version_type
            .as_deref()
            .map(|s| clean_text(s, 128).context("invalid CNA version type"))
            .transpose()?,
        status: Some(wire.status.label()),
        default_status,
        ..VersionData::default()
    };
    if end_excluding.is_none() && end_including.is_none() {
        ensure!(wire.changes.is_none(), "CNA status changes require a range");
        data.exact.push(version);
    } else {
        ensure!(data.scheme.is_some(), "CNA range requires a version type");
        // Keep scheme-specific syntax (e.g. 1.*) and source ordering as metadata.
        data.ranges.push(VersionRange {
            start_including: Some(version),
            end_excluding,
            end_including,
            ..VersionRange::default()
        });
        if let Some(changes) = wire.changes {
            ensure!(!changes.is_empty(), "empty CNA range status changes");
            let mut seen = HashSet::new();
            for change in changes {
                let version =
                    clean_text(&change.at, 1024).context("invalid CNA status change version")?;
                ensure!(
                    seen.insert(version.clone()),
                    "duplicate CNA status change version"
                );
                data.events.push(VersionEvent {
                    kind: change.status.label(),
                    version,
                });
            }
        }
    }
    Ok(data)
}

fn map_scores(record: &mut Record, metrics: &[Value], authority: &str, primary: bool) {
    for metric in metrics {
        for (key, version) in [
            ("cvssV4_0", "4.0"),
            ("cvssV3_1", "3.1"),
            ("cvssV3_0", "3.0"),
            ("cvssV2_0", "2.0"),
        ] {
            let Some(data) = metric.get(key) else {
                continue;
            };
            let Some(vector) = data.get("vectorString").and_then(Value::as_str) else {
                continue;
            };
            if data
                .get("version")
                .is_some_and(|v| v.as_str() != Some(version))
            {
                continue;
            }
            let numeric = match data.get("baseScore") {
                None | Some(Value::Null) => None,
                Some(value) => {
                    let Some(base) = value.as_f64() else { continue };
                    Some(base)
                }
            };
            if let Some(cvss) = score(vector, numeric, Some(authority.into()), primary)
                .filter(|cvss| cvss.version == version)
            {
                // CNA is visited first and takes priority over supplementary ADP scores.
                if record.severity.is_none() {
                    record.severity = cvss.severity().or_else(|| {
                        data.get("baseSeverity")
                            .and_then(Value::as_str)
                            .and_then(named_severity)
                    });
                }
                record.cvss.push(cvss);
            }
        }
    }
}

fn excluded_url(entry: &Value) -> Option<&str> {
    let excluded = array(entry.get("tags"))
        .iter()
        .filter_map(Value::as_str)
        .any(|tag| {
            let tag = tag.trim().to_ascii_lowercase().replace(['_', ' '], "-");
            tag.contains("exploit")
                || tag.contains("proof-of-concept")
                || tag
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|part| part == "poc")
                || tag.ends_with("technical-description")
        });
    if excluded {
        entry.get("url")?.as_str()
    } else {
        None
    }
}

fn map_reference(entry: &Value, excluded: &HashSet<&str>) -> Option<Reference> {
    let url = entry.get("url")?.as_str()?;
    if excluded.contains(url) {
        return None;
    }
    let tags: &[Value] = match entry.get("tags") {
        Some(value) => value.as_array()?,
        None => &[],
    };
    if !tags.iter().all(Value::is_string) {
        return None;
    }
    let kind = ["patch", "mitigation", "vendor-advisory"]
        .into_iter()
        .find(|kind| {
            tags.iter()
                .filter_map(Value::as_str)
                .any(|tag| tag.eq_ignore_ascii_case(kind))
        });
    reference(url, kind.unwrap_or("advisory"), kind.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::model::Severity;
    use serde_json::json;

    const ID: &str = "CVE-2099-0002";

    // Synthetic metadata, not a bundled feed or actual CVE record.
    fn fixture() -> Value {
        json!({
            "dataType": "CVE_RECORD", "dataVersion": "5.2.0",
            "cveMetadata": {"cveId": ID, "state": "PUBLISHED", "datePublished": "2099-04-01T00:00:00Z", "dateUpdated": "2099-04-04T00:00:00"},
            "containers": {"cna": {
                "providerMetadata": {"shortName": "example-cna", "orgId": "10000000-0000-4000-8000-000000000000"},
                "title": "Example Widget security update",
                "descriptions": [{"lang":"en", "value":"Unmapped synthetic description"}],
                "affected": [{
                    "vendor": "Example", "product": "Widget",
                    "cpes": ["cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*", "cpe:/a:example:widget", "unmapped CPE"],
                    "defaultStatus": "unknown",
                    "versions": [
                        {"version":"0", "versionType":"custom", "lessThan":"2.*", "status":"affected", "changes":[{"at":"1.2", "status":"unaffected"}]},
                        {"version":"3.1.0", "versionType":"semver", "lessThanOrEqual":"3.1.5", "status":"affected"},
                        {"version":"4.1", "status":"unaffected"}
                    ]
                }],
                "metrics":[
                    {"cvssV3_1":{"version":"3.1", "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", "baseScore":5.4}},
                    {"other":{"type":"unmapped", "content":{}}}
                ],
                "references":[
                    {"url":"https://widget.example.invalid/update", "tags":["patch"]},
                    {"url":"https://www.cve.org/CVERecord?id=CVE-2099-0002"},
                    {"url":"https://widget.example.invalid/unclassified"},
                    {"url":"https://widget.example.invalid/excluded", "tags":["patch"]}
                ]
            }, "adp": [{
                "providerMetadata":{"orgId":"20000000-0000-4000-8000-000000000000"},
                "metrics":[{"cvssV4_0":{"version":"4.0", "vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "baseScore":9.3}}],
                "references":[
                    {"url":"https://widget.example.invalid/excluded", "tags":["exploit"]},
                    {"url":"https://github.com/advisories/GHSA-fake-test-abcd", "tags":["vendor-advisory", "x_PoC"]}
                ]
            }]}
        })
    }

    fn read_fixture(body: &Value, expected: &str) -> Result<Record> {
        parse(&serde_json::to_vec(body).unwrap(), expected)
    }

    #[test]
    fn maps_explicit_cna_products_version_statuses_and_attributed_scores() {
        let record = read_fixture(&fixture(), "cve-2099-0002").unwrap();
        assert_eq!(record.id, ID);
        assert_eq!(record.status, RecordStatus::Active);
        assert_eq!(record.publisher.as_deref(), Some("example-cna"));
        assert_eq!(
            record.title.as_deref(),
            Some("Example Widget security update")
        );
        assert_eq!(record.published, parse_date("2099-04-01T00:00:00Z"));
        assert_eq!(record.modified, parse_date("2099-04-04T00:00:00Z"));
        assert_eq!(record.affected.len(), 9);
        assert!(record.affected.iter().all(|a| !a.service_candidate));
        let named = &record.affected[..3];
        assert!(
            matches!(&named[0].product, Product::Named { vendor: Some(v), product } if v == "Example" && product == "Widget")
        );
        assert!(
            matches!(&record.affected[3].product, Product::Cpe { product: Some(v), .. } if v == "widget")
        );
        assert!(
            matches!(&record.affected[6].product, Product::Cpe { criteria, .. } if criteria == "cpe:/a:example:widget")
        );
        let first = &named[0].versions;
        assert_eq!(first.scheme.as_deref(), Some("custom"));
        assert_eq!(first.default_status.as_deref(), Some("unknown"));
        assert_eq!(first.status.as_deref(), Some("affected"));
        assert_eq!(first.ranges[0].start_including.as_deref(), Some("0"));
        assert_eq!(first.ranges[0].end_excluding.as_deref(), Some("2.*"));
        assert_eq!(first.events[0].version, "1.2");
        assert_eq!(first.events[0].kind, "unaffected");
        assert_eq!(
            named[1].versions.ranges[0].end_including.as_deref(),
            Some("3.1.5")
        );
        assert_eq!(named[2].versions.exact, ["4.1"]);
        assert_eq!(named[2].versions.status.as_deref(), Some("unaffected"));
        assert_eq!(record.severity, Some(Severity::Medium));
        assert_eq!(record.cvss.len(), 2);
        assert_eq!(record.cvss[0].base_score, Some(5.4));
        assert_eq!(record.cvss[0].authority.as_deref(), Some("example-cna"));
        assert!(record.cvss[0].primary);
        assert_eq!(record.cvss[1].base_score, Some(9.3));
        assert_eq!(
            record.cvss[1].authority.as_deref(),
            Some("20000000-0000-4000-8000-000000000000")
        );
        assert!(!record.cvss[1].primary);
        assert_eq!(
            record
                .references
                .iter()
                .map(|r| r.kind.as_str())
                .collect::<Vec<_>>(),
            ["patch", "advisory"]
        );
        assert!(
            !serde_json::to_string(&record)
                .unwrap()
                .contains("Unmapped synthetic description")
        );
    }

    #[test]
    fn keeps_default_status_without_inventing_versions() {
        let mut body = fixture();
        body["containers"]["cna"]["affected"] =
            json!([{"product":"Widget", "defaultStatus":"affected"}]);
        let record = read_fixture(&body, ID).unwrap();
        assert_eq!(
            record.affected[0].versions.default_status.as_deref(),
            Some("affected")
        );
        assert!(record.affected[0].versions.ranges.is_empty());
        assert!(record.affected[0].versions.exact.is_empty());
    }

    #[test]
    fn rejected_records_never_publish_stale_active_metadata() {
        let mut body = fixture();
        body["cveMetadata"]["state"] = json!("REJECTED");
        let record = read_fixture(&body, ID).unwrap();
        assert_eq!(record.status, RecordStatus::Rejected);
        assert_eq!(record.publisher.as_deref(), Some("example-cna"));
        assert!(record.title.is_none());
        assert!(record.affected.is_empty());
        assert!(record.cvss.is_empty());
        assert!(record.references.is_empty());
    }

    #[test]
    fn rejects_wrong_identity_version_state_and_invalid_range_statements() {
        assert!(read_fixture(&fixture(), "CVE-2099-0003").is_err());
        for (field, bad) in [
            ("/dataType", json!("CVE")),
            ("/dataVersion", json!("5.invalid")),
            ("/cveMetadata/cveId", json!("cve-2099-0002")),
            ("/cveMetadata/state", json!("RESERVED")),
            ("/containers/cna/providerMetadata", json!({})),
        ] {
            let mut body = fixture();
            *body.pointer_mut(field).unwrap() = bad;
            assert!(read_fixture(&body, ID).is_err(), "{field}");
        }
        for invalid in [
            json!({"version":"0", "lessThan":"2.0", "status":"affected"}),
            json!({"version":"0", "versionType":"custom", "lessThan":"2.0", "lessThanOrEqual":"2.1", "status":"affected"}),
            json!({"version":"0", "versionType":"custom", "lessThan":null, "status":"affected"}),
            json!({"version":"0", "status":"affected", "changes":[{"at":"1.0", "status":"unaffected"}]}),
            json!({"version":"0", "versionType":"custom", "lessThan":"2.0", "status":"affected", "changes":[{"at":"1.0", "status":"unset"}]}),
        ] {
            let mut body = fixture();
            body["containers"]["cna"]["affected"][0]["versions"] = json!([invalid]);
            assert!(read_fixture(&body, ID).is_err());
        }
    }
}
