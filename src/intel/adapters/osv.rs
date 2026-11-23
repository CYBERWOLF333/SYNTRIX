//! Defensive metadata from an OSV vulnerability-by-ID response.

use super::super::model::*;
use crate::assess::version::VersionRange;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use std::{cmp::Ordering, collections::HashSet};

#[derive(Deserialize)]
struct WireRecord {
    id: String,
    modified: String,
    published: Option<String>,
    withdrawn: Option<String>,
    aliases: Option<Vec<String>>,
    summary: Option<String>,
    affected: Option<Vec<WireAffected>>,
    severity: Option<Value>,
    references: Option<Value>,
}

#[derive(Deserialize)]
struct WireAffected {
    package: Option<Package>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<Range>,
    severity: Option<Value>,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
    purl: Option<Value>,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    scheme: Scheme,
    repo: Option<String>,
    events: Vec<Event>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Scheme {
    Ecosystem,
    Semver,
    Git,
}

impl Scheme {
    fn label(self) -> &'static str {
        match self {
            Self::Ecosystem => "ECOSYSTEM",
            Self::Semver => "SEMVER",
            Self::Git => "GIT",
        }
    }

    // Ecosystem-specific comparators aren't interchangeable, even when two
    // ecosystems happen to use similar-looking version strings.
    fn compare(self, a: &str, b: &str) -> Option<Ordering> {
        match self {
            Self::Semver => Some(Semver::parse(a)?.cmp(&Semver::parse(b)?)),
            Self::Ecosystem if a == b => Some(Ordering::Equal),
            _ => None,
        }
    }
}

// Externally tagged objects require exactly one event key and a string value.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Introduced,
    Fixed,
    LastAffected,
    Limit,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Introduced => "introduced",
            Self::Fixed => "fixed",
            Self::LastAffected => "last_affected",
            Self::Limit => "limit",
        }
    }
}

impl Event {
    fn parts(&self) -> (Kind, &str) {
        match self {
            Self::Introduced(v) => (Kind::Introduced, v),
            Self::Fixed(v) => (Kind::Fixed, v),
            Self::LastAffected(v) => (Kind::LastAffected, v),
            Self::Limit(v) => (Kind::Limit, v),
        }
    }
}

pub(crate) fn parse(body: &[u8], expected_id: &str) -> Result<Record> {
    let wire: WireRecord = serde_json::from_slice(body).context("invalid OSV record JSON")?;
    ensure!(
        valid_id(&wire.id) && wire.id == expected_id,
        "unexpected OSV identifier"
    );
    ensure!(
        !cve_prefix(&wire.id) || normalize_cve(&wire.id).is_some(),
        "invalid OSV CVE identifier"
    );
    let mut record = Record::new(Source::Osv, wire.id);
    record.modified = Some(timestamp(&wire.modified)?);
    record.published = wire.published.as_deref().map(timestamp).transpose()?;
    if let Some(withdrawn) = wire.withdrawn.as_deref() {
        timestamp(withdrawn)?;
        record.status = RecordStatus::Withdrawn;
    }
    record.title = wire.summary.as_deref().and_then(|s| clean_text(s, 512));
    for alias in wire.aliases.unwrap_or_default() {
        let alias = alias.trim();
        if cve_prefix(alias) {
            ensure!(normalize_cve(alias).is_some(), "invalid OSV CVE alias");
        } else {
            ensure!(
                !alias.is_empty()
                    && alias.len() <= 120
                    && alias
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)),
                "invalid OSV alias"
            );
        }
        record.aliases.push(alias.to_owned());
    }
    map_scores(&mut record, array(wire.severity.as_ref()), true);

    for entry in wire.affected.unwrap_or_default() {
        let product = match entry.package {
            Some(package) => Product::Package {
                ecosystem: clean_text(&package.ecosystem, 256)
                    .context("invalid OSV package ecosystem")?,
                name: clean_text(&package.name, 2048).context("invalid OSV package name")?,
                purl: package
                    .purl
                    .as_ref()
                    .and_then(Value::as_str)
                    .and_then(package_url),
            },
            None => Product::Unspecified,
        };
        map_scores(&mut record, array(entry.severity.as_ref()), false);
        let has_exact_row = !entry.versions.is_empty() || entry.ranges.is_empty();
        ensure!(
            record
                .affected
                .len()
                .saturating_add(entry.ranges.len())
                .saturating_add(usize::from(has_exact_row))
                <= 32_768,
            "too many OSV affected version statements"
        );
        if has_exact_row {
            let exact = entry
                .versions
                .iter()
                .map(|version| version_text(version))
                .collect::<Result<_>>()?;
            // Explicit package versions are independent of the range scheme(s).
            record.affected.push(Affected {
                product: product.clone(),
                service_candidate: false,
                versions: VersionData {
                    exact,
                    ..VersionData::default()
                },
            });
        }
        for range in entry.ranges {
            record.affected.push(Affected {
                product: product.clone(),
                service_candidate: false,
                versions: map_range(range)?,
            });
        }
    }

    let refs = array(wire.references.as_ref());
    let excluded: HashSet<_> = refs.iter().filter_map(excluded_url).collect();
    record.references.extend(
        refs.iter()
            .filter_map(|entry| map_reference(entry, &excluded)),
    );
    // Includes canonical CVE aliases in cves and validates the normalized record.
    record.validate(Source::Osv)?;
    Ok(record)
}

fn cve_prefix(value: &str) -> bool {
    value
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("CVE-"))
}

fn timestamp(value: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)
        .context("invalid OSV timestamp")?
        .to_utc())
}

fn array(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn package_url(value: &str) -> Option<String> {
    let purl = clean_text(value, 2048)?;
    let identity = purl.strip_prefix("pkg:")?.split(['?', '#']).next()?;
    let (package_type, name) = identity.split_once('/')?;
    (!package_type.is_empty()
        && !name.is_empty()
        && !name.contains('@')
        && !purl.chars().any(char::is_whitespace))
    .then_some(purl)
}

fn version_text(value: &str) -> Result<String> {
    clean_text(value, 1024)
        .filter(|clean| clean == value)
        .context("invalid OSV version text")
}

fn map_range(range: Range) -> Result<VersionData> {
    let Range {
        scheme,
        repo,
        events,
    } = range;
    let repository = repo.as_deref().and_then(repository_url);
    ensure!(
        scheme != Scheme::Git || repository.is_some(),
        "invalid or missing OSV GIT repository"
    );
    ensure!(
        events.iter().any(|e| matches!(e, Event::Introduced(_))),
        "missing OSV introduced event"
    );
    ensure!(
        !(events.iter().any(|e| matches!(e, Event::Fixed(_)))
            && events.iter().any(|e| matches!(e, Event::LastAffected(_)))),
        "OSV range mixes fixed and last_affected events"
    );

    let mut versions = VersionData {
        scheme: Some(scheme.label().into()),
        repository,
        ..VersionData::default()
    };
    for event in &events {
        let (kind, value) = event.parts();
        let version = version_text(value)?;
        if !matches!((kind, value), (Kind::Introduced, "0") | (Kind::Limit, "*")) {
            match scheme {
                Scheme::Git => ensure!(
                    matches!(value.len(), 40 | 64)
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "invalid OSV commit hash"
                ),
                Scheme::Semver => {
                    ensure!(Semver::parse(value).is_some(), "invalid OSV SemVer event")
                }
                Scheme::Ecosystem => {}
            }
        }
        versions.events.push(VersionEvent {
            kind: kind.label().into(),
            version,
        });
    }
    // Git reachability cannot be inferred from the order of commits in the JSON.
    if scheme != Scheme::Git {
        versions.ranges = linear_ranges(scheme, &events)?;
    }
    Ok(versions)
}

fn repository_url(value: &str) -> Option<String> {
    let repo = clean_text(value, 2048)?;
    let url = Url::parse(&repo).ok()?;
    let host = url.host_str()?;
    if url.query().is_some()
        || url.fragment().is_some()
        || url.path().trim_matches('/').is_empty()
        || url.password().is_some()
        || repo.chars().any(char::is_whitespace)
    {
        return None;
    }
    // This is a repository identifier only; never resolve or access it.
    match url.scheme() {
        "http" | "https" => reference(&repo, "repository", true).map(|r| r.url),
        "git" | "ssh"
            if url.username().is_empty() || url.scheme() == "ssh" && url.username() == "git" =>
        {
            reference(&format!("https://{host}{}", url.path()), "repository", true)?;
            Some(repo)
        }
        _ => None,
    }
}

fn linear_ranges(scheme: Scheme, events: &[Event]) -> Result<Vec<VersionRange>> {
    let (mut transitions, limits): (Vec<_>, Vec<_>) = events
        .iter()
        .map(Event::parts)
        .partition(|(kind, _)| *kind != Kind::Limit);
    if scheme == Scheme::Semver {
        // OSV doesn't require event order. "0" sorts before real releases.
        // At equal precedence, close an exclusive interval before opening the
        // next; close an inclusive interval after its first affected version.
        transitions.sort_by_cached_key(|&(kind, version)| {
            (
                Semver::parse(version),
                match kind {
                    Kind::Fixed => 0,
                    Kind::Introduced => 1,
                    _ => 2,
                },
            )
        });
    } else {
        let introductions = transitions
            .iter()
            .filter(|(kind, _)| *kind == Kind::Introduced)
            .count();
        ensure!(
            transitions.len() - introductions <= introductions,
            "too many OSV closing events"
        );
    }

    let mut open = None;
    let mut intervals = Vec::new();
    for (kind, version) in transitions {
        if kind == Kind::Introduced {
            if open.replace(version).is_some() {
                ensure!(
                    scheme == Scheme::Ecosystem,
                    "OSV range has overlapping introductions"
                );
                return Ok(vec![]); // Can't resolve an opaque ordering; retain the events.
            }
        } else {
            let Some(start) = open.take() else {
                ensure!(
                    scheme == Scheme::Ecosystem,
                    "OSV range closes before its introduction"
                );
                return Ok(vec![]);
            };
            let inclusive = kind == Kind::LastAffected;
            ensure!(
                nonempty(scheme, start, version, inclusive),
                "invalid OSV interval bounds"
            );
            intervals.push((start, Some((version, inclusive))));
        }
    }
    if let Some(start) = open {
        intervals.push((start, None));
    }

    // Limits constrain the entire range (OR over limits); they are not paired
    // transitions. For a total order that means the greatest limit wins.
    let mut cap = None;
    if !limits.iter().any(|(_, value)| *value == "*") {
        for (_, value) in limits {
            if let Some(previous) = cap {
                match scheme.compare(value, previous) {
                    Some(Ordering::Greater) => {}
                    Some(_) => continue,
                    None => return Ok(vec![]),
                }
            }
            cap = Some(value);
        }
    }

    let mut ranges = Vec::new();
    for (start, mut end) in intervals {
        if let Some(cap) = cap {
            if !nonempty(scheme, start, cap, false) {
                continue;
            }
            if let Some((upper, _)) = end {
                match scheme.compare(upper, cap) {
                    Some(Ordering::Less) => {}
                    Some(_) => end = Some((cap, false)),
                    None => return Ok(vec![]), // No ecosystem-specific ordering to choose the bound.
                }
            } else {
                end = Some((cap, false));
            }
        }
        let mut range = VersionRange {
            start_including: (start != "0").then(|| start.into()),
            ..VersionRange::default()
        };
        match end {
            Some((upper, true)) => range.end_including = Some(upper.into()),
            Some((upper, false)) => range.end_excluding = Some(upper.into()),
            None => {}
        }
        ranges.push(range);
    }
    Ok(ranges)
}

fn nonempty(scheme: Scheme, start: &str, end: &str, inclusive: bool) -> bool {
    start == "0"
        || match scheme.compare(start, end) {
            Some(Ordering::Greater) => false,
            Some(Ordering::Equal) => inclusive,
            _ => true,
        }
}

/// SemVer precedence for advisory event endpoints only. Build identifiers are
/// validated but do not participate in ordering. Compare numbers without casts.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Semver<'a> {
    core: [&'a str; 3],
    pre: Option<&'a str>,
}

impl<'a> Semver<'a> {
    fn parse(version: &'a str) -> Option<Self> {
        let (body, build) = version
            .split_once('+')
            .map_or((version, None), |(a, b)| (a, Some(b)));
        let (body, pre) = body
            .split_once('-')
            .map_or((body, None), |(a, b)| (a, Some(b)));
        if build.is_some_and(|s| !identifiers(s, false))
            || pre.is_some_and(|s| !identifiers(s, true))
        {
            return None;
        }
        let mut core = body.split('.');
        let parts = [core.next()?, core.next()?, core.next()?];
        (core.next().is_none() && parts.into_iter().all(|s| digits(s) && no_leading_zero(s)))
            .then_some(Self { core: parts, pre })
    }
}

impl Ord for Semver<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        for (a, b) in self.core.into_iter().zip(other.core) {
            let ordering = compare_numeric(a, b);
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        match (self.pre, other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => a
                .split('.')
                .map(Prerelease)
                .cmp(b.split('.').map(Prerelease)),
        }
    }
}

impl PartialOrd for Semver<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(PartialEq, Eq)]
struct Prerelease<'a>(&'a str);

impl Ord for Prerelease<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        match (digits(self.0), digits(other.0)) {
            (true, true) => compare_numeric(self.0, other.0),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => self.0.cmp(other.0),
        }
    }
}

impl PartialOrd for Prerelease<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_numeric(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn no_leading_zero(s: &str) -> bool {
    s.len() == 1 || !s.starts_with('0')
}

fn identifiers(value: &str, prerelease: bool) -> bool {
    value.split('.').all(|s| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && (!prerelease || !digits(s) || no_leading_zero(s))
    })
}

fn map_scores(record: &mut Record, metrics: &[Value], primary: bool) {
    for metric in metrics {
        let (Some(kind), Some(vector)) = (
            metric.get("type").and_then(Value::as_str),
            metric.get("score").and_then(Value::as_str),
        ) else {
            continue;
        };
        if kind == "Ubuntu" {
            if primary && record.severity.is_none() {
                record.severity = named_severity(vector);
            }
            continue;
        }
        let expected = match kind {
            "CVSS_V2" => &["2.0"][..],
            "CVSS_V3" => &["3.0", "3.1"],
            "CVSS_V4" => &["4.0"],
            _ => continue,
        };
        // The OSV vector is not a numeric base score. Do not invent one.
        let numeric = metric
            .get("base_score")
            .or_else(|| metric.get("baseScore"))
            .and_then(Value::as_f64);
        let authority = metric
            .get("source")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 128));
        if let Some(cvss) = score(vector, numeric, authority, primary)
            .filter(|cvss| expected.contains(&cvss.version.as_str()))
        {
            if primary && record.severity.is_none() {
                record.severity = cvss.severity();
            }
            record.cvss.push(cvss);
        }
    }
}

fn excluded_url(entry: &Value) -> Option<&str> {
    let kind = entry
        .get("type")?
        .as_str()?
        .trim()
        .to_ascii_uppercase()
        .replace(['_', ' '], "-");
    let excluded = matches!(kind.as_str(), "EVIDENCE" | "DETECTION" | "INTRODUCED")
        || kind.contains("EXPLOIT")
        || kind.contains("PROOF-OF-CONCEPT")
        || kind
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part == "POC");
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
    let kind = entry.get("type")?.as_str()?;
    let tag = ["ADVISORY", "FIX", "PACKAGE"]
        .into_iter()
        .find(|tag| kind.eq_ignore_ascii_case(tag));
    reference(url, tag.unwrap_or("ADVISORY"), tag.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "OSV-2099-1";

    // Synthetic API response metadata, not a bundled feed or real advisory.
    fn fixture() -> Value {
        json!({
            "schema_version":"1.7.5", "id":ID,
            "modified":"2099-05-03T23:00:00Z", "published":"2099-05-02T10:00:00Z",
            "aliases":["cve-2099-0030", "DEMO-2099-1"],
            "summary":"Example library security release",
            "details":"Unmapped synthetic details",
            "severity":[
                {"type":"CVSS_V3", "score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "source":"CNA"},
                {"type":"UNMAPPED", "score":"unsupported"}
            ],
            "affected":[{
                "package":{"ecosystem":"crates.io", "name":"example-widget", "purl":"pkg:cargo/example-widget"},
                "versions":["1.0.1"],
                "ranges":[
                    {"type":"SEMVER", "events":[{"introduced":"0"}, {"fixed":"1.0.2"}]},
                    {"type":"SEMVER", "events":[{"introduced":"2.0.0-rc.2"}, {"last_affected":"2.0.0-rc.10"}]},
                    {"type":"ECOSYSTEM", "events":[{"introduced":"2:0.9-2"}, {"limit":"2:1.0-1"}]}
                ]
            }],
            "references":[
                {"type":"FIX", "url":"https://widget.example.invalid/update"},
                {"type":"PACKAGE", "url":"https://widget.example.invalid/package"},
                {"type":"WEB", "url":"https://osv.dev/vulnerability/OSV-2099-1"},
                {"type":"WEB", "url":"https://widget.example.invalid/unknown"},
                {"type":"ADVISORY", "url":"https://osv.dev/vulnerability/OSV-2099-2"},
                {"type":"EVIDENCE", "url":"https://osv.dev/vulnerability/OSV-2099-2"},
                {"type":"EXPLOIT", "url":"https://www.cve.org/CVERecord?id=CVE-2099-0030"}
            ]
        })
    }

    fn read_fixture(body: &Value, expected: &str) -> Result<Record> {
        parse(&serde_json::to_vec(body).unwrap(), expected)
    }

    #[test]
    fn maps_packages_aliases_and_interval_edges_without_guessing_a_score() {
        let record = read_fixture(&fixture(), ID).unwrap();
        assert_eq!(record.id, ID);
        assert_eq!(record.status, RecordStatus::Active);
        assert_eq!(record.published, parse_date("2099-05-02T10:00:00Z"));
        assert_eq!(record.modified, parse_date("2099-05-03T23:00:00Z"));
        assert_eq!(record.cves, ["CVE-2099-0030"]);
        assert_eq!(record.aliases, ["DEMO-2099-1", "cve-2099-0030"]);
        assert_eq!(record.cvss.len(), 1);
        assert_eq!(record.cvss[0].base_score, None);
        assert_eq!(record.cvss[0].authority.as_deref(), Some("CNA"));
        assert!(record.cvss[0].primary);
        assert!(record.severity.is_none());
        assert_eq!(record.affected.len(), 4);
        assert!(record.affected.iter().all(|a| !a.service_candidate));
        assert!(
            matches!(&record.affected[0].product, Product::Package { ecosystem, name, purl: Some(purl) }
            if ecosystem == "crates.io" && name == "example-widget" && purl == "pkg:cargo/example-widget")
        );
        assert_eq!(record.affected[0].versions.exact, ["1.0.1"]);
        let first = &record.affected[1].versions;
        assert_eq!(first.scheme.as_deref(), Some("SEMVER"));
        assert!(first.ranges[0].start_including.is_none());
        assert_eq!(first.ranges[0].end_excluding.as_deref(), Some("1.0.2"));
        assert_eq!(first.events[0].version, "0");
        assert_eq!(first.events[1].kind, "fixed");
        let inclusive = &record.affected[2].versions.ranges[0];
        assert_eq!(inclusive.start_including.as_deref(), Some("2.0.0-rc.2"));
        assert_eq!(inclusive.end_including.as_deref(), Some("2.0.0-rc.10"));
        let ecosystem = &record.affected[3].versions;
        assert_eq!(ecosystem.scheme.as_deref(), Some("ECOSYSTEM"));
        assert_eq!(
            ecosystem.ranges[0].start_including.as_deref(),
            Some("2:0.9-2")
        );
        assert_eq!(
            ecosystem.ranges[0].end_excluding.as_deref(),
            Some("2:1.0-1")
        );
        assert_eq!(
            record
                .references
                .iter()
                .map(|r| r.kind.as_str())
                .collect::<Vec<_>>(),
            ["ADVISORY", "PACKAGE", "FIX"]
        );
        let output = serde_json::to_string(&record).unwrap();
        assert!(output.contains("\"base_score\":null"));
        assert!(!output.contains("Unmapped synthetic details"));
    }

    #[test]
    fn withdrawal_and_git_without_a_package_do_not_imply_package_versions() {
        let mut body = fixture();
        body["withdrawn"] = json!("2099-05-03T20:00:00Z");
        body["affected"] = json!([{"ranges":[{"type":"GIT", "repo":"https://git.example.invalid/widget", "events":[
            {"fixed":"0123456789abcdef0123456789abcdef01234567"}, {"introduced":"0"},
            {"fixed":"123456789abcdef0123456789abcdef012345678"}
        ]}]}]);
        let record = read_fixture(&body, ID).unwrap();
        assert_eq!(record.status, RecordStatus::Withdrawn);
        let [git] = record.affected.as_slice() else {
            panic!("expected one affected range")
        };
        assert!(matches!(git.product, Product::Unspecified));
        assert_eq!(git.versions.scheme.as_deref(), Some("GIT"));
        assert_eq!(
            git.versions.repository.as_deref(),
            Some("https://git.example.invalid/widget")
        );
        assert!(
            git.versions.exact.is_empty()
                && git.versions.ranges.is_empty()
                && git.versions.fixed.is_none()
        );
        assert_eq!(git.versions.events.len(), 3);
        assert_eq!(git.versions.events[0].kind, "fixed");
        assert!(!git.service_candidate);
    }

    #[test]
    fn semver_orders_events_and_intersects_with_global_exclusive_limits() {
        let mut body = fixture();
        body["affected"][0]["ranges"] = json!([{"type":"SEMVER", "events":[
            {"fixed":"2.0.10+build"}, {"limit":"2.0.5"}, {"introduced":"2.0.2"}, {"limit":"2.0.9"}
        ]}]);
        let record = read_fixture(&body, ID).unwrap();
        let versions = &record.affected[1].versions;
        assert_eq!(versions.ranges[0].start_including.as_deref(), Some("2.0.2"));
        assert_eq!(versions.ranges[0].end_excluding.as_deref(), Some("2.0.9"));
        assert_eq!(versions.events[0].version, "2.0.10+build");
    }

    #[test]
    fn preserves_opaque_ecosystem_events_when_order_cannot_be_inferred() {
        let mut body = fixture();
        body["affected"][0]["ranges"] = json!([{"type":"ECOSYSTEM", "events":[
            {"introduced":"0"}, {"fixed":"2:1.0-1"}, {"limit":"2:0.9-2"}
        ]}]);
        let record = read_fixture(&body, ID).unwrap();
        let versions = &record.affected[1].versions;
        assert!(versions.ranges.is_empty());
        assert_eq!(versions.events.len(), 3);
    }

    #[test]
    fn rejects_malformed_identity_timestamp_package_and_range_metadata() {
        assert!(read_fixture(&fixture(), "osv-2099-1").is_err());
        for (field, value) in [
            ("/aliases", json!(["CVE-2099-0000"])),
            ("/modified", json!("2099-05-02")),
            ("/affected/0/package/name", json!("")),
        ] {
            let mut body = fixture();
            *body.pointer_mut(field).unwrap() = value;
            assert!(read_fixture(&body, ID).is_err(), "{field}");
        }
        for invalid in [
            json!({"type":"UNKNOWN", "events":[{"introduced":"0"}]}),
            json!({"type":"ECOSYSTEM", "events":[{"fixed":"a"}]}),
            json!({"type":"ECOSYSTEM", "events":[{"introduced":"0", "fixed":"a"}]}),
            json!({"type":"SEMVER", "events":[{"introduced":"0"}, {"fixed":"1.2"}]}),
            json!({"type":"SEMVER", "events":[{"introduced":"2.0.0"}, {"fixed":"1.0.0"}]}),
            json!({"type":"SEMVER", "events":[{"introduced":"0"}, {"fixed":"1.0.0"}, {"last_affected":"0.9.0"}]}),
            json!({"type":"GIT", "events":[{"introduced":"0"}]}),
            json!({"type":"GIT", "repo":"https://git.example.invalid/widget", "events":[{"introduced":"0"},{"fixed":"abcdef"}]}),
        ] {
            let mut body = fixture();
            body["affected"][0]["ranges"] = json!([invalid]);
            assert!(read_fixture(&body, ID).is_err());
        }
    }
}
