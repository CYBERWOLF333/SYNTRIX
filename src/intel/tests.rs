//! Mocked provider responses exercise the real refresh state machine and SQLite.
//! IDs and metadata in these fixtures are test-only, not a bundled feed.

use super::http::{Fetch, Response};
use super::model::{Product, RecordStatus, Source};
use super::store::{RequestCache, Store};
use super::update::{Outcome, Plan, refresh};
use anyhow::{Result, bail};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{StatusCode, Url};
use serde_json::{Value, json};
use std::collections::VecDeque;

const FIRST: &str = "CVE-2099-5010";
const SECOND: &str = "CVE-2099-5011";

#[derive(Default)]
struct Mock {
    replies: VecDeque<Result<Response>>,
    requests: Vec<(Source, Url, Option<RequestCache>)>,
}

impl Mock {
    fn with(replies: impl IntoIterator<Item = Response>) -> Self {
        Self {
            replies: replies.into_iter().map(Ok).collect(),
            requests: vec![],
        }
    }
}

impl Fetch for Mock {
    async fn get(
        &mut self,
        source: Source,
        url: &Url,
        cached: Option<&RequestCache>,
    ) -> Result<Response> {
        self.requests.push((source, url.clone(), cached.cloned()));
        self.replies
            .pop_front()
            .unwrap_or_else(|| bail!("unexpected mock request"))
    }
}

fn response(body: Value) -> Response {
    Response {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn empty(status: StatusCode) -> Response {
    Response {
        status,
        headers: HeaderMap::new(),
        body: vec![],
    }
}

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-23T12:00:00Z")
        .unwrap()
        .to_utc()
}

fn new_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_writer(&dir.path().join("intel.sqlite3")).unwrap();
    (dir, store)
}

fn plan(sources: Vec<Source>) -> Plan {
    Plan {
        sources,
        id: None,
        since: None,
        window_days: 30,
        force: false,
        enrich_limit: 16,
    }
    .validate(now())
    .unwrap()
}

fn cve_row(id: &str, logic: &str) -> Value {
    json!({"cve": {
        "id":id,"sourceIdentifier":"test.invalid","published":"2026-11-22T12:15:00.000",
        "lastModified":"2026-11-22T13:00:00.000","vulnStatus":"Analyzed",
        "descriptions":[{"lang":"en","value":"Test-only record"}],"references":[],
        "metrics":{"cvssMetricV31":[{"source":"test.invalid","type":"Primary","cvssData":{
            "version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H","baseScore":7.5,"baseSeverity":"HIGH"}}]},
        "configurations":[{"nodes":[{"operator":logic,"negate":false,"cpeMatch":[{
            "vulnerable":true,"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            "matchCriteriaId":"84470df9-f3c3-46e2-a290-9dc073c6a95c", "versionStartIncluding":"2.4.8","versionEndExcluding":"2.4.10"
        }]}]}]
    }})
}

fn nvd_page(start: usize, total: usize, rows: Vec<Value>) -> Response {
    response(
        json!({"startIndex":start,"totalResults":total,"resultsPerPage":rows.len(),"format":"NVD_CVE","version":"2.0","timestamp":"2026-11-23T12:00:00.000","vulnerabilities":rows}),
    )
}

fn kev_catalog(ids: &[&str], released: &str) -> Response {
    let entries=ids.iter().map(|id|json!({"cveID":id,"vendorProject":"Apache","product":"HTTP Server",
        "vulnerabilityName":"Test-only advisory","dateAdded":"2026-11-22","dueDate":"2026-12-22","shortDescription":"Test only",
        "requiredAction":"Apply vendor updates.","knownRansomwareCampaignUse":"Unknown","notes":""})).collect::<Vec<_>>();
    let mut reply = response(
        json!({"title":"Test-only KEV catalog","catalogVersion":"2026.11.22","dateReleased":released,"count":ids.len(),"vulnerabilities":entries}),
    );
    reply
        .headers
        .insert("etag", HeaderValue::from_static("\"kev-test\""));
    reply
}

fn query(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn nvd_walks_pages_then_uses_freshness_and_saved_watermark() {
    let (_dir, mut store) = new_store();
    let p = plan(vec![Source::Nvd]);
    let mut mock = Mock::with([
        nvd_page(0, 2, vec![cve_row(FIRST, "OR")]),
        nvd_page(1, 2, vec![cve_row(SECOND, "OR")]),
    ]);
    let states = refresh(&mut store, &mut mock, &p, now()).await.unwrap();
    assert_eq!(
        states[0].outcome,
        Outcome::Updated,
        "{:?}",
        states[0].detail
    );
    assert_eq!(states[0].records_written, 2);
    assert_eq!(
        query(&mock.requests[0].1, "startIndex").as_deref(),
        Some("0")
    );
    assert_eq!(
        query(&mock.requests[1].1, "startIndex").as_deref(),
        Some("1")
    );
    let checkpoint = store.status(Source::Nvd).unwrap().checkpoint.unwrap();
    assert_eq!(checkpoint, now() - TimeDelta::minutes(5));
    let mut offline = Mock::default();
    let states = refresh(&mut store, &mut offline, &p, now() + TimeDelta::hours(1))
        .await
        .unwrap();
    assert_eq!(states[0].outcome, Outcome::Cached);
    assert!(offline.requests.is_empty());
    let mut next = Mock::with([nvd_page(0, 0, vec![])]);
    let states = refresh(&mut store, &mut next, &p, now() + TimeDelta::hours(7))
        .await
        .unwrap();
    assert_eq!(
        states[0].outcome,
        Outcome::Updated,
        "{:?}",
        states[0].detail
    );
    let from =
        super::model::parse_date(&query(&next.requests[0].1, "lastModStartDate").unwrap()).unwrap();
    assert_eq!(from, checkpoint - TimeDelta::minutes(1));
    assert_eq!(store.lookup("Apache:Http_Server", 10, 0).unwrap().len(), 2);
}

#[tokio::test]
async fn malformed_page_retains_old_cursor_and_other_sources_continue() {
    let (_dir, mut store) = new_store();
    let mut seed = Mock::with([nvd_page(0, 1, vec![cve_row(FIRST, "OR")])]);
    refresh(&mut store, &mut seed, &plan(vec![Source::Nvd]), now())
        .await
        .unwrap();
    let checkpoint = store.status(Source::Nvd).unwrap().checkpoint;
    let mut p = plan(vec![Source::Nvd, Source::Kev]);
    p.force = true;
    let mut mock = Mock::with([
        nvd_page(0, 2, vec![cve_row(FIRST, "OR")]),
        nvd_page(0, 2, vec![cve_row(SECOND, "OR")]),
        kev_catalog(&[FIRST], "2026-11-22T00:00:00Z"),
    ]);
    let states = refresh(&mut store, &mut mock, &p, now() + TimeDelta::hours(1))
        .await
        .unwrap();
    assert_eq!(states[0].outcome, Outcome::Failed);
    assert_eq!(
        states[1].outcome,
        Outcome::Updated,
        "{:?}",
        states[1].detail
    );
    assert_eq!(store.status(Source::Nvd).unwrap().checkpoint, checkpoint);
    assert_eq!(store.search(FIRST).unwrap().len(), 2);
    assert!(store.search(SECOND).unwrap().is_empty());
    assert_eq!(store.known_exploited(FIRST).unwrap(), Some(true));
    assert_eq!(store.known_exploited(SECOND).unwrap(), Some(false));
}

#[tokio::test]
async fn kev_snapshot_is_conditional_and_never_replaced_by_malformed_json() {
    let (_dir, mut store) = new_store();
    assert_eq!(store.known_exploited(FIRST).unwrap(), None);
    let mut p = plan(vec![Source::Kev]);
    let mut initial = Mock::with([kev_catalog(&[FIRST], "2026-11-22T00:00:00Z")]);
    let states = refresh(&mut store, &mut initial, &p, now()).await.unwrap();
    assert_eq!(
        states[0].outcome,
        Outcome::Updated,
        "{:?}",
        states[0].detail
    );
    let mut no_net = Mock::default();
    assert_eq!(
        refresh(&mut store, &mut no_net, &p, now() + TimeDelta::hours(1))
            .await
            .unwrap()[0]
            .outcome,
        Outcome::Cached
    );
    assert!(no_net.requests.is_empty());
    p.force = true;
    let mut same = Mock::with([empty(StatusCode::NOT_MODIFIED)]);
    assert_eq!(
        refresh(&mut store, &mut same, &p, now() + TimeDelta::hours(2))
            .await
            .unwrap()[0]
            .outcome,
        Outcome::Updated
    );
    assert_eq!(
        same.requests[0].2.as_ref().unwrap().etag.as_deref(),
        Some("\"kev-test\"")
    );
    let mut bad = Mock::with([response(
        json!({"catalogVersion":"invalid","vulnerabilities":[]}),
    )]);
    assert_eq!(
        refresh(&mut store, &mut bad, &p, now() + TimeDelta::hours(3))
            .await
            .unwrap()[0]
            .outcome,
        Outcome::Failed
    );
    assert_eq!(store.known_exploited(FIRST).unwrap(), Some(true));
    let mut replacement = Mock::with([kev_catalog(&[SECOND], "2026-11-23T00:00:00Z")]);
    assert_eq!(
        refresh(
            &mut store,
            &mut replacement,
            &p,
            now() + TimeDelta::hours(4)
        )
        .await
        .unwrap()[0]
            .outcome,
        Outcome::Updated
    );
    assert_eq!(store.known_exploited(FIRST).unwrap(), Some(false));
    assert_eq!(store.known_exploited(SECOND).unwrap(), Some(true));
    assert!(store.search(FIRST).unwrap().is_empty());
    let mut older = Mock::with([kev_catalog(&[FIRST], "2026-11-22T00:00:00Z")]);
    assert_eq!(
        refresh(&mut store, &mut older, &p, now() + TimeDelta::hours(5))
            .await
            .unwrap()[0]
            .outcome,
        Outcome::Failed
    );
    assert_eq!(store.known_exploited(SECOND).unwrap(), Some(true));
}

fn ghsa(id: &str, cve: &str) -> Value {
    json!({"ghsa_id":id,"cve_id":cve,"type":"reviewed","html_url":format!("https://github.com/advisories/{id}"),
        "summary":"Test-only advisory","severity":"medium","published_at":"2026-11-21T00:00:00Z","updated_at":"2026-11-22T00:00:00Z", "withdrawn_at":null,
        "identifiers":[{"type":"CVE","value":cve},{"type":"GHSA","value":id}],"references":[],
        "vulnerabilities":[{"package":{"ecosystem":"pip","name":"test-project"},"vulnerable_version_range":">= 1.0.0, < 1.2.0","first_patched_version":"1.2.0"}],
        "cvss_severities":{"cvss_v3":{"vector_string":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H","score":7.5}}})
}

#[tokio::test]
async fn github_follows_only_same_filter_pagination() {
    let (_dir, mut store) = new_store();
    let p = plan(vec![Source::Github]);
    let mut first = response(json!([ghsa("GHSA-2222-3333-4444", FIRST)]));
    first.headers.insert(
        "link",
        HeaderValue::from_static(
            "<https://api.github.com/advisories?after=test-cursor>; rel=\"next\"",
        ),
    );
    let mut mock = Mock::with([
        first,
        response(json!([ghsa("GHSA-2222-3333-5555", SECOND)])),
    ]);
    let stats = refresh(&mut store, &mut mock, &p, now()).await.unwrap();
    assert_eq!(stats[0].outcome, Outcome::Updated, "{:?}", stats[0].detail);
    assert_eq!(
        query(&mock.requests[1].1, "modified"),
        query(&mock.requests[0].1, "modified")
    );
    assert_eq!(
        query(&mock.requests[1].1, "after").as_deref(),
        Some("test-cursor")
    );
    assert_eq!(store.lookup("pip:test-project", 10, 0).unwrap().len(), 2);
    let mut foreign = response(json!([ghsa("GHSA-2222-3333-6666", SECOND)]));
    foreign.headers.insert(
        "link",
        HeaderValue::from_static("<https://other.invalid/advisories?after=test>; rel=\"next\""),
    );
    let mut mock = Mock::with([foreign]);
    assert_eq!(
        refresh(&mut store, &mut mock, &p, now() + TimeDelta::hours(7))
            .await
            .unwrap()[0]
            .outcome,
        Outcome::Failed
    );
    assert_eq!(mock.requests.len(), 1);
}

#[tokio::test]
async fn keyed_apis_cache_missing_records_without_fabricating_data() {
    let (_dir, mut store) = new_store();
    let mut p = plan(vec![Source::Cve, Source::Osv]);
    p.id = Some(FIRST.into());
    let published = response(
        json!({"dataType":"CVE_RECORD","dataVersion":"5.2","cveMetadata":{"cveId":FIRST,"state":"PUBLISHED", "datePublished":"2026-11-22T00:00:00Z", "dateUpdated":"2026-11-22T12:00:00Z"},
        "containers":{"cna":{"title":"Test-only CVE record","providerMetadata":{"shortName":"test"},"descriptions":[{"lang":"en","value":"fixture"}],"affected":[{"vendor":"test","product":"example","versions":[{"version":"1.0.0","lessThan":"1.2.0","status":"affected","versionType":"semver"}]}],"references":[]}}}),
    );
    let mut mock = Mock::with([published, empty(StatusCode::NOT_FOUND)]);
    let stats = refresh(&mut store, &mut mock, &p, now()).await.unwrap();
    assert!(
        stats.iter().all(|s| s.outcome == Outcome::Updated),
        "{stats:?}"
    );
    assert_eq!(stats[1].misses, 1);
    assert_eq!(store.search(FIRST).unwrap().len(), 1);
    assert_eq!(store.search(FIRST).unwrap()[0].status, RecordStatus::Active);
    let mut offline = Mock::default();
    assert!(
        refresh(&mut store, &mut offline, &p, now() + TimeDelta::hours(1))
            .await
            .unwrap()
            .iter()
            .all(|s| s.outcome == Outcome::Cached)
    );
    assert!(offline.requests.is_empty());
    let mut only_osv = plan(vec![Source::Osv]);
    only_osv.id = Some(FIRST.into());
    let osv = response(
        json!({"id":FIRST,"modified":"2026-11-22T00:00:00Z","summary":"Test-only OSV record",
        "aliases":["GHSA-2222-3333-4444"],"affected":[{"package":{"ecosystem":"PyPI","name":"test-project","purl":"pkg:pypi/test-project"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}),
    );
    let stats = refresh(
        &mut store,
        &mut Mock::with([osv]),
        &only_osv,
        now() + TimeDelta::hours(25),
    )
    .await
    .unwrap();
    assert_eq!(stats[0].outcome, Outcome::Updated, "{:?}", stats[0].detail);
    let records = store.lookup("pypi:test-project", 10, 0).unwrap();
    assert_eq!(records.len(), 1);
    assert!(
        matches!(&records[0].affected[0].product,Product::Package {ecosystem,..} if ecosystem=="PyPI")
    );
}

#[tokio::test]
async fn cache_assessment_uses_ranges_and_kev_without_promoting_suspected_findings() {
    use crate::assess::model::{FindingStatus, Severity};
    use crate::model::{
        Certainty, HostResult, HttpFingerprint, PortResult, PortState, ScanReport,
        ServiceFingerprint, ServiceProtocol, Transport,
    };
    use std::collections::BTreeMap;
    let (_dir, mut store) = new_store();
    let p = plan(vec![Source::Nvd, Source::Kev]);
    let mut mock = Mock::with([
        nvd_page(0, 2, vec![cve_row(FIRST, "OR"), cve_row(SECOND, "AND")]),
        kev_catalog(&[FIRST], "2026-11-22T00:00:00Z"),
    ]);
    let stats = refresh(&mut store, &mut mock, &p, now()).await.unwrap();
    assert!(
        stats.iter().all(|s| s.outcome == Outcome::Updated),
        "{stats:?}"
    );
    let mut report = ScanReport::new(
        "fixture".into(),
        "safe".into(),
        crate::scope::Scope::implicit_loopback().summary(),
        vec![],
    );
    let mut host = HostResult::new("127.0.0.1".parse().unwrap(), vec![]);
    for (port, version) in [(8000, "2.4.9"), (8001, "2.4.10"), (8002, "2.4")] {
        let mut fingerprint =
            ServiceFingerprint::observed(ServiceProtocol::Http, 100, "test response");
        fingerprint.http = Some(HttpFingerprint {
            version: "HTTP/1.1".into(),
            status_code: 200,
            headers: BTreeMap::from([("server".into(), vec![format!("Apache/{version}")])]),
        });
        host.ports.push(PortResult {
            port,
            transport: Transport::Tcp,
            state: PortState::Open,
            reason: "test".into(),
            certainty: Certainty::Confirmed,
            rtt_ms: None,
            attempts: 1,
            response_preview: None,
            service: Some(Box::new(fingerprint)),
        });
    }
    report.hosts.push(host);
    // Isolate cache correlation from the curated bundled catalog.
    let cache_only = crate::assess::catalog::Catalog::from_json(
        br#"{"schema_version":1,"id":"empty","revision":"1","advisories":[]}"#,
    )
    .unwrap();
    let findings = crate::assess::evaluate_with_intelligence(&report, &cache_only, &store).unwrap();
    assert_eq!(findings.coverage.confirmed, 0);
    let matched = findings
        .findings
        .iter()
        .filter(|f| f.status == FindingStatus::Probable)
        .collect::<Vec<_>>();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].id, FIRST);
    assert_eq!(matched[0].endpoint.port, 8000);
    assert_eq!(matched[0].severity, Severity::High);
    let why = matched[0].explanation.as_deref().unwrap();
    assert!(
        why.contains("Cached NVD record") && why.contains("2.4.9"),
        "{why}"
    );
    assert_eq!(
        matched[0].intelligence.as_ref().unwrap().in_cached_kev,
        Some(true)
    );

    let mut rejected_plan = plan(vec![Source::Cve]);
    rejected_plan.id = Some(FIRST.into());
    let rejection = response(
        json!({"dataType":"CVE_RECORD","dataVersion":"5.2","cveMetadata":{"cveId":FIRST,"state":"REJECTED","dateUpdated":"2026-11-23T13:00:00Z"},
        "containers":{"cna":{"providerMetadata":{"shortName":"test"},"rejectedReasons":[{"lang":"en","value":"Fixture only"}]}}}),
    );
    let states = refresh(
        &mut store,
        &mut Mock::with([rejection]),
        &rejected_plan,
        now() + TimeDelta::hours(2),
    )
    .await
    .unwrap();
    assert_eq!(
        states[0].outcome,
        Outcome::Updated,
        "{:?}",
        states[0].detail
    );
    let findings = crate::assess::evaluate_with_intelligence(&report, &cache_only, &store).unwrap();
    assert_eq!(
        findings.coverage.probable, 0,
        "the CVE Program rejected this record"
    );
}

#[tokio::test]
async fn read_snapshot_is_stable_across_refresh_and_uncommitted_writes_roll_back() {
    let (dir, mut writer) = new_store();
    let path = dir.path().join("intel.sqlite3");
    let p = plan(vec![Source::Kev]);
    let mut fetch = Mock::with([kev_catalog(&[FIRST], "2026-11-22T00:00:00Z")]);
    assert_eq!(
        refresh(&mut writer, &mut fetch, &p, now()).await.unwrap()[0].outcome,
        Outcome::Updated
    );
    let reader = Store::open_read_only(&path).unwrap();
    reader
        .snapshot(|| {
            assert_eq!(reader.known_exploited(FIRST)?, Some(true));
            let next =
                super::adapters::kev::parse(&kev_catalog(&[SECOND], "2026-11-23T00:00:00Z").body)?;
            writer.save_batch(Source::Kev, next, now(), true, None)?;
            assert_eq!(reader.known_exploited(FIRST)?, Some(true));
            assert_eq!(reader.known_exploited(SECOND)?, Some(false));
            Ok(())
        })
        .unwrap();
    assert_eq!(reader.known_exploited(SECOND).unwrap(), Some(true));
    let mut separate = rusqlite::Connection::open(&path).unwrap();
    {
        let tx = separate.transaction().unwrap();
        tx.execute("DELETE FROM records WHERE source='kev'", [])
            .unwrap();
        // A failed/interrupted transaction was not committed.
    }
    drop(separate);
    drop(reader);
    drop(writer);
    let reopened = Store::open_read_only(&path).unwrap();
    assert_eq!(reopened.known_exploited(SECOND).unwrap(), Some(true));
}

#[test]
fn schema_identity_never_overwrites_unrelated_sqlite_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unrelated.sqlite3");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("CREATE TABLE other_app (id INTEGER)", [])
        .unwrap();
    drop(db);
    assert!(Store::open_writer(&path).is_err());
    assert!(Store::open_read_only(&path).is_err());
}
