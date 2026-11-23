//! State machines for explicit source refreshes. Readers never invoke this module.

use super::adapters::{cve, github, kev, nvd, osv, ubuntu};
use super::http::{Fetch, Response, official_url};
use super::model::{Record, Source, normalize_cve, valid_id};
use super::store::{RequestCache, Store};
use anyhow::{Result, anyhow, bail, ensure};
use chrono::{DateTime, NaiveDate, SecondsFormat, TimeDelta, Utc};
use reqwest::{StatusCode, Url};
use serde::Serialize;
use std::collections::BTreeSet;

const FEED_TTL: TimeDelta = TimeDelta::hours(6);
const RECORD_TTL: TimeDelta = TimeDelta::hours(24);
const KEV_TTL: TimeDelta = TimeDelta::hours(12);
const OVERLAP: TimeDelta = TimeDelta::minutes(1);
const INGEST_LAG: TimeDelta = TimeDelta::minutes(5);
const MAX_PAGES: usize = 100;
const NVD_PAGE: usize = 200;
const GH_PAGE: usize = 100;

#[derive(Debug)]
pub(super) struct Plan {
    pub sources: Vec<Source>,
    pub id: Option<String>,
    pub since: Option<NaiveDate>,
    pub window_days: u32,
    pub force: bool,
    pub enrich_limit: usize,
}

impl Plan {
    pub fn validate(mut self, now: DateTime<Utc>) -> Result<Self> {
        if self.sources.is_empty() {
            self.sources.extend(Source::ALL);
        }
        let wanted: BTreeSet<_> = self.sources.into_iter().collect();
        self.sources = Source::ALL
            .into_iter()
            .filter(|s| wanted.contains(s))
            .collect();
        if let Some(id) = &mut self.id {
            ensure!(self.since.is_none(), "--id and --since cannot be combined");
            if let Some(cve) = normalize_cve(id) {
                *id = cve;
            } else {
                ensure!(
                    self.sources == [Source::Osv]
                        && valid_id(id)
                        && !id.to_ascii_uppercase().starts_with("CVE-"),
                    "use a valid CVE ID, or select only OSV for an OSV record ID"
                );
            }
        }
        if let Some(since) = self.since {
            ensure!(
                since
                    .and_hms_opt(0, 0, 0)
                    .is_some_and(|start| start.and_utc() < now - INGEST_LAG),
                "--since must precede the current refresh window"
            );
            ensure!(
                self.sources
                    .iter()
                    .any(|s| matches!(s, Source::Nvd | Source::Github)),
                "--since applies only to NVD and GitHub modified-date feeds"
            );
        }
        ensure!(
            (1..=120).contains(&self.window_days),
            "invalid window length"
        );
        ensure!(
            (1..=100).contains(&self.enrich_limit),
            "invalid enrichment limit"
        );
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Updated,
    Cached,
    Skipped,
    Failed,
}

#[derive(Debug, Serialize)]
pub(super) struct Progress {
    pub source: Source,
    pub outcome: Outcome,
    pub requests: usize,
    pub records_written: usize,
    pub misses: usize,
    pub checkpoint: Option<DateTime<Utc>>,
    pub detail: Option<String>,
}

pub(super) async fn refresh(
    db: &mut Store,
    api: &mut impl Fetch,
    plan: &Plan,
    now: DateTime<Utc>,
) -> Result<Vec<Progress>> {
    let mut reports = Vec::new();
    for &source in &plan.sources {
        let state = db.status(source)?;
        db.attempt(source, now)?;
        let mut run = Run {
            db,
            api,
            now,
            plan,
            progress: Progress {
                source,
                outcome: Outcome::Updated,
                requests: 0,
                records_written: 0,
                misses: 0,
                checkpoint: state.checkpoint,
                detail: None,
            },
        };
        let ok = match source {
            Source::Nvd | Source::Github => run.paged(state.checkpoint).await,
            Source::Kev => run.kev().await,
            Source::Cve | Source::Osv | Source::Ubuntu => run.by_id().await,
        };
        match ok {
            Ok(()) if run.progress.outcome == Outcome::Updated => {
                run.db.finish(source, now, run.progress.checkpoint, None)?
            }
            Ok(()) => {}
            Err(e) => {
                // All request/decoding errors exclude upstream response strings.
                let summary = e.to_string();
                run.db.finish(source, now, None, Some(&summary))?;
                run.progress.outcome = Outcome::Failed;
                run.progress.detail = Some(summary);
            }
        }
        reports.push(run.progress);
    }
    Ok(reports)
}

struct Run<'a, T> {
    db: &'a mut Store,
    api: &'a mut T,
    now: DateTime<Utc>,
    plan: &'a Plan,
    progress: Progress,
}

impl<T: Fetch> Run<'_, T> {
    fn source(&self) -> Source {
        self.progress.source
    }

    async fn get(&mut self, url: &Url, cached: Option<&RequestCache>) -> Result<Response> {
        self.progress.requests += 1;
        self.api.get(self.source(), url, cached).await
    }

    fn fresh(&self, cached: Option<&RequestCache>, ttl: TimeDelta) -> bool {
        !self.plan.force
            && cached.is_some_and(|c| c.checked <= self.now && self.now - c.checked < ttl)
    }

    fn commit(
        &mut self,
        records: Vec<Record>,
        snapshot: bool,
        cache: Option<(&str, &RequestCache)>,
    ) -> Result<()> {
        self.progress.records_written +=
            self.db
                .save_batch(self.source(), records, self.now, snapshot, cache)?;
        Ok(())
    }

    async fn kev(&mut self) -> Result<()> {
        let cache = self.db.cache(Source::Kev, "feed")?;
        if self.fresh(cache.as_ref(), KEV_TTL) {
            self.progress.outcome = Outcome::Cached;
            return Ok(());
        }
        let reply = self
            .get(&Url::parse(Source::Kev.endpoint())?, cache.as_ref())
            .await?;
        let updated = reply.cache(self.now, cache.as_ref(), false);
        if reply.status == StatusCode::NOT_MODIFIED {
            require_conditional(cache.as_ref())?;
            return self.db.save_cache(Source::Kev, "feed", &updated);
        }
        require_ok(&reply)?;
        let records = kev::parse(&reply.body).map_err(|_| anyhow!("malformed CISA KEV catalog"))?;
        self.commit(records, true, Some(("feed", &updated)))
    }

    async fn by_id(&mut self) -> Result<()> {
        let source = self.source();
        let ids = if let Some(id) = &self.plan.id {
            vec![id.clone()]
        } else {
            let cutoff = if self.plan.force {
                i64::MAX
            } else {
                (self.now - RECORD_TTL).timestamp_millis()
            };
            self.db
                .enrichment_ids(source, cutoff, self.plan.enrich_limit)?
        };
        if ids.is_empty() {
            self.progress.outcome = Outcome::Skipped;
            self.progress.detail =
                Some("no stale cached CVE/advisory IDs to enrich; seed a feed or pass --id".into());
        }
        for id in ids {
            ensure!(valid_id(&id), "invalid cached advisory ID");
            let cache = self.db.cache(source, &id)?;
            if self.fresh(cache.as_ref(), RECORD_TTL) {
                if self.progress.requests == 0 {
                    self.progress.outcome = Outcome::Cached;
                }
                continue;
            }
            self.progress.outcome = Outcome::Updated;
            let reply = self
                .get(&Url::parse(&source.record_url(&id))?, cache.as_ref())
                .await?;
            let updated = reply.cache(
                self.now,
                cache.as_ref(),
                reply.status == StatusCode::NOT_FOUND,
            );
            match reply.status {
                StatusCode::NOT_MODIFIED => {
                    require_conditional(cache.as_ref())?;
                    self.db.save_cache(source, &id, &updated)?;
                }
                StatusCode::NOT_FOUND => {
                    self.progress.misses += 1;
                    self.db.save_cache(source, &id, &updated)?;
                }
                StatusCode::OK => {
                    let record = match source {
                        Source::Cve => cve::parse(&reply.body, &id),
                        Source::Osv => osv::parse(&reply.body, &id),
                        Source::Ubuntu => ubuntu::parse(&reply.body, &id),
                        _ => bail!("unsupported record API"),
                    }
                    .map_err(|_| anyhow!("malformed upstream advisory record"))?;
                    self.commit(vec![record], false, Some((&id, &updated)))?;
                }
                _ => require_ok(&reply)?,
            }
        }
        Ok(())
    }

    async fn paged(&mut self, checkpoint: Option<DateTime<Utc>>) -> Result<()> {
        let source = self.source();
        let id = self.plan.id.clone();
        let cached = if let Some(id) = &id {
            self.db.cache(source, id)?
        } else {
            None
        };
        if self.fresh(cached.as_ref(), RECORD_TTL) {
            self.progress.outcome = Outcome::Cached;
            return Ok(());
        }
        let mut base = Url::parse(source.endpoint())?;
        let end = if let Some(id) = &id {
            base.query_pairs_mut().append_pair(
                if source == Source::Nvd {
                    "cveId"
                } else {
                    "cve_id"
                },
                id,
            );
            None
        } else {
            let stable = self.now - INGEST_LAG;
            if !self.plan.force
                && self.plan.since.is_none()
                && checkpoint.is_some_and(|at| at <= stable && stable - at < FEED_TTL)
            {
                self.progress.outcome = Outcome::Cached;
                return Ok(());
            }
            let start = self
                .plan
                .since
                .and_then(|day| day.and_hms_opt(0, 0, 0).map(|t| t.and_utc()))
                .or_else(|| checkpoint.map(|t| t - OVERLAP))
                .unwrap_or(stable - TimeDelta::days(7));
            ensure!(start < stable, "modified-date window is not yet available");
            let end = stable.min(start + TimeDelta::days(i64::from(self.plan.window_days)));
            if source == Source::Nvd {
                base.query_pairs_mut()
                    .append_pair(
                        "lastModStartDate",
                        &start.to_rfc3339_opts(SecondsFormat::Millis, true),
                    )
                    .append_pair(
                        "lastModEndDate",
                        &end.to_rfc3339_opts(SecondsFormat::Millis, true),
                    );
            } else {
                let filter = format!(
                    "{}..{}",
                    start.to_rfc3339_opts(SecondsFormat::Secs, true),
                    end.to_rfc3339_opts(SecondsFormat::Secs, true)
                );
                base.query_pairs_mut().append_pair("modified", &filter);
            }
            Some(end)
        };
        if source == Source::Nvd {
            base.query_pairs_mut()
                .append_pair("resultsPerPage", &NVD_PAGE.to_string());
        } else {
            base.query_pairs_mut()
                .append_pair("type", "reviewed")
                .append_pair("per_page", &GH_PAGE.to_string())
                .append_pair("sort", "updated")
                .append_pair("direction", "asc");
        }
        let mut next = base.clone();
        let mut seen_ids = BTreeSet::new();
        let mut seen_pages = BTreeSet::new();
        let mut start_index = 0;
        let mut total = None;
        for page_nr in 0..MAX_PAGES {
            if source == Source::Nvd {
                next = base.clone();
                next.query_pairs_mut()
                    .append_pair("startIndex", &start_index.to_string());
            }
            ensure!(
                seen_pages.insert(next.as_str().to_owned()),
                "upstream repeated a pagination URL"
            );
            let previous = if page_nr == 0 { cached.as_ref() } else { None };
            let reply = self.get(&next, previous).await?;
            if reply.status == StatusCode::NOT_MODIFIED {
                require_conditional(previous)?;
                let id = id
                    .as_ref()
                    .ok_or_else(|| anyhow!("unexpected paginated response 304"))?;
                return self.db.save_cache(
                    source,
                    id,
                    &reply.cache(self.now, previous, previous.is_some_and(|c| c.missing)),
                );
            }
            require_ok(&reply)?;
            let (records, more) = if source == Source::Nvd {
                let page =
                    nvd::parse(&reply.body).map_err(|_| anyhow!("malformed NVD advisory page"))?;
                ensure!(
                    page.start == start_index
                        && total.is_none_or(|n| n == page.total)
                        && page.records.len() <= NVD_PAGE,
                    "inconsistent NVD pagination; checkpoint not advanced"
                );
                total = Some(page.total);
                start_index += page.records.len();
                ensure!(
                    start_index <= page.total
                        && (start_index == page.total || !page.records.is_empty()),
                    "incomplete NVD advisory page"
                );
                (page.records, start_index < page.total)
            } else {
                let records = github::parse(&reply.body)
                    .map_err(|_| anyhow!("malformed GitHub advisory page"))?;
                ensure!(records.len() <= GH_PAGE, "oversized GitHub advisory page");
                let mut following = None;
                for value in reply.headers.get_all(reqwest::header::LINK) {
                    let link = value
                        .to_str()
                        .map_err(|_| anyhow!("invalid GitHub Link header"))?;
                    if let Some(parsed) = github::next_link(link)
                        .map_err(|_| anyhow!("invalid GitHub pagination link"))?
                    {
                        ensure!(following.is_none(), "multiple GitHub next links");
                        following = Some(github_page(&base, &parsed)?);
                    }
                }
                let more = following.is_some();
                if let Some(url) = following {
                    next = url;
                }
                ensure!(
                    !more || !records.is_empty(),
                    "incomplete GitHub advisory page"
                );
                (records, more)
            };
            for record in &records {
                ensure!(
                    seen_ids.insert(record.id.clone()),
                    "upstream repeated an advisory across pages; checkpoint not advanced"
                );
                if let Some(id) = &id {
                    ensure!(
                        record
                            .cves
                            .iter()
                            .chain(&record.aliases)
                            .any(|v| normalize_cve(v).as_ref() == Some(id)),
                        "upstream returned an unrelated record"
                    );
                }
            }
            let tiny_cache = if !more {
                id.as_deref().map(|key| {
                    let missing = seen_ids.is_empty();
                    let mut cache = reply.cache(self.now, previous, missing);
                    if page_nr != 0 {
                        cache.etag = None;
                        cache.last_modified = None;
                    }
                    (key, cache)
                })
            } else {
                None
            };
            self.commit(records, false, tiny_cache.as_ref().map(|(k, c)| (*k, c)))?;
            if !more {
                if id.is_some() && seen_ids.is_empty() {
                    self.progress.misses += 1;
                }
                if let Some(end) = end {
                    self.progress.checkpoint = Some(checkpoint.map_or(end, |old| old.max(end)));
                }
                return Ok(());
            }
        }
        bail!("pagination budget exceeded; use a narrower date range or refresh an individual CVE")
    }
}

fn require_ok(reply: &Response) -> Result<()> {
    ensure!(
        reply.status == StatusCode::OK,
        "unexpected upstream HTTP {}",
        reply.status.as_u16()
    );
    Ok(())
}

fn require_conditional(previous: Option<&RequestCache>) -> Result<()> {
    ensure!(
        previous.is_some_and(|p| p.etag.is_some() || p.last_modified.is_some()),
        "received 304 without a cache validator"
    );
    Ok(())
}

fn github_page(base: &Url, link: &Url) -> Result<Url> {
    ensure!(
        official_url(Source::Github, link),
        "refused foreign GitHub pagination link"
    );
    let fixed: Vec<_> = base.query_pairs().collect();
    let mut cursor = None;
    for (k, v) in link.query_pairs() {
        if matches!(k.as_ref(), "page" | "after") {
            ensure!(
                cursor.is_none()
                    && !v.is_empty()
                    && v.len() <= 512
                    && v.bytes().all(|b| b.is_ascii_graphic()),
                "invalid GitHub pagination cursor"
            );
            if k == "page" {
                ensure!(
                    v.parse::<usize>().is_ok_and(|i| i > 1 && i <= MAX_PAGES),
                    "invalid GitHub page number"
                );
            }
            cursor = Some((k, v));
        } else {
            ensure!(
                fixed.contains(&(k, v)),
                "GitHub pagination changed the request filter"
            );
        }
    }
    let (key, value) = cursor.ok_or_else(|| anyhow!("GitHub next link omitted its cursor"))?;
    let mut next = base.clone();
    next.query_pairs_mut().append_pair(&key, &value);
    Ok(next)
}
