//! Versioned SQLite cache with source-specific records, indexes and watermarks.

use super::model::{Record, Source, lookup_key};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

const APPLICATION_ID: i32 = 0x5359_4e49; // SYNI
const SCHEMA: &str = "
CREATE TABLE records (
    source TEXT NOT NULL, id TEXT NOT NULL, modified_ms INTEGER, retrieved_ms INTEGER NOT NULL,
    payload TEXT NOT NULL, PRIMARY KEY (source, id)
) STRICT;
CREATE TABLE identities (
    source TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (value, source, id), FOREIGN KEY (source, id) REFERENCES records ON DELETE CASCADE
) STRICT;
CREATE INDEX identities_record ON identities(source, id);
CREATE TABLE products (
    source TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (value, source, id), FOREIGN KEY (source, id) REFERENCES records ON DELETE CASCADE
) STRICT;
CREATE INDEX products_record ON products(source, id);
CREATE TABLE requests (
    source TEXT NOT NULL, key TEXT NOT NULL, checked_ms INTEGER NOT NULL,
    etag TEXT, last_modified TEXT, missing INTEGER NOT NULL, PRIMARY KEY(source, key)
) STRICT;
CREATE TABLE state (
    source TEXT PRIMARY KEY, attempt_ms INTEGER, success_ms INTEGER, cursor_ms INTEGER, error TEXT
) STRICT;";

pub struct Store {
    db: Connection,
}

#[derive(Debug, Clone)]
pub(super) struct RequestCache {
    pub checked: DateTime<Utc>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub missing: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct Status {
    pub source: Source,
    pub records: usize,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_success: Option<DateTime<Utc>>,
    pub checkpoint: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl Status {
    pub fn empty(source: Source) -> Self {
        Self {
            source,
            records: 0,
            last_attempt: None,
            last_success: None,
            checkpoint: None,
            last_error: None,
        }
    }
}

impl Store {
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).with_context(
            || {
                format!(
                    "opening intelligence cache {} (run `syntrix intel update` to initialize it)",
                    path.display()
                )
            },
        )?;
        configure(&db)?;
        check_schema(&db)?;
        Ok(Self { db })
    }

    pub(super) fn open_writer(path: &Path) -> Result<Self> {
        let mut db = Connection::open(path)
            .with_context(|| format!("opening intelligence cache {}", path.display()))?;
        configure(&db)?;
        // Never initialize over another application's database.
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let app: i32 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i32 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if app == 0 && version == 0 {
            let entries: i64 =
                tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
            ensure!(
                entries == 0,
                "refusing to initialize a non-SYNTRIX database"
            );
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", 1)?;
        } else {
            check_schema(&tx)?;
        }
        tx.commit()?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        Ok(Self { db })
    }

    /// Commit a validated page atomically. A full snapshot (KEV) and its
    /// conditional request validators are installed in the same transaction.
    pub(super) fn save_batch(
        &mut self,
        source: Source,
        mut records: Vec<Record>,
        fetched: DateTime<Utc>,
        snapshot: bool,
        cached: Option<(&str, &RequestCache)>,
    ) -> Result<usize> {
        let mut seen = BTreeSet::new();
        for record in &mut records {
            record.validate(source)?;
            ensure!(
                seen.insert(record.id.clone()),
                "duplicate advisory in response"
            );
        }
        let tx = self.db.transaction()?;
        if snapshot {
            ensure!(
                source == Source::Kev,
                "only KEV has snapshot replacement semantics"
            );
            let released = records
                .first()
                .and_then(|r| r.modified)
                .ok_or_else(|| anyhow::anyhow!("empty or undated KEV catalog"))?;
            ensure!(
                records.iter().all(|r| r.modified == Some(released)),
                "inconsistent KEV release timestamp"
            );
            let previous: Option<i64> = tx.query_row(
                "SELECT MAX(modified_ms) FROM records WHERE source='kev'",
                [],
                |r| r.get(0),
            )?;
            ensure!(
                previous.is_none_or(|p| p <= released.timestamp_millis()),
                "upstream KEV snapshot is older than the cached snapshot"
            );
            tx.execute("DELETE FROM records WHERE source = ?1", [source.as_str()])?;
        }
        let mut changed = 0;
        for record in &records {
            let name = source.as_str();
            let result = tx.execute("INSERT INTO records(source,id,modified_ms,retrieved_ms,payload) VALUES (?1,?2,?3,?4,?5)
                ON CONFLICT(source,id) DO UPDATE SET modified_ms=excluded.modified_ms,retrieved_ms=excluded.retrieved_ms,payload=excluded.payload
                WHERE records.modified_ms IS NULL OR excluded.modified_ms >= records.modified_ms", params![
                    name, record.id, record.modified.map(|t| t.timestamp_millis()), fetched.timestamp_millis(), serde_json::to_string(record)?,
                ])?;
            if result == 0 {
                continue;
            }
            changed += 1;
            tx.execute(
                "DELETE FROM identities WHERE source=?1 AND id=?2",
                params![name, record.id],
            )?;
            tx.execute(
                "DELETE FROM products WHERE source=?1 AND id=?2",
                params![name, record.id],
            )?;
            let mut identifiers =
                tx.prepare("INSERT OR IGNORE INTO identities(source,id,value) VALUES(?1,?2,?3)")?;
            for id in std::iter::once(&record.id)
                .chain(&record.cves)
                .chain(&record.aliases)
            {
                identifiers.execute(params![name, record.id, id])?;
            }
            let mut products =
                tx.prepare("INSERT OR IGNORE INTO products(source,id,value) VALUES(?1,?2,?3)")?;
            for key in record
                .affected
                .iter()
                .flat_map(|target| target.product.keys())
            {
                products.execute(params![name, record.id, key])?;
            }
        }
        if let Some((key, cache)) = cached {
            write_cache(&tx, source, key, cache)?;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub(super) fn cache(&self, source: Source, key: &str) -> Result<Option<RequestCache>> {
        Ok(self.db.query_row("SELECT checked_ms,etag,last_modified,missing FROM requests WHERE source=?1 AND key=?2",
            params![source.as_str(), key], |r| Ok((r.get::<_,i64>(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?
            .and_then(|(time, etag, last_modified, missing)| Some(RequestCache { checked: DateTime::from_timestamp_millis(time)?, etag, last_modified, missing })))
    }

    pub(super) fn save_cache(&self, source: Source, key: &str, cache: &RequestCache) -> Result<()> {
        write_cache(&self.db, source, key, cache)
    }

    pub(super) fn attempt(&self, source: Source, now: DateTime<Utc>) -> Result<()> {
        self.db.execute("INSERT INTO state(source,attempt_ms) VALUES(?1,?2) ON CONFLICT(source) DO UPDATE SET attempt_ms=excluded.attempt_ms",
            params![source.as_str(), now.timestamp_millis()])?;
        Ok(())
    }

    pub(super) fn finish(
        &self,
        source: Source,
        now: DateTime<Utc>,
        checkpoint: Option<DateTime<Utc>>,
        error: Option<&str>,
    ) -> Result<()> {
        if let Some(error) = error {
            self.db.execute(
                "UPDATE state SET error=?2 WHERE source=?1",
                params![source.as_str(), error],
            )?;
        } else {
            self.db.execute("UPDATE state SET error=NULL, success_ms=?2,
                cursor_ms=CASE WHEN ?3 IS NULL THEN cursor_ms WHEN cursor_ms IS NULL THEN ?3 ELSE max(cursor_ms,?3) END WHERE source=?1",
                params![source.as_str(), now.timestamp_millis(), checkpoint.map(|t| t.timestamp_millis())])?;
        }
        Ok(())
    }

    pub(super) fn status(&self, source: Source) -> Result<Status> {
        let name = source.as_str();
        let (attempt, success, cursor, last_error) = self
            .db
            .query_row(
                "SELECT attempt_ms, success_ms, cursor_ms, error FROM state WHERE source=?1",
                [name],
                |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get(3)?,
                    ))
                },
            )
            .optional()?
            .unwrap_or((None, None, None, None));
        let records: i64 = self.db.query_row(
            "SELECT count(*) FROM records WHERE source=?1",
            [name],
            |r| r.get(0),
        )?;
        Ok(Status {
            source,
            records: usize::try_from(records)?,
            last_attempt: attempt.and_then(DateTime::from_timestamp_millis),
            last_success: success.and_then(DateTime::from_timestamp_millis),
            checkpoint: cursor.and_then(DateTime::from_timestamp_millis),
            last_error,
        })
    }

    /// CVE and OSV record APIs are keyed lookups rather than paginated feeds.
    /// Work oldest/unchecked IDs first, with a bounded amount of enrichment per run.
    pub(super) fn enrichment_ids(
        &self,
        source: Source,
        cutoff_ms: i64,
        limit: usize,
    ) -> Result<Vec<String>> {
        let mut query = self.db.prepare("SELECT i.value FROM identities i JOIN records r USING(source,id)
            LEFT JOIN requests q ON q.source=?1 AND q.key=i.value
            WHERE (i.value GLOB 'CVE-*' OR (?1='osv' AND i.value GLOB 'GHSA-*')) AND (q.checked_ms IS NULL OR q.checked_ms<=?2)
            GROUP BY i.value ORDER BY q.checked_ms ASC, MAX(r.retrieved_ms) DESC, i.value ASC LIMIT ?3")?;
        Ok(query
            .query_map(
                params![source.as_str(), cutoff_ms, i64::try_from(limit)?],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn snapshot<T>(&self, read: impl FnOnce() -> Result<T>) -> Result<T> {
        let tx = self.db.unchecked_transaction()?;
        let data = read()?;
        tx.commit()?;
        Ok(data)
    }

    pub fn search(&self, cve: &str) -> Result<Vec<Record>> {
        self.records("SELECT r.payload FROM identities i JOIN records r USING(source,id) WHERE i.value=?1 ORDER BY r.source,r.id LIMIT 1001", [cve])
    }

    pub(super) fn lookup(&self, product: &str, limit: usize, offset: usize) -> Result<Vec<Record>> {
        self.records("SELECT r.payload FROM products p JOIN records r USING(source,id) WHERE p.value=?1 ORDER BY r.source,r.id LIMIT ?2 OFFSET ?3",
            params![lookup_key(product),i64::try_from(limit)?,i64::try_from(offset)?])
    }

    pub(super) fn kev(&self, limit: usize, offset: usize) -> Result<Vec<Record>> {
        self.records(
            "SELECT payload FROM records WHERE source='kev' ORDER BY id LIMIT ?1 OFFSET ?2",
            params![i64::try_from(limit)?, i64::try_from(offset)?],
        )
    }

    pub fn known_exploited(&self, cve: &str) -> Result<Option<bool>> {
        if self.cache(Source::Kev, "feed")?.is_none() {
            return Ok(None);
        }
        Ok(Some(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM records WHERE source='kev' AND id=?1)",
            [cve],
            |r| r.get(0),
        )?))
    }

    pub(crate) fn ubuntu_records(&self, release: &str) -> Result<Vec<Record>> {
        let prefix = format!("ubuntu:{}:", lookup_key(release));
        // ';' sorts immediately after ':' in SQLite's binary collation.
        let limit = format!("ubuntu:{};", lookup_key(release));
        let records = self.records("SELECT r.payload FROM records r JOIN (SELECT DISTINCT id FROM products WHERE source='ubuntu' AND value>=?1 AND value<?2) p USING(id) WHERE r.source='ubuntu' ORDER BY r.id LIMIT 10001", params![prefix,limit])?;
        ensure!(
            records.len() <= 10_000,
            "too many cached Ubuntu advisories for this release"
        );
        Ok(records)
    }

    pub(crate) fn candidates(&self, product: &str) -> Result<Vec<Record>> {
        let result = self.records("SELECT r.payload FROM products p JOIN records r USING(source,id) WHERE p.value=?1 AND r.source='nvd' ORDER BY r.id LIMIT 10001", [product])?;
        ensure!(
            result.len() <= 10_000,
            "too many cached advisory candidates for this product"
        );
        Ok(result)
    }

    fn records(&self, sql: &str, parameters: impl rusqlite::Params) -> Result<Vec<Record>> {
        let mut q = self.db.prepare(sql)?;
        let rows = q.query_map(parameters, |r| r.get::<_, String>(0))?;
        rows.map(|value| {
            serde_json::from_str(&value?).context("invalid normalized record in cache")
        })
        .collect()
    }
}

fn write_cache(db: &Connection, source: Source, key: &str, cache: &RequestCache) -> Result<()> {
    db.execute("INSERT INTO requests(source,key,checked_ms,etag,last_modified,missing) VALUES(?1,?2,?3,?4,?5,?6)
        ON CONFLICT(source,key) DO UPDATE SET checked_ms=excluded.checked_ms,etag=excluded.etag,last_modified=excluded.last_modified,missing=excluded.missing",
        params![source.as_str(),key,cache.checked.timestamp_millis(),cache.etag,cache.last_modified,cache.missing])?;
    Ok(())
}

fn check_schema(db: &Connection) -> Result<()> {
    let app: i32 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i32 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    ensure!(
        app == APPLICATION_ID && version == 1,
        "unsupported or unrecognized SYNTRIX intelligence database schema"
    );
    Ok(())
}

fn configure(db: &Connection) -> Result<()> {
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    Ok(())
}
