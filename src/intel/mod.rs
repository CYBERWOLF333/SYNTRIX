//! Official advisory metadata refresh and offline SQLite lookup. Updates are
//! explicit and independent of scanned assets; assessment opens readers only.

mod adapters;
mod http;
pub mod model;
pub mod store;
mod update;

use self::http::Http;
use self::model::{Source, normalize_cve};
use self::store::{Status, Store};
use self::update::{Outcome, Plan};
use crate::audit::AuditLog;
use crate::cli::{IntelCommand, IntelPage};
use anyhow::{Context, Result, anyhow, ensure};
use chrono::Utc;
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(crate) fn default_path() -> PathBuf {
    crate::paths::data_dir().join("intelligence.sqlite3")
}

pub(crate) async fn run(path: &Path, command: IntelCommand, audit: &AuditLog) -> Result<ExitCode> {
    if let IntelCommand::Update(args) = command {
        let now = Utc::now();
        let plan = Plan {
            sources: args.source,
            id: args.id,
            since: args.since,
            window_days: args.window_days,
            force: args.force,
            enrich_limit: args.enrich_limit as usize,
        }
        .validate(now)?;
        let _lock = update_lock(path)?;
        let mut db = Store::open_writer(path)?;
        let mut api = Http::new()?;
        let reports = update::refresh(&mut db, &mut api, &plan, now).await?;
        let failed = reports.iter().any(|p| p.outcome == Outcome::Failed);
        audit.event("intel_update_finish",json!({"sources":reports.iter().map(|p|p.source).collect::<Vec<_>>(),"partial_failure":failed}));
        output(json!({"refreshes":reports}))?;
        return Ok(if failed {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }
    if matches!(command, IntelCommand::Status) && !path.try_exists()? {
        output(json!({"initialized":false,"sources":Source::ALL.map(Status::empty)}))?;
        return Ok(ExitCode::SUCCESS);
    }
    let db = Store::open_read_only(path)?;
    let data=db.snapshot(|| Ok(match command {
        IntelCommand::Search {cve} => {
            let cve=normalize_cve(&cve).ok_or_else(||anyhow!("expected a CVE identifier such as CVE-2024-1234"))?;
            let mut records=db.search(&cve)?;
            let more=records.len()>1000;
            records.truncate(1000);
            json!({"cve":cve,"in_cached_kev":db.known_exploited(&cve)?,"records":records,"truncated":more})
        }
        IntelCommand::Lookup {product,page} => {
            ensure!(!product.trim().is_empty() && product.len()<=512 && !product.chars().any(char::is_control),"invalid product lookup key");
            let records=db.lookup(&product,page.limit as usize+1,page.offset as usize)?;
            page_output(records, page,None)
        }
        IntelCommand::Kev(page) => {
            let records=db.kev(page.limit as usize+1,page.offset as usize)?;
            page_output(records,page,Some(db.cache(Source::Kev,"feed")?.is_some()))
        }
        IntelCommand::Status => {
            let states=Source::ALL.into_iter().map(|source|db.status(source)).collect::<Result<Vec<_>>>()?;
            json!({"initialized":true,"sources":states})
        }
        IntelCommand::Update(_) => unreachable!("handled above"),
    }))?;
    output(data)?;
    Ok(ExitCode::SUCCESS)
}

fn page_output(mut records: Vec<model::Record>, page: IntelPage, available: Option<bool>) -> Value {
    let more = records.len() > page.limit as usize;
    records.truncate(page.limit as usize);
    let mut output =
        json!({"records":records,"offset":page.offset,"limit":page.limit,"has_more":more});
    if let Some(available) = available {
        output["catalog_available"] = json!(available);
    }
    output
}

fn output(data: Value) -> Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer_pretty(&mut out, &data)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn update_lock(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating cache directory {}", parent.display()))?;
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".update-lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(name)
        .context("opening cache refresh lock")?;
    file.try_lock()
        .context("could not lock cache for refresh; another update may be running")?;
    Ok(file)
}

#[cfg(test)]
mod tests;
