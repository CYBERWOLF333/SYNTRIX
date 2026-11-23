//! Bounded local document I/O for offline commands.

use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

pub(crate) const MAX_DOCUMENT_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn read_local_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).with_context(|| format!("opening {}", path.display()))?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        meta.len() <= limit as u64,
        "{} exceeds {limit} bytes",
        path.display()
    );
    let mut data = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut data)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        data.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(data)
}

pub(crate) fn read_json<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<T> {
    serde_json::from_slice(&read_local_file(path, limit)?)
        .with_context(|| format!("invalid JSON document {}", path.display()))
}

pub(crate) fn output(
    path: Option<&Path>,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    if let Some(path) = path {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut writer = io::BufWriter::new(
            options
                .open(path)
                .with_context(|| format!("creating output {}", path.display()))?,
        );
        write(&mut writer)?;
        writer.flush()?;
    } else {
        let mut writer = io::BufWriter::new(io::stdout().lock());
        write(&mut writer)?;
        writer.flush()?;
    }
    Ok(())
}

pub(crate) fn output_json(path: Option<&Path>, value: &impl Serialize) -> Result<()> {
    output(path, |out| {
        serde_json::to_writer_pretty(&mut *out, value)?;
        writeln!(out)?;
        Ok(())
    })
}
