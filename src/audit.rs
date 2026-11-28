//! Append-only JSON-lines audit log of every security-relevant action.

use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub struct AuditLog {
    path: PathBuf,
    file: Mutex<File>,
    run_id: Uuid,
    user: String,
}

impl AuditLog {
    /// Default location: `$XDG_DATA_HOME/syntrix/audit.log` or `~/.local/share/syntrix/audit.log`.
    pub fn default_path() -> PathBuf {
        crate::paths::data_dir().join("audit.log")
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating audit log directory {}", parent.display()))?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options
            .open(path)
            .with_context(|| format!("opening audit log {}", path.display()))?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "audit log must be a regular file"
        );
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| "unknown".into());
        Ok(Self {
            path: path.to_path_buf(),
            file: Mutex::new(file),
            run_id: Uuid::new_v4(),
            user,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn run_id(&self) -> Uuid {
        self.run_id
    }

    /// Write one event. Failures are reported via tracing but never abort a scan.
    pub fn event(&self, event: &str, detail: Value) {
        let line = json!({
            "ts": Utc::now().to_rfc3339(),
            "run_id": self.run_id,
            "user": self.user,
            "event": event,
            "detail": detail,
        });
        let mut f = match self.file.lock() {
            Ok(f) => f,
            Err(p) => p.into_inner(),
        };
        if let Err(e) = writeln!(f, "{line}").and_then(|_| f.flush()) {
            tracing::error!("failed to write audit log {}: {e}", self.path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/audit.log");
        let log = AuditLog::open(&p).unwrap();
        log.event("test", json!({"a": 1}));
        log.event("test2", json!({"b": 2}));
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event"], "test");
        assert_eq!(lines[1]["detail"]["b"], 2);
        assert_eq!(lines[0]["run_id"], lines[1]["run_id"]);
    }
}
