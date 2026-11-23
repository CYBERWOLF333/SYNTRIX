//! Filesystem locations used by SYNTRIX.

use std::path::PathBuf;

/// `$XDG_DATA_HOME/syntrix`, falling back to `~/.local/share/syntrix`, then `./.syntrix`.
pub fn data_dir() -> PathBuf {
    if let Some(x) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(x).join("syntrix");
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(h).join(".local/share/syntrix");
    }
    PathBuf::from(".syntrix")
}

/// Default scope file name looked up in the current directory.
pub const DEFAULT_SCOPE_FILE: &str = "syntrix-scope.toml";
