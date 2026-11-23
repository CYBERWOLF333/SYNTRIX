//! Structured logging setup (tracing). Logs go to stderr so stdout stays clean for results.

use crate::cli::LogFormat;
use tracing_subscriber::EnvFilter;

pub fn init(verbosity: u8, format: LogFormat) {
    let default = match verbosity {
        0 => "warn",
        1 => "syntrix=info",
        2 => "syntrix=debug",
        _ => "syntrix=trace",
    };
    let filter = EnvFilter::try_from_env("SYNTRIX_LOG").unwrap_or_else(|_| EnvFilter::new(default));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    let _ = match format {
        LogFormat::Text => builder.with_target(false).try_init(),
        LogFormat::Json => builder.json().try_init(),
    };
}
