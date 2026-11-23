//! Bounded reads for untrusted protocol input. Callers supply the I/O deadline.

use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt};

pub(super) fn invalid_data(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Reads one LF-terminated line, retaining its delimiter. Never grows beyond `limit`.
pub(super) async fn line(
    reader: &mut (impl AsyncBufRead + Unpin),
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take(limit as u64)
        .read_until(b'\n', &mut data)
        .await?;
    if !data.ends_with(b"\n") {
        return Err(invalid_data("missing or oversized response line"));
    }
    Ok(data)
}

pub(super) async fn frame(
    reader: &mut (impl AsyncRead + Unpin),
    len: usize,
    min: usize,
    max: usize,
) -> io::Result<Vec<u8>> {
    if !(min..=max).contains(&len) {
        return Err(invalid_data("invalid response frame length"));
    }
    let mut data = vec![0; len];
    reader.read_exact(&mut data).await?;
    Ok(data)
}
