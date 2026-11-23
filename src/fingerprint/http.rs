//! HTTP/1 response identification and bounded header capture.

use super::wire;
use crate::model::{HttpFingerprint, ServiceFingerprint, ServiceProtocol};
use crate::net::preview_bytes as preview;
use std::collections::BTreeMap;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

const MAX_HEAD: usize = 16 * 1024;
const MAX_LINE: usize = 8 * 1024;
// Do not collect credentials, cookies, redirect URLs, or response bodies.
const HEADERS: &[&[u8]] = &[
    b"server",
    b"content-type",
    b"content-length",
    b"via",
    b"x-powered-by",
];

pub(super) async fn probe<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut T,
    authority: &str,
) -> io::Result<Option<ServiceFingerprint>> {
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: syntrix/{}\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut reader = BufReader::with_capacity(1024, stream);
    let mut remaining = MAX_HEAD;
    loop {
        let status = head_line(&mut reader, &mut remaining).await?;
        let Some((version, status_code)) = parse_status(&status) else {
            return Ok(None);
        };
        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        loop {
            let line = head_line(&mut reader, &mut remaining).await?;
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = parse_header(&line) else {
                return Ok(None);
            };
            if let Some(&key) = HEADERS.iter().find(|key| name.eq_ignore_ascii_case(key)) {
                let values = headers
                    .entry(String::from_utf8_lossy(key).into_owned())
                    .or_default();
                if values.len() < 4 {
                    values.push(preview(value.trim_ascii(), 256));
                }
            }
        }
        if status_code >= 200 || status_code == 101 {
            let mut service = ServiceFingerprint::observed(
                ServiceProtocol::Http,
                100,
                "HTTP status line and headers",
            );
            service.http = Some(HttpFingerprint {
                version: version.into(),
                status_code,
                headers,
            });
            return Ok(Some(service));
        }
        // Skip informational responses, retaining the same total byte budget.
    }
}

async fn head_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    remaining: &mut usize,
) -> io::Result<Vec<u8>> {
    let mut line = wire::line(reader, MAX_LINE.min(*remaining)).await?;
    *remaining -= line.len();
    if !line.ends_with(b"\r\n") {
        return Err(wire::invalid_data("invalid HTTP line ending"));
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

fn parse_status(line: &[u8]) -> Option<(&'static str, u16)> {
    let version = match line.get(..9)? {
        b"HTTP/1.0 " => "HTTP/1.0",
        b"HTTP/1.1 " => "HTTP/1.1",
        _ => return None,
    };
    let [
        major @ b'1'..=b'5',
        tens @ b'0'..=b'9',
        units @ b'0'..=b'9',
        b' ',
        reason @ ..,
    ] = &line[9..]
    else {
        return None;
    };
    if !valid_text(reason) {
        return None;
    }
    Some((
        version,
        100 * u16::from(major - b'0') + 10 * u16::from(tens - b'0') + u16::from(units - b'0'),
    ))
}

fn parse_header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = line.iter().position(|b| *b == b':')?;
    let (name, value) = (&line[..i], &line[i + 1..]);
    let valid_token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    (!name.is_empty() && name.iter().all(valid_token) && valid_text(value)).then_some((name, value))
}

fn valid_text(text: &[u8]) -> bool {
    text.iter()
        .all(|b| matches!(b, b'\t' | 0x20..=0x7e | 0x80..=0xff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_header_grammar() {
        assert_eq!(
            parse_status(b"HTTP/1.1 404 Not Found"),
            Some(("HTTP/1.1", 404))
        );
        assert_eq!(parse_status(b"HTTP/1.0 200 "), Some(("HTTP/1.0", 200)));
        for bad in [
            b"HTTP/1.1 20 OK".as_slice(),
            b"HTTP/1.1 200oops",
            b"HTTP/1.1 900 Unknown",
            b"HTTP/1.1 200 \x1b",
        ] {
            assert!(parse_status(bad).is_none());
        }
        assert!(parse_header(b"server : lab").is_none());
        assert!(parse_header(b"Server: lab\x00").is_none());
        assert_eq!(
            parse_header(b"Server: lab\t"),
            Some((b"Server".as_slice(), b" lab\t".as_slice()))
        );
    }

    #[tokio::test]
    async fn bounds_unterminated_lines() {
        let mut reader = BufReader::new(&b"HTTP/1.1 200 OK\r\nServer: too long"[..]);
        let mut cap = 24;
        assert_eq!(
            head_line(&mut reader, &mut cap).await.unwrap(),
            b"HTTP/1.1 200 OK"
        );
        assert!(head_line(&mut reader, &mut cap).await.is_err());
    }
}
