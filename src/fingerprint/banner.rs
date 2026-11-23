//! Server-first protocols and disambiguation of the shared FTP/SMTP 220 greeting.

use super::wire;
use crate::model::{ServiceFingerprint, ServiceProtocol};
use crate::net::preview_bytes as preview;
use crate::net::targets::is_valid_hostname;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

const MAX_LINES: usize = 16;
const MAX_LINE: usize = 512;

pub(super) enum Banner {
    Identified(Box<ServiceFingerprint>),
    Ready(String),
}

pub(super) async fn read(
    reader: &mut (impl AsyncBufRead + Unpin),
    wait: Duration,
) -> io::Result<Option<Banner>> {
    if !matches!(timeout(wait, reader.fill_buf()).await, Ok(Ok(buf)) if !buf.is_empty()) {
        return Ok(None);
    }
    let mut prefix = [0; 5];
    reader.read_exact(&mut prefix).await?;
    // Protocol 10, sequence number zero, followed by the NUL-terminated version.
    if prefix[3..] == [0, 10] {
        let size = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], 0]) as usize;
        let payload = wire::frame(reader, size.saturating_sub(1), 16, 1024).await?;
        return Ok(mysql(&payload).map(Box::new).map(Banner::Identified));
    }
    if !prefix
        .iter()
        .all(|&b| b.is_ascii_graphic() || b" \r\n\t".contains(&b))
    {
        return Ok(None);
    }
    let mut reader = prefix.as_slice().chain(reader);
    for i in 0..MAX_LINES {
        let line = wire::line(&mut reader, MAX_LINE).await?;
        if line.starts_with(b"SSH-") {
            return Ok(ssh(&line).map(Box::new).map(Banner::Identified));
        }
        if i == 0 && matches!(line.get(..4), Some(b"220 " | b"220-")) {
            return greeting(&mut reader, &line).await;
        }
    }
    Ok(None)
}

fn ssh(line: &[u8]) -> Option<ServiceFingerprint> {
    if line.len() > 255 {
        return None;
    }
    let line = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))?;
    let line = std::str::from_utf8(line).ok()?;
    let (protocol, rest) = line.strip_prefix("SSH-")?.split_once('-')?;
    let software = rest.split(' ').next()?;
    if !matches!(protocol, "2.0" | "1.99" | "1.5" | "1.3")
        || software.is_empty()
        || !software.bytes().all(|b| b.is_ascii_graphic())
        || line.chars().any(char::is_control)
    {
        return None;
    }
    let mut service =
        ServiceFingerprint::observed(ServiceProtocol::Ssh, 98, "SSH identification line");
    service.banner = Some(preview(line.as_bytes(), 255));
    Some(service)
}

fn mysql(payload: &[u8]) -> Option<ServiceFingerprint> {
    let nul = payload.iter().position(|b| *b == 0)?;
    let version = payload.get(..nul)?;
    if !version.first()?.is_ascii_digit()
        || version.len() > 128
        || !version.iter().all(u8::is_ascii_graphic)
    {
        return None;
    }
    let fixed = &payload[nul + 1..];
    // Thread ID (4), initial salt (8), zero filler (1), capability flags (2).
    if fixed.len() < 15 || fixed[12] != 0 {
        return None;
    }
    let protocol_41 = fixed[14] & 0x02 != 0;
    if (protocol_41 || fixed.len() != 15) && fixed.len() < 31 {
        return None;
    }
    let mut service = ServiceFingerprint::observed(
        ServiceProtocol::Mysql,
        98,
        "MySQL protocol 10 initial handshake",
    );
    service.version = Some(preview(version, 128));
    Some(service)
}

async fn greeting(
    reader: &mut (impl AsyncBufRead + Unpin),
    first: &[u8],
) -> io::Result<Option<Banner>> {
    let Some(text) = first
        .strip_suffix(b"\r\n")
        .and_then(|line| text(&line[4..]))
    else {
        return Ok(None);
    };
    let mut message = text.to_owned();
    if first[3] == b'-' {
        let mut complete = false;
        for _ in 1..MAX_LINES {
            let line = wire::line(reader, MAX_LINE).await?;
            let Some(line) = line.strip_suffix(b"\r\n") else {
                return Ok(None);
            };
            let Some(wording) = self::text(
                line.strip_prefix(b"220 ")
                    .or_else(|| line.strip_prefix(b"220-"))
                    .unwrap_or(line),
            ) else {
                return Ok(None);
            };
            message.push(' ');
            message.push_str(wording);
            if line.starts_with(b"220 ") {
                complete = true;
                break;
            }
        }
        if !complete {
            return Ok(None);
        }
    }
    if let Some(protocol) = greeting_protocol(&message) {
        let mut service = ServiceFingerprint::observed(
            protocol,
            80,
            "220 greeting explicitly names the protocol",
        );
        service.banner = Some(preview(message.as_bytes(), 256));
        Ok(Some(Banner::Identified(Box::new(service))))
    } else {
        Ok(Some(Banner::Ready(message)))
    }
}

fn greeting_protocol(message: &str) -> Option<ServiceProtocol> {
    let (mut ftp, mut smtp) = (false, false);
    for token in message.split_ascii_whitespace() {
        let token = token.trim_matches(|c: char| ",:;()[]".contains(c));
        ftp |= ["ftp", "ftps", "vsftpd", "pure-ftpd", "proftpd"]
            .iter()
            .any(|t| token.eq_ignore_ascii_case(t));
        smtp |= ["smtp", "esmtp", "esmtps"]
            .iter()
            .any(|t| token.eq_ignore_ascii_case(t));
    }
    match (ftp, smtp) {
        (true, false) => Some(ServiceProtocol::Ftp),
        (false, true) => Some(ServiceProtocol::Smtp),
        _ => None,
    }
}

pub(super) async fn confirm_220<T: AsyncBufRead + AsyncWrite + Unpin>(
    stream: &mut T,
    greeting: &str,
    ftp_first: bool,
) -> io::Result<Option<ServiceFingerprint>> {
    let (protocol, evidence, matched) = if ftp_first {
        stream.write_all(b"FEAT\r\n").await?;
        (
            ServiceProtocol::Ftp,
            "FTP 220 greeting and FEAT reply",
            ftp_features(stream).await?,
        )
    } else {
        stream.write_all(b"EHLO syntrix.invalid\r\n").await?;
        (
            ServiceProtocol::Smtp,
            "SMTP 220 greeting and EHLO reply",
            smtp_hello(stream, greeting).await?,
        )
    };
    Ok(matched.then(|| {
        let mut service = ServiceFingerprint::observed(protocol, 95, evidence);
        service.banner = Some(preview(greeting.as_bytes(), 256));
        service
    }))
}

async fn ftp_features(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<bool> {
    let first = wire::line(reader, MAX_LINE).await?;
    let Some(first) = first.strip_suffix(b"\r\n").and_then(text) else {
        return Ok(false);
    };
    if let Some(single) = first.strip_prefix("211 ") {
        return Ok(single.to_ascii_lowercase().starts_with("no features"));
    }
    if !first.starts_with("211-") {
        return Ok(false);
    }
    let mut feature = false;
    for _ in 1..MAX_LINES {
        let line = wire::line(reader, MAX_LINE).await?;
        let Some(line) = line.strip_suffix(b"\r\n").and_then(text) else {
            return Ok(false);
        };
        if line.starts_with("211 ") {
            return Ok(feature);
        }
        if !line.starts_with(' ') {
            return Ok(false);
        }
        feature |= !line.trim().is_empty();
    }
    Ok(false)
}

async fn smtp_hello(reader: &mut (impl AsyncBufRead + Unpin), greeting: &str) -> io::Result<bool> {
    let greeted_as = greeting.split_ascii_whitespace().next().unwrap_or("");
    let mut evidence = false;
    for i in 0..MAX_LINES {
        let line = wire::line(reader, MAX_LINE).await?;
        let Some((done, wording)) = line.strip_suffix(b"\r\n").and_then(text).and_then(|line| {
            line.strip_prefix("250 ")
                .map(|s| (true, s))
                .or_else(|| line.strip_prefix("250-").map(|s| (false, s)))
        }) else {
            return Ok(false);
        };
        let word = wording.split_ascii_whitespace().next().unwrap_or("");
        if i == 0 {
            evidence |= is_valid_hostname(word)
                && (word.contains('.')
                    || word.eq_ignore_ascii_case("localhost")
                    || word.eq_ignore_ascii_case(greeted_as));
        } else {
            evidence |= [
                "STARTTLS",
                "PIPELINING",
                "SIZE",
                "AUTH",
                "8BITMIME",
                "SMTPUTF8",
                "ENHANCEDSTATUSCODES",
                "CHUNKING",
                "DSN",
                "HELP",
            ]
            .iter()
            .any(|name| word.eq_ignore_ascii_case(name));
        }
        if done {
            return Ok(evidence);
        }
    }
    Ok(false)
}

fn text(bytes: &[u8]) -> Option<&str> {
    bytes
        .iter()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t'))
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn ssh_prelude_and_greeting_ambiguity() {
        let mut input = BufReader::new(&b"Authorized users only\r\nSSH-2.0-OpenSSH_9.8\r\n"[..]);
        assert!(
            matches!(read(&mut input, Duration::from_secs(1)).await.unwrap(), Some(Banner::Identified(s)) if s.protocol == ServiceProtocol::Ssh)
        );
        let mut input = BufReader::new(&b"220 ftp.lab.test ready\r\n"[..]);
        assert!(matches!(
            read(&mut input, Duration::from_secs(1)).await.unwrap(),
            Some(Banner::Ready(_))
        ));
        assert!(ssh(b"SSH-9.9-MadeUp\r\n").is_none());
        assert!(ssh(b"SSH-2.0-\r\n").is_none());
        assert!(mysql(b"8.0\0short").is_none());
    }
}
