//! LDAP Root DSE probe, requesting no attributes and performing no bind.

use super::wire;
use crate::model::{ServiceFingerprint, ServiceProtocol};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// LDAPMessage ID 1. SearchRequest: empty base, base scope, no alias deref,
// sizeLimit=1, timeLimit=1, typesOnly=false, (objectClass=*), attributes=1.1.
const SEARCH: &[u8] = b"\x30\x2a\x02\x01\x01\x63\x25\x04\0\x0a\x01\0\x0a\x01\0\x02\x01\x01\x02\x01\x01\x01\x01\0\x87\x0bobjectClass\x30\x05\x04\x031.1";

pub(super) async fn probe(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    stream.write_all(SEARCH).await?;
    // At most one entry and a SearchResultDone for this base-scope search.
    for i in 0..2 {
        let message = read_message(stream).await?;
        match parse_message(&message) {
            Some(Reply::Entry) if i == 0 => continue,
            Some(Reply::Done(code)) => {
                return Ok(Some(ServiceFingerprint::observed(
                    ServiceProtocol::Ldap,
                    99,
                    format!("LDAP Root DSE SearchResultDone (result code {code})"),
                )));
            }
            _ => break,
        }
    }
    Ok(None)
}

async fn read_message(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 6];
    stream.read_exact(&mut header[..2]).await?;
    if header[0] != 0x30 {
        return Err(wire::invalid_data("expected LDAPMessage sequence"));
    }
    let additional = if header[1] < 128 {
        0
    } else {
        usize::from(header[1] & 0x7f)
    };
    if additional > 4 {
        return Err(wire::invalid_data("oversized BER length"));
    }
    stream.read_exact(&mut header[2..2 + additional]).await?;
    let (size, _) = ber_length(&header[1..2 + additional])
        .ok_or_else(|| wire::invalid_data("invalid BER length"))?;
    wire::frame(stream, size, 5, 16 * 1024).await
}

fn ber_length(data: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = data.split_first()?;
    if first < 128 {
        return Some((first as usize, rest));
    }
    let count = usize::from(first & 0x7f);
    if !(1..=4).contains(&count) {
        return None;
    }
    let (bytes, rest) = rest.split_at_checked(count)?;
    let size = bytes.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b));
    Some((size as usize, rest))
}

fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (size, rest) = ber_length(rest)?;
    let (value, rest) = rest.split_at_checked(size)?;
    Some((tag, value, rest))
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Entry,
    Done(u8),
}

fn parse_message(data: &[u8]) -> Option<Reply> {
    let (0x02, [1], rest) = tlv(data)? else {
        return None;
    };
    let (tag, value, controls) = tlv(rest)?;
    if !controls.is_empty() && !matches!(tlv(controls), Some((0xa0, _, []))) {
        return None;
    }
    match tag {
        0x64 => {
            let (0x04, [], rest) = tlv(value)? else {
                return None;
            };
            let (0x30, _, []) = tlv(rest)? else {
                return None;
            };
            Some(Reply::Entry)
        }
        0x65 => {
            let (0x0a, [code @ 0..=127], rest) = tlv(value)? else {
                return None;
            };
            let (0x04, _, rest) = tlv(rest)? else {
                return None;
            };
            let (0x04, _, rest) = tlv(rest)? else {
                return None;
            };
            if !rest.is_empty() && !matches!(tlv(rest), Some((0xa3, _, []))) {
                return None;
            }
            Some(Reply::Done(*code))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ber_lengths_and_reply_correlation() {
        let (0x30, message, []) = tlv(SEARCH).unwrap() else {
            panic!("invalid search message")
        };
        let (0x02, [1], message) = tlv(message).unwrap() else {
            panic!("invalid message ID")
        };
        assert!(matches!(tlv(message), Some((0x63, _, []))));
        assert!(ber_length(b"\x80").is_none());
        assert!(tlv(b"\x30\x84\xff\xff\xff\xff").is_none());
        let valid = b"\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00";
        assert_eq!(parse_message(valid), Some(Reply::Done(0)));
        assert_eq!(parse_message(&valid[..valid.len() - 1]), None);
        let mut wrong_id = *valid;
        wrong_id[2] = 2;
        assert_eq!(parse_message(&wrong_id), None);
    }
}
