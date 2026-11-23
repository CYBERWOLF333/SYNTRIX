//! DNS identification by correlation with a non-recursive root NS query.

use super::wire;
use crate::model::{ServiceFingerprint, ServiceProtocol};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(crate) const QUERY: &[u8] = b"\x53\x59\0\0\0\x01\0\0\0\0\0\0\0\0\x02\0\x01";

pub(super) async fn tcp(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    let mut request = (QUERY.len() as u16).to_be_bytes().to_vec();
    request.extend_from_slice(QUERY);
    stream.write_all(&request).await?;
    let size = stream.read_u16().await? as usize;
    let message = wire::frame(stream, size, QUERY.len(), 16 * 1024).await?;
    Ok(identify(&message))
}

pub(crate) fn identify(data: &[u8]) -> Option<ServiceFingerprint> {
    let head = data.get(..12)?;
    // Same transaction ID, QR=1, opcode=QUERY, reserved Z=0, one question.
    if head[..2] != QUERY[..2]
        || head[2] & 0xf8 != 0x80
        || head[3] & 0x40 != 0
        || head[4..6] != [0, 1]
        || data.get(12..QUERY.len())? != &QUERY[12..]
    {
        return None;
    }
    let records: usize = head[6..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p) as usize)
        .sum();
    let mut pos = QUERY.len();
    // A root owner name plus fixed RR fields occupies at least 11 bytes.
    if records > (data.len() - pos) / 11 {
        return None;
    }
    for _ in 0..records {
        pos = name_end(data, pos)?;
        let rr = data.get(pos..pos + 10)?;
        pos += 10 + u16::from_be_bytes([rr[8], rr[9]]) as usize;
        if pos > data.len() {
            return None;
        }
    }
    if pos != data.len() {
        return None;
    }
    Some(ServiceFingerprint::observed(
        ServiceProtocol::Dns,
        99,
        format!(
            "DNS reply matched transaction and root NS question (RCODE {})",
            head[3] & 0x0f
        ),
    ))
}

/// Skip a possibly compressed owner name; bound label count, expanded length,
/// and require references to previously encoded bytes (never forward or cyclic).
fn name_end(data: &[u8], mut pos: usize) -> Option<usize> {
    let mut end = None;
    let mut limit = data.len();
    let mut length = 0;
    for _ in 0..128 {
        let label = *data.get(pos).filter(|_| pos < limit)?;
        match label {
            0 => return (length < 255).then_some(end.unwrap_or(pos + 1)),
            1..=63 => {
                length += 1 + label as usize;
                pos += 1 + label as usize;
                if length >= 255 || pos >= limit {
                    return None;
                }
            }
            0xc0..=0xff => {
                let low = *data.get(pos + 1).filter(|_| pos + 1 < limit)?;
                let at = usize::from(u16::from_be_bytes([label & 0x3f, low]));
                if !(12..pos).contains(&at) {
                    return None;
                }
                end.get_or_insert(pos + 2);
                limit = pos;
                pos = at;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_correlated_question_and_framing() {
        let mut response = QUERY.to_vec();
        assert!(identify(&response).is_none());
        response[2..4].copy_from_slice(&[0x84, 0x05]);
        assert!(
            identify(&response).is_some(),
            "refusal can identify DNS too"
        );
        response[0] ^= 1;
        assert!(identify(&response).is_none());
        response[0] ^= 1;
        response[14] = 1;
        assert!(identify(&response).is_none());
        response[14] = 2;
        response[7] = 1;
        assert!(identify(&response).is_none());
        response.extend_from_slice(b"\xc0\x0c\0\x02\0\x01\0\0\0\0\0\x02\xc0\x0c");
        assert!(identify(&response).is_some());
        response[18] = 17; // self-reference
        assert!(identify(&response).is_none());
    }
}
