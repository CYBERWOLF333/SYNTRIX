//! Database service probes. No login, key access, or database enumeration.

use super::wire;
use crate::model::{ServiceFingerprint, ServiceProtocol};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub(super) async fn redis(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    stream.write_all(b"*1\r\n$4\r\nPING\r\n").await?;
    let mut reader = BufReader::new(stream);
    let line = wire::line(&mut reader, 512).await?;
    let (confidence, evidence) = match line.as_slice() {
        b"+PONG\r\n" => (99, "RESP PONG reply to Redis PING"),
        b"-NOAUTH Authentication required.\r\n" => (92, "RESP NOAUTH reply to Redis PING"),
        line if line.starts_with(b"-DENIED Redis is running in protected mode")
            && line.ends_with(b"\r\n") =>
        {
            (92, "RESP Redis protected-mode reply")
        }
        _ => return Ok(None),
    };
    Ok(Some(ServiceFingerprint::observed(
        ServiceProtocol::Redis,
        confidence,
        evidence,
    )))
}

pub(super) async fn postgres(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    // PostgreSQL SSLRequest: length 8 and request code 80877103.
    stream
        .write_all(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
        .await?;
    let mut reply = [0; 2];
    let len = stream.read(&mut reply).await?;
    let description = match &reply[..len] {
        b"S" => "PostgreSQL SSLRequest reply S (TLS offered)",
        b"N" => "PostgreSQL SSLRequest reply N (TLS declined)",
        _ => return Ok(None),
    };
    // This normal pre-authentication reply is only a single byte, so it is
    // weaker evidence than a framed response. Do not send a StartupMessage.
    Ok(Some(ServiceFingerprint::observed(
        ServiceProtocol::Postgresql,
        65,
        description,
    )))
}

const OP_MSG: u32 = 2013;
const HELLO_ID: u32 = 0x5359_4e58;

fn mongo_hello() -> Vec<u8> {
    let fields = b"\x10hello\0\x01\x00\x00\x00\x02$db\0\x06\x00\x00\x00admin\0\0";
    let doc_len = 4 + fields.len() as u32;
    let header = [21 + doc_len, HELLO_ID, 0, OP_MSG, 0];
    let mut request: Vec<u8> = header.into_iter().flat_map(u32::to_le_bytes).collect();
    request.push(0); // OP_MSG body section (kind 0).
    request.extend_from_slice(&doc_len.to_le_bytes());
    request.extend_from_slice(fields);
    request
}

pub(super) async fn mongodb(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    stream.write_all(&mongo_hello()).await?;
    let mut header = [0; 16];
    stream.read_exact(&mut header).await?;
    if header[8..12] != HELLO_ID.to_le_bytes() || header[12..16] != OP_MSG.to_le_bytes() {
        return Ok(None);
    }
    let size = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    let body = wire::frame(stream, size.saturating_sub(header.len()), 10, 64 * 1024).await?;
    Ok(mongo_response(&body).then(|| {
        ServiceFingerprint::observed(
            ServiceProtocol::Mongodb,
            99,
            "Correlated MongoDB OP_MSG hello response",
        )
    }))
}

fn mongo_response(body: &[u8]) -> bool {
    // No checksum, exhaust, or document sequence was requested. Require one
    // BSON body and a numeric `ok` result, including a well-formed command error.
    let Some(doc) = body.strip_prefix(&[0; 5]) else {
        return false;
    };
    let Some((mut fields, [])) = bson_document(doc) else {
        return false;
    };
    let mut ok = false;
    while let Some((&ty, rest)) = fields.split_first() {
        let Some(nul) = rest.iter().position(|&b| b == 0) else {
            return false;
        };
        let (key, value) = (&rest[..nul], &rest[nul + 1..]);
        let Some(len) = bson_value_len(ty, value) else {
            return false;
        };
        let Some((value, tail)) = value.split_at_checked(len) else {
            return false;
        };
        if key == b"ok" {
            if ok
                || !matches!(
                    (ty, value),
                    (1, b"\0\0\0\0\0\0\0\0" | b"\0\0\0\0\0\0\xf0\x3f")
                        | (0x10, b"\0\0\0\0" | b"\x01\0\0\0")
                        | (0x12, b"\0\0\0\0\0\0\0\0" | b"\x01\0\0\0\0\0\0\0")
                )
            {
                return false;
            }
            ok = true;
        }
        fields = tail;
    }
    ok
}

fn bson_document(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let size = bson_size(data)?;
    let (doc, tail) = data.split_at_checked(size)?;
    Some((doc.get(4..)?.strip_suffix(b"\0")?, tail))
}

fn bson_size(data: &[u8]) -> Option<usize> {
    usize::try_from(i32::from_le_bytes(data.get(..4)?.try_into().ok()?)).ok()
}

fn bson_value_len(ty: u8, value: &[u8]) -> Option<usize> {
    match ty {
        0x01 | 0x09 | 0x11 | 0x12 => Some(8), // double, datetime, timestamp, int64
        0x02 => {
            // string
            let size = bson_size(value)?.checked_add(4)?;
            value.get(4..size)?.strip_suffix(b"\0")?;
            Some(size)
        }
        0x03 | 0x04 => Some(value.len() - bson_document(value)?.1.len()), // document, array
        0x05 => bson_size(value)?.checked_add(5), // binary (length and subtype)
        0x07 => Some(12),                         // ObjectId
        0x08 if matches!(value.first(), Some(0 | 1)) => Some(1),
        0x0a | 0x7f | 0xff => Some(0), // null, MaxKey, MinKey
        0x10 => Some(4),               // int32
        0x13 => Some(16),              // decimal128
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mongo_requires_well_formed_command_result() {
        let hello = mongo_hello();
        assert_eq!(
            u32::from_le_bytes(hello[..4].try_into().unwrap()) as usize,
            hello.len()
        );
        let reply = b"\0\0\0\0\0\x0d\0\0\0\x10ok\0\x01\0\0\0\0";
        assert!(mongo_response(reply));
        assert!(!mongo_response(&reply[..reply.len() - 1]));
        let mut malformed = *reply;
        malformed[16] = 4;
        assert!(!mongo_response(&malformed));
    }
}
