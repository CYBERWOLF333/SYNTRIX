//! SMB2 and RDP negotiation only. Do not establish a session or send credentials.

use super::wire;
use crate::model::{ServiceFingerprint, ServiceProtocol};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

const SMB_DIALECTS: &[(u16, &str)] = &[
    (0x0202, "2.0.2"),
    (0x0210, "2.1"),
    (0x0300, "3.0"),
    (0x0302, "3.0.2"),
    (0x0311, "3.1.1"),
];
const SMB_HEADER: usize = 64;

fn smb_negotiate() -> Vec<u8> {
    let mut body = vec![0; SMB_HEADER + 36];
    body[..4].copy_from_slice(b"\xfeSMB");
    body[4..6].copy_from_slice(&64u16.to_le_bytes());
    body[14..16].copy_from_slice(&1u16.to_le_bytes()); // credit request
    body[64..66].copy_from_slice(&36u16.to_le_bytes());
    body[66..68].copy_from_slice(&(SMB_DIALECTS.len() as u16).to_le_bytes());
    body[68..70].copy_from_slice(&1u16.to_le_bytes()); // signing enabled
    body[76..92].copy_from_slice(Uuid::new_v4().as_bytes());
    body.extend(SMB_DIALECTS.iter().flat_map(|(d, _)| d.to_le_bytes()));
    // SMB 3.1.1 requires a preauthentication integrity capabilities context.
    // Contexts start at an 8-byte-aligned offset from the SMB2 header.
    let context = body.len().next_multiple_of(8);
    body.resize(context, 0);
    body[92..96].copy_from_slice(&(context as u32).to_le_bytes());
    body[96..98].copy_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(b"\x01\0\x26\0\0\0\0\0\x01\0\x20\0\x01\0"); // SHA-512 + 32-byte salt
    body.extend_from_slice(Uuid::new_v4().as_bytes());
    body.extend_from_slice(Uuid::new_v4().as_bytes());
    let mut request = (body.len() as u32).to_be_bytes().to_vec();
    request.extend_from_slice(&body);
    request
}

pub(super) async fn smb(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    stream.write_all(&smb_negotiate()).await?;
    let size = stream.read_u32().await?;
    if size >> 24 != 0 {
        return Ok(None);
    }
    let data = wire::frame(stream, size as usize, SMB_HEADER + 8, 16 * 1024).await?;
    Ok(smb_response(&data))
}

fn smb_response(data: &[u8]) -> Option<ServiceFingerprint> {
    let header = data.get(..SMB_HEADER)?;
    if &header[..6] != b"\xfeSMB\x40\0"
        || header[12..14] != [0, 0]
        || header[16] & 1 != 1
        || header[20..32] != [0; 12]
    {
        // SMB2, NEGOTIATE, server flag, no compound command, matching message ID.
        return None;
    }
    let status = u32::from_le_bytes(header[8..12].try_into().ok()?);
    let body = &data[SMB_HEADER..];
    if status != 0 {
        let fixed = body.get(..8)?;
        let count = u32::from_le_bytes(fixed[4..8].try_into().ok()?) as usize;
        return (fixed[..2] == [9, 0] && count <= body.len() - fixed.len()).then(|| {
            ServiceFingerprint::observed(
                ServiceProtocol::Smb,
                95,
                format!("SMB2 NEGOTIATE error (status 0x{status:08x})"),
            )
        });
    }
    let fixed = body.get(..64)?;
    let dialect = u16::from_le_bytes([fixed[4], fixed[5]]);
    let (_, version) = SMB_DIALECTS.iter().find(|(id, _)| *id == dialect)?;
    let offset = usize::from(u16::from_le_bytes([fixed[56], fixed[57]]));
    let length = usize::from(u16::from_le_bytes([fixed[58], fixed[59]]));
    if fixed[..2] != [65, 0]
        || (length > 0 && (offset < SMB_HEADER + 64 || offset + length > data.len()))
    {
        return None;
    }
    if dialect == 0x0311 {
        let context_count = u16::from_le_bytes([fixed[6], fixed[7]]);
        let context_offset = u32::from_le_bytes(fixed[60..64].try_into().ok()?) as usize;
        if !context_offset.is_multiple_of(8)
            || context_offset < (SMB_HEADER + 64).max(offset + length)
        {
            return None;
        }
        smb_preauth_context(data.get(context_offset..)?, context_count)?;
    }
    Some(ServiceFingerprint::observed(
        ServiceProtocol::Smb,
        99,
        format!("SMB2 NEGOTIATE response, dialect {version}"),
    ))
}

fn smb_preauth_context(mut contexts: &[u8], count: u16) -> Option<()> {
    let mut preauth = false;
    for i in 0..count {
        let header = contexts.get(..8)?;
        let size = 8 + usize::from(u16::from_le_bytes([header[2], header[3]]));
        let value = contexts.get(8..size)?;
        if header[..2] == [1, 0] {
            let [1, 0, lo, hi, 1, 0, salt @ ..] = value else {
                return None; // exactly one selected hash algorithm, SHA-512
            };
            if preauth || salt.len() != usize::from(u16::from_le_bytes([*lo, *hi])) {
                return None;
            }
            preauth = true;
        }
        if i + 1 < count {
            contexts = contexts.get(size.next_multiple_of(8)..)?;
        }
    }
    preauth.then_some(())
}

// TPKT + X.224 Connection Request with RDP_NEG_REQ (TLS, NLA, NLA extended).
const RDP_REQUEST: &[u8] = b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0\x0b\0\0\0";

pub(super) async fn rdp(stream: &mut TcpStream) -> io::Result<Option<ServiceFingerprint>> {
    stream.write_all(RDP_REQUEST).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header != [3, 0, 0, 19] {
        return Ok(None);
    }
    let mut body = [0; 15];
    stream.read_exact(&mut body).await?;
    Ok(rdp_response(&body))
}

fn rdp_response(body: &[u8; 15]) -> Option<ServiceFingerprint> {
    // X.224 Connection Confirm, destination reference matches zero source ref.
    if body[..4] != [14, 0xd0, 0, 0] || body[6] != 0 || body[9..11] != [8, 0] {
        return None;
    }
    let value = u32::from_le_bytes(body[11..].try_into().ok()?);
    let evidence = match (body[7], value) {
        (2, 0 | 1 | 2 | 8) => format!("RDP negotiation response (selected protocol 0x{value:02x})"),
        (3, 1..=6) => format!("RDP negotiation failure (code 0x{value:02x})"),
        _ => return None,
    };
    Some(ServiceFingerprint::observed(
        ServiceProtocol::Rdp,
        99,
        evidence,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smb_request_framing_and_response_identity() {
        let request = smb_negotiate();
        assert_eq!(
            u32::from_be_bytes(request[..4].try_into().unwrap()) as usize,
            request.len() - 4
        );
        let ctx = u32::from_le_bytes(request[96..100].try_into().unwrap()) as usize;
        assert_eq!(ctx % 8, 0);
        assert_eq!(&request[4 + ctx..8 + ctx], b"\x01\0\x26\0");

        let mut response = vec![0; 128];
        response[..6].copy_from_slice(b"\xfeSMB\x40\0");
        response[16] = 1;
        response[64] = 65;
        response[68..70].copy_from_slice(&0x0311u16.to_le_bytes());
        assert!(
            smb_response(&response).is_none(),
            "SMB 3.1.1 needs preauthentication context"
        );
        response[70] = 1;
        response[124] = 128;
        response.extend_from_slice(b"\x01\0\x06\0\0\0\0\0\x01\0\0\0\x01\0");
        assert!(smb_response(&response).is_some());
        assert!(smb_response(&response[..response.len() - 1]).is_none());
        response[24] = 1;
        assert!(smb_response(&response).is_none());
    }

    #[test]
    fn rdp_requires_a_negotiation_not_just_tpkt() {
        let valid = b"\x0e\xd0\0\0\x12\x34\0\x02\0\x08\0\x02\0\0\0";
        assert!(rdp_response(valid).is_some());
        let mut wrong = *valid;
        wrong[7] = 0;
        assert!(rdp_response(&wrong).is_none());
    }
}
