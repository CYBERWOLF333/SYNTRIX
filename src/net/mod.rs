//! Low-level networking helpers shared by the engines.

pub mod dns;
pub mod targets;

/// Safe, bounded display of untrusted wire bytes. Escape everything but printable ASCII.
pub fn preview_bytes(data: &[u8], max: usize) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for &b in data.iter().take(max) {
        match b {
            0x20..=0x7e => s.push(b as char),
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            _ => {
                let _ = write!(s, "\\x{b:02x}");
            }
        }
    }
    if data.len() > max {
        s.push('…');
    }
    s
}
