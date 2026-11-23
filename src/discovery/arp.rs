//! ARP-layer evidence from the kernel neighbour table (`/proc/net/arp`).
//!
//! Sending raw ARP requests requires CAP_NET_RAW. Instead, SYNTRIX lets the
//! kernel resolve on-link targets as a side effect of the ICMP/TCP probes and
//! then reads complete (`ATF_COM`) entries. A complete entry proves that the
//! address answered ARP recently, i.e. the host is present on the local link.

use std::collections::HashMap;
use std::net::Ipv4Addr;

const ATF_COM: u32 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub device: String,
}

pub fn read_table() -> std::io::Result<HashMap<Ipv4Addr, Neighbor>> {
    Ok(parse(&std::fs::read_to_string("/proc/net/arp")?))
}

pub fn parse(text: &str) -> HashMap<Ipv4Addr, Neighbor> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let (Ok(ip), Some(flags)) = (
            f[0].parse::<Ipv4Addr>(),
            u32::from_str_radix(f[2].trim_start_matches("0x"), 16).ok(),
        ) else {
            continue;
        };
        let mac = f[3].to_ascii_lowercase();
        if flags & ATF_COM == 0 || mac == "00:00:00:00:00:00" {
            continue;
        }
        out.insert(
            ip,
            Neighbor {
                ip,
                mac,
                device: f[5].to_string(),
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_complete_entries_only() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n\
                 172.21.128.1     0x1         0x2         00:15:5D:70:3F:9A     *        eth0\n\
                 172.21.128.9     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
                 garbage line\n";
        let m = parse(t);
        assert_eq!(m.len(), 1);
        let n = &m[&"172.21.128.1".parse().unwrap()];
        assert_eq!(n.mac, "00:15:5d:70:3f:9a");
        assert_eq!(n.device, "eth0");
    }
}
