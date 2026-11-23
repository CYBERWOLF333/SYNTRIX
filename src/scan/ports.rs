//! Port specifications and built-in port profiles.
//!
//! Syntax: comma-separated list of ports, ranges and profile names, e.g.
//! `22,80,443`, `1-1024`, `top100,8000-8100`, `common`, `all` (or `-`).

use anyhow::{Result, bail};

/// 100 frequently exposed TCP services.
pub const TOP_100_TCP: &[u16] = &[
    7, 21, 22, 23, 25, 26, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 179, 199,
    389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 636, 646, 873, 990,
    993, 995, 1025, 1026, 1027, 1080, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2049, 2121,
    2375, 3000, 3128, 3268, 3306, 3389, 4899, 5000, 5060, 5432, 5601, 5631, 5666, 5800, 5900, 5985,
    6000, 6379, 6443, 7001, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200, 9443,
    9999, 10000, 11211, 27017, 32768, 49152, 49153, 49154, 49155, 49156, 49157, 50000,
];

/// Additional commonly exposed TCP services (databases, management planes,
/// message brokers, container/orchestration APIs, admin consoles).
const COMMON_EXTRA_TCP: &[u16] = &[
    9, 13, 17, 19, 20, 37, 49, 82, 83, 84, 85, 464, 497, 512, 593, 691, 749, 902, 989, 1028, 1029,
    1194, 1241, 1311, 1434, 1443, 1583, 1830, 2001, 2082, 2083, 2086, 2087, 2095, 2096, 2181, 2222,
    2376, 2379, 2380, 2483, 2484, 2717, 3001, 3260, 3269, 3299, 3333, 3690, 3986, 4000, 4040, 4369,
    4443, 4444, 4505, 4506, 4567, 4848, 5001, 5002, 5009, 5051, 5101, 5190, 5222, 5269, 5357, 5433,
    5555, 5672, 5673, 5901, 5902, 5938, 5984, 5986, 6001, 6080, 6513, 6514, 6646, 6667, 7000, 7002,
    7070, 7077, 7199, 7443, 7474, 7547, 7777, 8001, 8002, 8010, 8020, 8042, 8060, 8069, 8086, 8088,
    8089, 8090, 8091, 8096, 8118, 8123, 8161, 8180, 8181, 8200, 8222, 8280, 8281, 8333, 8384, 8400,
    8500, 8530, 8531, 8545, 8649, 8686, 8761, 8834, 8880, 8883, 8899, 8983, 9001, 9002, 9042, 9043,
    9050, 9060, 9080, 9091, 9092, 9093, 9094, 9160, 9300, 9418, 9500, 9600, 9800, 9876, 9990, 9993,
    10001, 10050, 10051, 10250, 10255, 10443, 11000, 11300, 15672, 16010, 16992, 16993, 18080,
    18081, 19000, 19999, 20000, 25565, 27018, 27019, 28017, 30000, 32400, 37777, 44818, 47001,
    50070, 50075, 51106, 54321, 55553, 61616,
];

/// UDP services for which SYNTRIX has protocol-aware probes, plus common extras.
pub const COMMON_UDP: &[u16] = &[
    53, 67, 69, 111, 123, 137, 138, 161, 162, 500, 514, 520, 623, 1194, 1434, 1900, 4500, 5060,
    5353, 11211,
];

/// The `common` TCP profile: top-100 plus extras, sorted and deduplicated.
pub fn common_tcp() -> Vec<u16> {
    let mut v: Vec<u16> = TOP_100_TCP
        .iter()
        .chain(COMMON_EXTRA_TCP)
        .copied()
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Parse a port specification into a sorted, deduplicated list.
pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let mut out: Vec<u16> = Vec::new();
    for tok in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        match tok.to_ascii_lowercase().as_str() {
            "top100" => out.extend_from_slice(TOP_100_TCP),
            "common" => out.extend(common_tcp()),
            "common-udp" => out.extend_from_slice(COMMON_UDP),
            "all" | "-" => out.extend(1..=u16::MAX),
            _ => {
                if let Some((a, b)) = tok.split_once('-') {
                    let start = if a.is_empty() { 1 } else { parse_one(a)? };
                    let end = if b.is_empty() {
                        u16::MAX
                    } else {
                        parse_one(b)?
                    };
                    if start > end {
                        bail!("invalid port range {tok}: start > end");
                    }
                    out.extend(start..=end);
                } else {
                    out.push(parse_one(tok)?);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        bail!("port specification '{spec}' selects no ports");
    }
    Ok(out)
}

fn parse_one(s: &str) -> Result<u16> {
    match s.trim().parse::<u32>() {
        Ok(0) => bail!("port 0 is not scannable"),
        Ok(p) if p <= 65535 => Ok(p as u16),
        _ => bail!("invalid port: {s}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        assert_eq!(parse_ports("80,22,80").unwrap(), vec![22, 80]);
        assert_eq!(parse_ports("1-5").unwrap(), vec![1, 2, 3, 4, 5]);
        assert_eq!(parse_ports("65530-").unwrap().len(), 6);
        assert_eq!(parse_ports("all").unwrap().len(), 65535);
        assert_eq!(parse_ports("-").unwrap().len(), 65535);
        assert_eq!(parse_ports("top100").unwrap().len(), 100);
        let c = parse_ports("common,1-3").unwrap();
        assert!(c.len() > 250 && c.starts_with(&[1, 2, 3]));
    }

    #[test]
    fn errors() {
        for bad in ["0", "70000", "10-5", "abc", "", " , "] {
            assert!(parse_ports(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn top100_unique() {
        let mut v = TOP_100_TCP.to_vec();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), TOP_100_TCP.len());
    }
}
