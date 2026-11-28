//! External reference links for a finding.
//!
//! Advisory links point at authoritative records. Exploit-research links are
//! *search queries* against public databases: SYNTRIX does not claim that an
//! exploit or module exists, does not download or run exploit code, and the
//! intelligence cache keeps its policy of not storing exploit-tagged URLs.

use crate::intel::model::normalize_cve;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// Authoritative vulnerability record (NVD, CVE.org, vendor, KEV).
    Advisory,
    /// A search in a public exploit/module database; availability unverified.
    ExploitResearch,
}

#[derive(Debug, Clone, Serialize)]
pub struct Link {
    pub kind: LinkKind,
    pub label: &'static str,
    pub url: String,
}

/// Authoritative advisory links for a CVE identifier.
pub fn advisories(id: &str) -> Vec<Link> {
    let Some(cve) = normalize_cve(id) else {
        return vec![];
    };
    vec![
        Link {
            kind: LinkKind::Advisory,
            label: "NVD",
            url: format!("https://nvd.nist.gov/vuln/detail/{cve}"),
        },
        Link {
            kind: LinkKind::Advisory,
            label: "CVE.org",
            url: format!("https://www.cve.org/CVERecord?id={cve}"),
        },
    ]
}

/// Public exploit-research searches for a CVE identifier.
pub fn exploit_research(id: &str) -> Vec<Link> {
    let Some(cve) = normalize_cve(id) else {
        return vec![];
    };
    let number = cve.trim_start_matches("CVE-");
    vec![
        Link {
            kind: LinkKind::ExploitResearch,
            label: "Exploit-DB search",
            url: format!("https://www.exploit-db.com/search?cve={number}"),
        },
        Link {
            kind: LinkKind::ExploitResearch,
            label: "Metasploit modules (Rapid7 DB)",
            url: format!("https://www.rapid7.com/db/?q={cve}&type=metasploit"),
        },
        Link {
            kind: LinkKind::ExploitResearch,
            label: "GitHub code search",
            url: format!("https://github.com/search?q={cve}&type=repositories"),
        },
    ]
}

/// All links for a finding identifier: advisories first, then research.
pub fn all(id: &str) -> Vec<Link> {
    let mut links = advisories(id);
    links.extend(exploit_research(id));
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_links_only_for_valid_cve_ids() {
        assert!(all("tls.leaf_expired").is_empty());
        assert!(all("CVE-2021-41773; rm -rf").is_empty());
        let links = all("cve-2021-41773");
        assert_eq!(
            links[0].url,
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
        );
        assert!(
            links
                .iter()
                .any(|l| l.url == "https://www.exploit-db.com/search?cve=2021-41773")
        );
        assert_eq!(
            links
                .iter()
                .filter(|l| l.kind == LinkKind::ExploitResearch)
                .count(),
            3
        );
    }
}
