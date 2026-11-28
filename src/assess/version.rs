//! Version ordering for explicitly supported upstream release formats.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::ops::{Bound, RangeBounds};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionScheme {
    /// Exactly `major.minor.patch` (not an assumption that a missing patch is zero).
    DottedTriplet,
    /// Exactly `major.minorpN`, as used for OpenSSH portable releases.
    OpensshPortable,
    /// `major.minor` or `major.minor.patch` for products whose initial
    /// release omits the patch number (Exim 4.92 precedes 4.92.1).
    DottedRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Version([u32; 3]);

impl VersionScheme {
    pub(super) fn parse(self, version: &str) -> Option<Version> {
        if version.len() > 40 {
            return None;
        }
        let (major, rest) = version.split_once('.')?;
        if self == Self::DottedRelease {
            let (minor, patch) = match rest.split_once('.') {
                Some((minor, patch)) => (minor, component(patch)?),
                None => (rest, 0),
            };
            return Some(Version([component(major)?, component(minor)?, patch]));
        }
        let (minor, patch) = rest.split_once(match self {
            Self::DottedTriplet => '.',
            Self::OpensshPortable => 'p',
            Self::DottedRelease => unreachable!(),
        })?;
        let patch = component(patch)?;
        if self == Self::OpensshPortable && patch == 0 {
            return None;
        }
        Some(Version([component(major)?, component(minor)?, patch]))
    }

    pub(super) fn exact_cpe(self, version: &str, update: &str) -> Option<Version> {
        match self {
            Self::DottedTriplet | Self::DottedRelease if update == "*" => self.parse(version),
            // The CPE dictionary represents a portable release such as 9.8p1
            // as version=9.8 and update=p1. Do not match the native 9.8 release.
            Self::OpensshPortable if update.starts_with('p') => {
                self.parse(&format!("{version}{update}"))
            }
            _ => None,
        }
    }

    pub(super) fn cpe_version(self, version: &str) -> String {
        match self {
            Self::DottedTriplet | Self::DottedRelease => format!("{version}:*"),
            Self::OpensshPortable => version.replacen('p', ":p", 1),
        }
    }
}

fn component(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// Bounds in terms of upstream versions. At most one bound may be set per end.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRange {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_including: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_excluding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_including: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_excluding: Option<String>,
}

pub(super) struct Interval(Bound<Version>, Bound<Version>);

impl Interval {
    pub(super) fn exact(version: Version) -> Self {
        Self(Bound::Included(version), Bound::Included(version))
    }

    pub(super) fn contains(&self, version: Version) -> bool {
        (self.0, self.1).contains(&version)
    }
}

impl VersionRange {
    pub(super) fn compile(&self, scheme: VersionScheme) -> Result<Interval> {
        use Bound::{Excluded, Included, Unbounded};
        let parse = |v: &str| {
            scheme
                .parse(v)
                .ok_or_else(|| anyhow::anyhow!("invalid release version {v:?} for {scheme:?}"))
        };
        let bound = |inc: Option<&str>, exc: Option<&str>| match (inc, exc) {
            (Some(v), None) => Ok(Included(parse(v)?)),
            (None, Some(v)) => Ok(Excluded(parse(v)?)),
            (None, None) => Ok(Unbounded),
            _ => anyhow::bail!("inclusive and exclusive bounds on the same end"),
        };
        let start = bound(
            self.start_including.as_deref(),
            self.start_excluding.as_deref(),
        )?;
        let end = bound(self.end_including.as_deref(), self.end_excluding.as_deref())?;
        ensure!(
            match (start, end) {
                (Unbounded, Unbounded) => false,
                (Unbounded, _) | (_, Unbounded) => true,
                (Included(lo), Included(hi)) => lo <= hi,
                (Included(lo) | Excluded(lo), Included(hi) | Excluded(hi)) => lo < hi,
            },
            "empty, reversed, or completely unbounded version range"
        );
        Ok(Interval(start, end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use VersionScheme::{DottedTriplet, OpensshPortable};

    #[test]
    fn supported_format_comparison_is_numeric_and_does_not_invent_precision() {
        assert!(DottedTriplet.parse("2.4.9").unwrap() < DottedTriplet.parse("2.4.10").unwrap());
        assert!(OpensshPortable.parse("9.8p2").unwrap() < OpensshPortable.parse("9.8p10").unwrap());
        assert!(
            OpensshPortable.parse("9.9p10").unwrap() < OpensshPortable.parse("10.0p1").unwrap()
        );
        for bad in [
            "2.4",
            "2.4.10-rc1",
            "2.4.10+vendor",
            "2.4.10.0",
            " 2.4.10",
            "2.04.10",
            "2.4.4294967296",
        ] {
            assert!(DottedTriplet.parse(bad).is_none(), "{bad}");
        }
        for bad in ["9.8", "9.8p0", "9.8p1 Debian-5", "9.8p1-rc", "9.8.1"] {
            assert!(OpensshPortable.parse(bad).is_none(), "{bad}");
        }
        let r = VersionScheme::DottedRelease;
        assert_eq!(r.parse("4.92"), r.parse("4.92.0"));
        assert!(r.parse("4.91").unwrap() < r.parse("4.92").unwrap());
        assert!(r.parse("4.92").unwrap() < r.parse("4.92.1").unwrap());
        for bad in ["4", "4.92.1.2", "4.92-rc1", "4.092", " 4.92"] {
            assert!(r.parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn matches_exact_and_every_boundary_type() {
        let cases = [
            (
                r#"{"start_including":"2.4.9","end_excluding":"2.4.11"}"#,
                [false, true, true, false, false],
            ),
            (
                r#"{"start_excluding":"2.4.9","end_including":"2.4.11"}"#,
                [false, false, true, true, false],
            ),
            (
                r#"{"end_including":"2.4.9"}"#,
                [true, true, false, false, false],
            ),
            (
                r#"{"start_including":"2.4.11"}"#,
                [false, false, false, true, true],
            ),
            (
                r#"{"start_including":"2.4.10","end_including":"2.4.10"}"#,
                [false, false, true, false, false],
            ),
        ];
        for (range, expected) in cases {
            let spec: VersionRange = serde_json::from_str(range).unwrap();
            let interval = spec.compile(DottedTriplet).unwrap();
            let observed = ["2.4.8", "2.4.9", "2.4.10", "2.4.11", "2.4.12"];
            assert_eq!(
                observed.map(|v| interval.contains(DottedTriplet.parse(v).unwrap())),
                expected,
                "{range}"
            );
        }
        let v = OpensshPortable.parse("9.8p1").unwrap();
        assert_eq!(OpensshPortable.exact_cpe("9.8", "p1"), Some(v));
        assert_eq!(OpensshPortable.exact_cpe("9.8", "-"), None);
        assert_eq!(OpensshPortable.exact_cpe("9.8p1", "*"), None);
        assert_eq!(DottedTriplet.exact_cpe("2.4.11", "rc1"), None);
        assert!(Interval::exact(v).contains(v));
        assert!(!Interval::exact(v).contains(OpensshPortable.parse("9.8p2").unwrap()));
    }

    #[test]
    fn rejects_ambiguous_invalid_and_empty_intervals() {
        for range in [
            r#"{}"#,
            r#"{"start_including":"2.4.0","start_excluding":"2.4.1"}"#,
            r#"{"end_including":"2.4.4","end_excluding":"2.4.5"}"#,
            r#"{"start_including":"2.4.10","end_excluding":"2.4.9"}"#,
            r#"{"start_excluding":"2.4.9","end_including":"2.4.9"}"#,
            r#"{"start_including":"2.4"}"#,
        ] {
            let spec: VersionRange = serde_json::from_str(range).unwrap();
            assert!(spec.compile(DottedTriplet).is_err(), "{range}");
        }
    }
}
