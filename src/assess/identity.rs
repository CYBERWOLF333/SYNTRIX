//! Derive a candidate application identity only from explicit protocol evidence.

use super::model::{Build, ReleaseSource};
use super::version::{Version, VersionScheme};
use crate::model::{HttpFingerprint, ServiceFingerprint, ServiceProtocol};

pub(super) struct Release<'a> {
    pub product_key: &'static str,
    pub scheme: VersionScheme,
    pub version: Version,
    pub version_text: &'a str,
    pub advertisement: &'a str,
    pub source: ReleaseSource,
    pub confidence_ceiling: u8,
    pub build: Build,
}

impl Release<'_> {
    pub(super) fn cpe(&self) -> String {
        // Unobserved CPE attributes remain unspecified.
        format!(
            "cpe:2.3:a:{}:{}:*:*:*:*:*:*",
            self.product_key,
            self.scheme.cpe_version(self.version_text)
        )
    }
}

/// Platform comments that upstream builds print themselves.
const UPSTREAM_PLATFORMS: &[&str] = &["Unix", "Win32", "Win64"];
/// Distribution package markers. Packages may carry backported fixes, so a
/// version match on these builds is never stronger than "potential".
const DISTRIBUTIONS: &[&str] = &[
    "Ubuntu",
    "Debian",
    "Red Hat",
    "Red Hat Enterprise Linux",
    "CentOS",
    "Fedora",
    "Rocky Linux",
    "AlmaLinux",
    "Amazon",
    "Amazon Linux",
    "Oracle",
    "SUSE",
    "openSUSE",
    "Raspbian",
    "Alpine",
    "Gentoo",
    "Arch Linux",
    "FreeBSD",
    "Mageia",
];

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
}

/// Parse `Product/version[ (Platform)][ Module/version...]`.
fn server_header(header: &str) -> Option<(&str, &str, Build)> {
    let (first, rest) = header.split_once(' ').unwrap_or((header, ""));
    let (product, version) = first.split_once('/')?;
    let rest = rest.trim_start();
    let (build, trailing) = if let Some(comment) = rest.strip_prefix('(') {
        let (platform, trailing) = comment.split_once(')')?;
        let build = if UPSTREAM_PLATFORMS.contains(&platform) {
            Build::Upstream
        } else if DISTRIBUTIONS.contains(&platform) {
            Build::Distribution(platform.to_owned())
        } else {
            return None;
        };
        (build, trailing.trim_start())
    } else {
        (Build::Upstream, rest)
    };
    // Trailing module tokens are allowed only after a recognized platform
    // comment; otherwise the header may belong to a different product.
    if !trailing.is_empty() {
        if rest == trailing {
            return None;
        }
        for module in trailing.split(' ') {
            let (name, ver) = module.split_once('/')?;
            if !token(name) || !token(ver) {
                return None;
            }
        }
    }
    Some((product, version, build))
}

pub(super) fn release(service: &ServiceFingerprint) -> Option<Release<'_>> {
    use ReleaseSource::*;
    use VersionScheme::*;
    let (product_key, scheme, version_text, advertisement, source, confidence_ceiling, build) =
        match service.protocol {
            ServiceProtocol::Http | ServiceProtocol::Https => {
                let http = http(service)?;
                // Do not attribute a backend from a forwarded or conflicting header.
                if http
                    .headers
                    .keys()
                    .any(|name| name.eq_ignore_ascii_case("via"))
                {
                    return None;
                }
                let mut servers = http
                    .headers
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("server"));
                let [advertisement] = servers.next()?.1.as_slice() else {
                    return None;
                };
                if servers.next().is_some() || advertisement.len() > 128 {
                    return None;
                }
                let (product, version, build) = server_header(advertisement)?;
                let key = if product.eq_ignore_ascii_case("Apache") {
                    "apache:http_server"
                } else if product.eq_ignore_ascii_case("nginx") {
                    "f5:nginx"
                } else if product.eq_ignore_ascii_case("lighttpd") {
                    "lighttpd:lighttpd"
                } else {
                    return None;
                };
                (
                    key,
                    DottedTriplet,
                    version,
                    advertisement.as_str(),
                    HttpServerHeader,
                    60,
                    build,
                )
            }
            ServiceProtocol::Ssh => {
                let banner = service.banner.as_deref()?;
                let ("2.0", remainder) = ssh_identification(banner)? else {
                    return None;
                };
                let software = remainder.strip_prefix("OpenSSH_")?;
                // RFC 4253: softwareversion SP comments. Comments carry the
                // distribution package revision, e.g. `Ubuntu-3ubuntu13.5`.
                let (version, build) = match software.split_once(' ') {
                    None => (software, Build::Upstream),
                    Some((version, comment)) => {
                        let vendor = comment.split(['-', ' ']).next().unwrap_or("");
                        if comment.len() > 96
                            || !DISTRIBUTIONS.iter().any(|d| d.eq_ignore_ascii_case(vendor))
                        {
                            return None;
                        }
                        (version, Build::Distribution(comment.to_owned()))
                    }
                };
                (
                    "openbsd:openssh",
                    OpensshPortable,
                    version,
                    banner,
                    SshIdentification,
                    75,
                    build,
                )
            }
            ServiceProtocol::Mysql => {
                // A bare MySQL protocol version cannot distinguish MySQL, MariaDB,
                // compatible servers or proxies. Require an explicit MariaDB token.
                let advertised = service.version.as_deref()?;
                let release = advertised.strip_suffix("-MariaDB")?;
                let release = release.strip_prefix("5.5.5-").unwrap_or(release);
                (
                    "mariadb:mariadb",
                    DottedTriplet,
                    release,
                    advertised,
                    MysqlGreeting,
                    75,
                    Build::Upstream,
                )
            }
            ServiceProtocol::Ftp => {
                let banner = service.banner.as_deref()?;
                let (key, version) = ftp_greeting(banner)?;
                (
                    key,
                    DottedTriplet,
                    version,
                    banner,
                    FtpGreeting,
                    70,
                    Build::Upstream,
                )
            }
            ServiceProtocol::Smtp => {
                let banner = service.banner.as_deref()?;
                let version = exim_greeting(banner)?;
                (
                    "exim:exim",
                    DottedRelease,
                    version,
                    banner,
                    SmtpGreeting,
                    70,
                    Build::Upstream,
                )
            }
            _ => return None,
        };
    Some(Release {
        product_key,
        scheme,
        version: scheme.parse(version_text)?,
        version_text,
        advertisement,
        source,
        confidence_ceiling,
        build,
    })
}

/// `220 (vsFTPd 3.0.3)` or `220 ProFTPD 1.3.5 Server (name) [addr]`.
fn ftp_greeting(banner: &str) -> Option<(&'static str, &str)> {
    let text = banner.strip_prefix("220")?.trim_start_matches([' ', '-']);
    if let Some(inner) = text.strip_prefix("(vsFTPd ") {
        let version = inner.strip_suffix(')')?;
        return Some(("vsftpd_project:vsftpd", version));
    }
    if let Some(rest) = text.strip_prefix("ProFTPD ") {
        let (version, tail) = rest.split_once(' ')?;
        return tail
            .starts_with("Server")
            .then_some(("proftpd:proftpd", version));
    }
    None
}

/// `220 host ESMTP Exim 4.92 Mon, 01 Jan 2024 ...`.
fn exim_greeting(banner: &str) -> Option<&str> {
    let text = banner.strip_prefix("220")?;
    let (_, rest) = text.split_once(" ESMTP Exim ")?;
    let version = rest.split(' ').next()?;
    // Exim release numbers are digits and dots; a trailing `#n` build tag is not a version.
    version
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.')
        .then_some(version)
}

pub(super) fn http(service: &ServiceFingerprint) -> Option<&HttpFingerprint> {
    let coherent = match service.protocol {
        ServiceProtocol::Http => service.tls.is_none(),
        ServiceProtocol::Https => service.tls.is_some(),
        _ => false,
    };
    let http = service.http.as_ref()?;
    (coherent
        && matches!(http.version.as_str(), "HTTP/1.0" | "HTTP/1.1")
        && matches!(http.status_code, 101 | 200..=599))
    .then_some(http)
}

pub(super) fn ssh_identification(banner: &str) -> Option<(&str, &str)> {
    if banner.len() > 255 || !banner.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return None;
    }
    let (protocol, remainder) = banner.strip_prefix("SSH-")?.split_once('-')?;
    (matches!(protocol, "1.3" | "1.5" | "1.99" | "2.0")
        && remainder
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_graphic))
    .then_some((protocol, remainder))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn derives_only_unambiguous_http_identity() {
        let mut service = ServiceFingerprint::observed(ServiceProtocol::Http, 100, "test response");
        service.http = Some(HttpFingerprint {
            version: "HTTP/1.1".into(),
            status_code: 200,
            headers: BTreeMap::new(),
        });
        let server = |s: &mut ServiceFingerprint, values: &[&str]| {
            s.http.as_mut().unwrap().headers.insert(
                "server".into(),
                values.iter().map(|v| v.to_string()).collect(),
            );
        };
        server(&mut service, &["Apache/2.4.57 (Unix)"]);
        assert_eq!(
            release(&service).unwrap().cpe(),
            "cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*"
        );
        server(&mut service, &["Apache/2.4.57", "nginx/1.5.2"]);
        assert!(release(&service).is_none());
        server(&mut service, &["Apache/2.4.57 (Ubuntu)"]);
        let ubuntu = release(&service).unwrap();
        assert_eq!(ubuntu.build, Build::Distribution("Ubuntu".into()));
        server(&mut service, &["Apache/2.4.57 (Debian) OpenSSL/3.0.11"]);
        assert!(release(&service).is_some());
        for text in [
            "Apache/2.4",
            "Apache/2.4.57 (Hacked)",
            "Apache/2.4.57-rc1",
            "Proxy Apache/2.4.57",
            "Apache-Coyote/2.4.57",
            "Apache/2.4.57 other/1.0",
        ] {
            server(&mut service, &[text]);
            assert!(release(&service).is_none(), "{text}");
        }
        server(&mut service, &["nginx/1.5.2"]);
        assert_eq!(release(&service).unwrap().product_key, "f5:nginx");
        service
            .http
            .as_mut()
            .unwrap()
            .headers
            .insert("via".into(), vec!["proxy".into()]);
        assert!(release(&service).is_none());
    }

    #[test]
    fn rejects_unverified_builds_and_mysql_protocol_only_identity() {
        let mut ssh = ServiceFingerprint::observed(ServiceProtocol::Ssh, 98, "test response");
        ssh.banner = Some("SSH-2.0-OpenSSH_9.8p1".into());
        assert_eq!(release(&ssh).unwrap().version_text, "9.8p1");
        assert_eq!(release(&ssh).unwrap().build, Build::Upstream);
        ssh.banner = Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5".into());
        let distro = release(&ssh).unwrap();
        assert_eq!(distro.version_text, "9.6p1");
        assert_eq!(
            distro.build,
            Build::Distribution("Ubuntu-3ubuntu13.5".into())
        );
        for banner in [
            "SSH-2.0-OpenSSH_9.8p1 Unknownix-1",
            "SSH-2.0-OpenSSH_9.8",
            "SSH-2.0-OtherSSH_9.8p1",
            "SSH-1.99-OpenSSH_9.8p1",
        ] {
            ssh.banner = Some(banner.into());
            assert!(release(&ssh).is_none(), "{banner}");
        }
        let mut mysql = ServiceFingerprint::observed(ServiceProtocol::Mysql, 98, "test response");
        for version in [
            "8.4.0",
            "10.11.9-MariaDB-ubuntu",
            "5.5.5-10.11-MariaDB",
            "8.0.22-proxy",
        ] {
            mysql.version = Some(version.into());
            assert!(release(&mysql).is_none(), "{version}");
        }
        mysql.version = Some("5.5.5-10.11.9-MariaDB".into());
        assert_eq!(
            release(&mysql).unwrap().cpe(),
            "cpe:2.3:a:mariadb:mariadb:10.11.9:*:*:*:*:*:*:*"
        );
    }

    #[test]
    fn identifies_ftp_and_smtp_greetings_conservatively() {
        let mut ftp = ServiceFingerprint::observed(ServiceProtocol::Ftp, 95, "test response");
        ftp.banner = Some("220 (vsFTPd 2.3.4)".into());
        let r = release(&ftp).unwrap();
        assert_eq!(
            (r.product_key, r.version_text),
            ("vsftpd_project:vsftpd", "2.3.4")
        );
        ftp.banner = Some("220 ProFTPD 1.3.5 Server (Debian) [::ffff:10.0.0.5]".into());
        assert_eq!(release(&ftp).unwrap().product_key, "proftpd:proftpd");
        for banner in [
            "220 ProFTPD 1.3.5a Server",
            "220 Welcome (vsFTPd 3.0.3)",
            "220 FTP ready",
        ] {
            ftp.banner = Some(banner.into());
            assert!(release(&ftp).is_none(), "{banner}");
        }
        let mut smtp = ServiceFingerprint::observed(ServiceProtocol::Smtp, 95, "test response");
        smtp.banner =
            Some("220 mx.example.org ESMTP Exim 4.91 Tue, 04 Jun 2019 10:00:00 +0000".into());
        let r = release(&smtp).unwrap();
        assert_eq!((r.product_key, r.version_text), ("exim:exim", "4.91"));
        smtp.banner = Some("220 mx.example.org ESMTP Postfix (Ubuntu)".into());
        assert!(release(&smtp).is_none());
    }
}
