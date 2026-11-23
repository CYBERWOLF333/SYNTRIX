//! Derive a candidate application identity only from explicit protocol evidence.

use super::model::ReleaseSource;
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

pub(super) fn release(service: &ServiceFingerprint) -> Option<Release<'_>> {
    use ReleaseSource::*;
    use VersionScheme::*;
    let (product_key, scheme, version_text, advertisement, source, confidence_ceiling) =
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
                let (product, version) = advertisement.split_once('/')?;
                let (key, version) = if product.eq_ignore_ascii_case("Apache") {
                    (
                        "apache:http_server",
                        version.strip_suffix(" (Unix)").unwrap_or(version),
                    )
                } else if product.eq_ignore_ascii_case("nginx") {
                    ("f5:nginx", version)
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
                )
            }
            ServiceProtocol::Ssh => {
                let banner = service.banner.as_deref()?;
                let ("2.0", remainder) = ssh_identification(banner)? else {
                    return None;
                };
                let version = remainder.strip_prefix("OpenSSH_")?;
                (
                    "openbsd:openssh",
                    OpensshPortable,
                    version,
                    banner,
                    SshIdentification,
                    75,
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
    })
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
        for text in [
            "Apache/2.4",
            "Apache/2.4.57 (Ubuntu)",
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
        for banner in [
            "SSH-2.0-OpenSSH_9.8p1 Ubuntu-1",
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
}
