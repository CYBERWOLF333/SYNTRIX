//! Passive policy checks. A conclusion describes the observed property only.

use super::identity::{http, ssh_identification};
use super::model::{Evidence, Finding, FindingStatus, Severity};
use super::{Detector, Observation};
use crate::model::ServiceProtocol;
use crate::net::preview_bytes;

pub(super) struct TlsPolicy;
pub(super) struct ProtocolPolicy;

impl Detector for TlsPolicy {
    fn check(&self, observation: &Observation<'_>, out: &mut Vec<Finding>) {
        let service = observation.service;
        if !matches!(
            service.protocol,
            ServiceProtocol::Tls | ServiceProtocol::Https
        ) {
            return;
        }
        let Some(tls) = &service.tls else { return };
        if tls.cipher_suite.is_empty()
            || tls.cipher_suite.len() > 128
            || tls.cipher_suite.chars().any(char::is_control)
        {
            return;
        }
        if matches!(
            tls.version.as_str(),
            "SSLv3" | "TLSv1_0" | "TLSv1_1" | "TLSv1.0" | "TLSv1.1"
        ) {
            out.push(DEPRECATED_TLS.finding(
                observation,
                Evidence::NegotiatedTls {
                    version: tls.version.clone(),
                    cipher_suite: tls.cipher_suite.clone(),
                },
            ));
        }
        let Some(cert) = &tls.certificate else { return };
        if cert.not_after < cert.not_before
            || cert.sha256.len() != 64
            || !cert.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return;
        }
        // No per-endpoint handshake timestamp in the input. Confirm only when
        // the assertion holds throughout the scan window, never using today's date.
        let check = if cert.not_after < observation.scan.started_at {
            &EXPIRED_CERTIFICATE
        } else if observation
            .scan
            .finished_at
            .is_some_and(|end| end < cert.not_before)
        {
            &FUTURE_CERTIFICATE
        } else {
            return;
        };
        out.push(check.finding(
            observation,
            Evidence::CertificateValidity {
                sha256: cert.sha256.clone(),
                not_before: cert.not_before,
                not_after: cert.not_after,
            },
        ));
    }
}

impl Detector for ProtocolPolicy {
    fn check(&self, observation: &Observation<'_>, out: &mut Vec<Finding>) {
        let service = observation.service;
        if service.protocol == ServiceProtocol::Http
            && let Some(http) = http(service)
        {
            out.push(PLAINTEXT_HTTP.finding(
                observation,
                Evidence::PlainHttp {
                    http_version: http.version.clone(),
                    status_code: http.status_code,
                },
            ));
        }
        if service.protocol == ServiceProtocol::Ssh
            && let Some(banner) = &service.banner
            && matches!(ssh_identification(banner), Some(("1.3" | "1.5", _)))
        {
            out.push(LEGACY_SSH.finding(
                observation,
                Evidence::SshIdentification {
                    announcement: preview_bytes(banner.as_bytes(), 255),
                },
            ));
        }
    }
}

struct Policy {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    remediation: &'static str,
}

impl Policy {
    fn finding(&self, observation: &Observation<'_>, evidence: Evidence) -> Finding {
        Finding {
            id: self.id.into(),
            title: self.title.into(),
            severity: self.severity,
            status: if self.severity == Severity::Informational {
                FindingStatus::Informational
            } else {
                FindingStatus::Confirmed
            },
            confidence: observation.service.confidence,
            endpoint: observation.endpoint,
            evidence,
            remediation: self.remediation.into(),
            reference: None,
            intelligence: None,
            explanation: None,
            fixed_version: None,
            catalog_facts: None,
        }
    }
}

const EXPIRED_CERTIFICATE: Policy = Policy {
    id: "tls.leaf_expired",
    title: "TLS peer presented an expired leaf certificate",
    severity: Severity::Medium,
    remediation: "Renew and deploy the correct certificate and chain on the TLS terminator; confirm renewal monitoring and check system clocks.",
};
const FUTURE_CERTIFICATE: Policy = Policy {
    id: "tls.leaf_not_yet_valid",
    title: "TLS peer presented a leaf certificate outside its validity window",
    severity: Severity::Medium,
    remediation: "Check system clocks and deploy a certificate that is valid at deployment time.",
};
const DEPRECATED_TLS: Policy = Policy {
    id: "tls.deprecated_protocol",
    title: "An obsolete TLS protocol was negotiated",
    severity: Severity::Medium,
    remediation: "Disable SSL and TLS versions older than TLS 1.2; use TLS 1.2 or TLS 1.3 with supported clients.",
};
const LEGACY_SSH: Policy = Policy {
    id: "ssh.legacy_announcement",
    title: "The server advertised the obsolete SSH version 1 protocol",
    severity: Severity::High,
    remediation: "Disable SSHv1 or replace the server with a supported SSHv2 implementation. The banner does not establish successful SSHv1 negotiation.",
};
const PLAINTEXT_HTTP: Policy = Policy {
    id: "http.cleartext_response",
    title: "The endpoint responded to an unencrypted HTTP request",
    severity: Severity::Informational,
    remediation: "If the endpoint serves sensitive content, require HTTPS and review redirects. This observation does not establish that sensitive data was sent.",
};
