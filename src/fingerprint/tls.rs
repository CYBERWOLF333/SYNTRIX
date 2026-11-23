//! TLS observation only: peer identity is not trusted, and no credentials are sent.

use super::http;
use crate::model::{CertificateFingerprint, ServiceFingerprint, ServiceProtocol, TlsFingerprint};
use crate::net::preview_bytes as preview;
use chrono::DateTime;
use ring::digest::{SHA256, digest};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use x509_parser::parse_x509_certificate;
use x509_parser::prelude::GeneralName;

pub(super) fn connector() -> Result<TlsConnector, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = ObservationOnly(provider.signature_verification_algorithms);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[derive(Debug)]
struct ObservationOnly(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for ObservationOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Report the certificate even if self-signed, expired, or for a different name.
        // Still verify handshake signatures with the presented certificate key below.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

pub(super) async fn probe(
    connector: &TlsConnector,
    stream: TcpStream,
    addr: SocketAddr,
    hostname: Option<&str>,
    authority: &str,
    deadline: Instant,
) -> Option<ServiceFingerprint> {
    let server_name = hostname
        .and_then(|name| ServerName::try_from(name.to_owned()).ok())
        .unwrap_or_else(|| ServerName::IpAddress(addr.ip().into()));
    let mut tls = timeout_at(deadline, connector.connect(server_name, stream))
        .await
        .ok()?
        .ok()?;
    let metadata = metadata(tls.get_ref().1)?;
    // ALPN and a certificate identify TLS, but not HTTPS on their own.
    let mut service = match timeout_at(deadline, http::probe(&mut tls, authority)).await {
        Ok(Ok(Some(mut http))) => {
            http.protocol = ServiceProtocol::Https;
            http.evidence =
                "Completed TLS handshake and received HTTP status line and headers".into();
            http
        }
        _ => ServiceFingerprint::observed(
            ServiceProtocol::Tls,
            100,
            "Completed TLS handshake; no HTTP response identified",
        ),
    };
    service.tls = Some(metadata);
    Some(service)
}

fn metadata(conn: &ClientConnection) -> Option<TlsFingerprint> {
    Some(TlsFingerprint {
        version: conn.protocol_version()?.as_str()?.into(),
        cipher_suite: conn.negotiated_cipher_suite()?.suite().as_str()?.into(),
        alpn: conn.alpn_protocol().map(|p| preview(p, 64)),
        certificate: conn
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|der| certificate(der.as_ref())),
    })
}

fn certificate(der: &[u8]) -> Option<CertificateFingerprint> {
    if der.len() > 32 * 1024 {
        return None;
    }
    let (rest, leaf) = parse_x509_certificate(der).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    if let Ok(Some(san)) = leaf.subject_alternative_name() {
        for name in san.value.general_names.iter().take(32) {
            match name {
                GeneralName::DNSName(name) => dns_names.push(preview(name.as_bytes(), 253)),
                GeneralName::IPAddress(ip) => match *ip {
                    [a, b, c, d] => ip_addresses.push(Ipv4Addr::new(*a, *b, *c, *d).into()),
                    bytes => {
                        if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
                            ip_addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                },
                _ => {}
            }
        }
    }
    Some(CertificateFingerprint {
        sha256: digest(&SHA256, der)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        subject: preview(leaf.subject().to_string().as_bytes(), 512),
        issuer: preview(leaf.issuer().to_string().as_bytes(), 512),
        serial: preview(leaf.raw_serial_as_string().as_bytes(), 96),
        not_before: DateTime::from_timestamp(leaf.validity().not_before.timestamp(), 0)?,
        not_after: DateTime::from_timestamp(leaf.validity().not_after.timestamp(), 0)?,
        dns_names,
        ip_addresses,
    })
}
