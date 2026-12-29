use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use froot_core::{Finding, Severity};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::parse_x509_certificate;

use crate::error::WebError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TlsReport {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub version: Option<String>,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub cert_count: usize,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub sans: Vec<String>,
    pub hostname_matches: bool,
    pub self_signed: bool,
    pub expired: bool,
    pub findings: Vec<Finding>,
}

#[derive(Debug)]
struct NoCertificateVerification {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

pub async fn inspect_tls(url: &str, timeout_secs: u64) -> Result<TlsReport, WebError> {
    let parsed = crate::client::validate_http_url(url)?;
    if parsed.scheme() != "https" {
        return Err(WebError::Tls(format!(
            "TLS review requires an https:// target, got '{url}'"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| WebError::InvalidUrl {
            url: url.to_string(),
            reason: "missing host".to_string(),
        })?
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 120));

    let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| WebError::Tls(format!("connection to {host}:{port} timed out")))?
        .map_err(|err| WebError::Tls(format!("cannot connect to {host}:{port}: {err}")))?;

    let provider = default_crypto_provider();
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| WebError::Tls(format!("failed to configure TLS versions: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { schemes }))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.clone())
        .map_err(|err| WebError::Tls(format!("invalid TLS server name '{host}': {err}")))?;
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| WebError::Tls(format!("TLS handshake with {host}:{port} timed out")))?
        .map_err(|err| WebError::Tls(format!("TLS handshake with {host}:{port} failed: {err}")))?;

    let (_, connection) = tls_stream.get_ref();
    let version = connection.protocol_version().map(protocol_version_name);
    let cipher = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    let alpn = connection
        .alpn_protocol()
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(ToString::to_string);
    let certs: Vec<CertificateDer<'static>> = connection
        .peer_certificates()
        .map(|certs| certs.to_vec())
        .unwrap_or_default();

    let mut report = TlsReport {
        url: parsed.to_string(),
        host: host.clone(),
        port,
        version,
        cipher,
        alpn,
        cert_count: certs.len(),
        subject: None,
        issuer: None,
        not_before: None,
        not_after: None,
        sans: Vec::new(),
        hostname_matches: false,
        self_signed: false,
        expired: false,
        findings: Vec::new(),
    };

    if let Some(first) = certs.first() {
        match parse_x509_certificate(first.as_ref()) {
            Ok((_, cert)) => {
                let subject = cert.subject().to_string();
                let issuer = cert.issuer().to_string();
                let cn = cert
                    .subject()
                    .iter_common_name()
                    .next()
                    .and_then(|attr| attr.as_str().ok())
                    .map(ToString::to_string);
                let sans = cert
                    .subject_alternative_name()
                    .ok()
                    .flatten()
                    .map(|extension| {
                        extension
                            .value
                            .general_names
                            .iter()
                            .filter_map(general_name_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs() as i64)
                    .unwrap_or(0);
                let not_before_ts = cert.validity().not_before.timestamp();
                let not_after_ts = cert.validity().not_after.timestamp();
                let hostname_matches = hostname_matches(&host, cn.as_deref(), &sans);
                let self_signed = subject == issuer;
                let expired = not_after_ts < now;
                let not_yet_valid = not_before_ts > now;

                report.subject = Some(subject);
                report.issuer = Some(issuer);
                report.not_before = Some(cert.validity().not_before.to_string());
                report.not_after = Some(cert.validity().not_after.to_string());
                report.sans = sans;
                report.hostname_matches = hostname_matches;
                report.self_signed = self_signed;
                report.expired = expired;

                if expired {
                    report.findings.push(Finding {
                        title: "TLS certificate has expired".to_string(),
                        severity: Severity::High,
                        description: format!(
                            "Certificate for {host} expired at {}.",
                            cert.validity().not_after
                        ),
                        evidence: None,
                    });
                }
                if not_yet_valid {
                    report.findings.push(Finding {
                        title: "TLS certificate is not yet valid".to_string(),
                        severity: Severity::Medium,
                        description: format!(
                            "Certificate for {host} is valid only from {}.",
                            cert.validity().not_before
                        ),
                        evidence: None,
                    });
                }
                if self_signed {
                    report.findings.push(Finding {
                        title: "TLS certificate appears self-signed".to_string(),
                        severity: Severity::Low,
                        description: "The certificate subject and issuer are identical."
                            .to_string(),
                        evidence: report.subject.clone(),
                    });
                }
                if !hostname_matches {
                    report.findings.push(Finding {
                        title: "TLS certificate hostname mismatch".to_string(),
                        severity: Severity::Medium,
                        description: format!(
                            "Certificate names ({}) do not match host '{host}'.",
                            report.sans.join(", ")
                        ),
                        evidence: cn,
                    });
                }
            }
            Err(err) => {
                report.findings.push(Finding {
                    title: "TLS certificate could not be parsed".to_string(),
                    severity: Severity::Low,
                    description: format!("Failed to parse the server certificate: {err}"),
                    evidence: None,
                });
            }
        }
    }

    if let Some(version) = &report.version {
        match version.as_str() {
            "TLSv1.0" | "TLSv1.1" | "SSLv3" => report.findings.push(Finding {
                title: format!("Obsolete TLS protocol: {version}"),
                severity: Severity::High,
                description: "The server negotiated a deprecated TLS protocol version.".to_string(),
                evidence: None,
            }),
            "TLSv1.2" => report.findings.push(Finding {
                title: "TLS 1.2 negotiated (TLS 1.3 not used)".to_string(),
                severity: Severity::Info,
                description: "The server supports only TLS 1.2 or preferred it for this handshake."
                    .to_string(),
                evidence: None,
            }),
            _ => {}
        }
    }
    if let Some(cipher) = &report.cipher {
        let upper = cipher.to_ascii_uppercase();
        if upper.contains("RC4")
            || upper.contains("3DES")
            || upper.contains("NULL")
            || upper.contains("EXPORT")
            || upper.contains("DES_CBC")
        {
            report.findings.push(Finding {
                title: format!("Weak TLS cipher negotiated: {cipher}"),
                severity: Severity::High,
                description: "The negotiated TLS cipher suite uses a weak or obsolete algorithm."
                    .to_string(),
                evidence: Some(cipher.clone()),
            });
        }
    }

    Ok(report)
}

#[allow(deprecated)]
fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn protocol_version_name(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1".to_string(),
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1.0".to_string(),
        rustls::ProtocolVersion::SSLv3 => "SSLv3".to_string(),
        other => format!("{other:?}"),
    }
}

fn general_name_string(name: &GeneralName<'_>) -> Option<String> {
    match name {
        GeneralName::DNSName(value) => Some(value.to_string()),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => Some(format!(
                "{}.{}.{}.{}",
                bytes[0], bytes[1], bytes[2], bytes[3]
            )),
            16 => {
                let mut parts = Vec::new();
                for chunk in bytes.chunks(2) {
                    parts.push(format!("{:x}", u16::from_be_bytes([chunk[0], chunk[1]])));
                }
                Some(parts.join(":"))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Match a hostname against certificate SAN/CN names, including one-label wildcards.
pub fn hostname_matches(host: &str, cn: Option<&str>, sans: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let candidates: Vec<String> = if sans.is_empty() {
        cn.into_iter().map(|value| value.to_string()).collect()
    } else {
        sans.to_vec()
    };
    candidates.iter().any(|candidate| {
        let pattern = candidate.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = pattern.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}"))
                && host
                    .strip_suffix(&format!(".{suffix}"))
                    .map(|label| !label.is_empty() && !label.contains('.'))
                    .unwrap_or(false)
        } else {
            host == pattern
        }
    })
}
