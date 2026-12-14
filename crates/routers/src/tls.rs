//! TLS to a router: with a certificate the system trusts, or with a single pinned certificate, such
//! as a router's own self-signed one.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_platform_verifier::BuilderVerifierExt;

/// The SHA-256 hash of a certificate.
pub type Fingerprint = [u8; 32];

/// Parses a fingerprint as `openssl x509 -fingerprint -sha256` prints it: 64 hex digits, with or
/// without colons between the bytes.
pub fn fingerprint(text: &str) -> Result<Fingerprint, String> {
    let digits: Vec<u8> = text
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_digit(16).map(|digit| digit as u8))
        .collect::<Option<_>>()
        .unwrap_or_default();
    let mut bytes = [0u8; 32];
    if digits.len() != 64 {
        return Err(format!(
            "{text:?} is not the fingerprint of a certificate: write its SHA-256, 64 hex digits, as printed by openssl x509 -noout -fingerprint -sha256"
        ));
    }
    for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
        *byte = pair[0] << 4 | pair[1];
    }
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The fingerprint of a certificate.
pub fn of(certificate: &[u8]) -> Fingerprint {
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(digest.as_ref());
    bytes
}

/// Accepts the certificate with the pinned fingerprint, whatever its names and dates, and no other.
#[derive(Debug)]
struct Pinned {
    fingerprint: Fingerprint,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let shown = of(end_entity.as_ref());
        if shown == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "its certificate doesn't match tls_fingerprint: its fingerprint is {}",
                hex(&shown)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The cryptography of every TLS client and server in ipv6ddns: *ring*'s.
///
/// rustls deprecates it since 0.23.48, as it has no post-quantum key exchange, which rustls's
/// other provider, aws-lc-rs, has. ring stays because it builds for every release target with zig,
/// and aws-lc-rs's C may not (FreeBSD, NetBSD, LoongArch, PowerPC, ARMv5). This is the one place
/// to change once that is settled.
#[allow(deprecated)]
pub fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// How a client verifies a server using the certificates the system trusts. Built once and shared
/// by every client.
///
/// A system that trusts no certificates, such as a router or a container without a CA bundle, is
/// logged once and the program keeps running. Every HTTPS request then fails, but nothing else
/// does.
pub fn trusted() -> Arc<ClientConfig> {
    static TRUSTED: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    Arc::clone(TRUSTED.get_or_init(|| match client(None) {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!("{error}: this machine trusts no certificates, so every HTTPS request fails. Install the system's certificate authorities, such as the package ca-certificates");
            let config = ClientConfig::builder_with_provider(Arc::new(provider()))
                .with_safe_default_protocol_versions()
                .expect("the provider supports rustls's default protocol versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            Arc::new(config)
        }
    }))
}

/// The same, for an HTTP client: offering HTTP/2 first.
pub fn for_http() -> ClientConfig {
    let mut config = (*trusted()).clone();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// How a client verifies a server it connects to repeatedly: by the pinned fingerprint, or else by
/// the system's trusted certificates. The config is built once and shared, because reading the
/// system's certificates for each connection churns the heap.
pub fn verifying(pinned: Option<Fingerprint>) -> Result<Arc<ClientConfig>, String> {
    match pinned {
        Some(_) => client(pinned),
        None => Ok(trusted()),
    }
}

/// How a client verifies a server: by the pinned fingerprint, or else by the system's trusted
/// certificates.
pub fn client(pinned: Option<Fingerprint>) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS can't be set up: {error}"))?;
    let mut config = match pinned {
        Some(fingerprint) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned {
                fingerprint,
                provider,
            }))
            .with_no_client_auth(),
        None => builder
            .with_platform_verifier()
            .map_err(|error| format!("the certificates the system trusts can't be read: {error}"))?
            .with_no_client_auth(),
    };
    // A resumed session isn't checked again, so every session is checked in full.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_trust_is_made_once_across_connections() {
        let first = verifying(None).unwrap();
        for _ in 0..5 {
            assert!(Arc::ptr_eq(&first, &verifying(None).unwrap()));
        }
    }

    #[test]
    fn a_fingerprint_is_read_with_colons_or_without() {
        let plain = "ab".repeat(32);
        let colons = ["AB"; 32].join(":");
        assert_eq!(fingerprint(&plain), Ok([0xab; 32]));
        assert_eq!(fingerprint(&colons), Ok([0xab; 32]));
        for text in ["", "abcd", &"ab".repeat(33), &"zz".repeat(32)] {
            assert!(fingerprint(text).is_err(), "{text}");
        }
    }
}
