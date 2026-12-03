//! TLS to a router: with a certificate the system trusts, or with the one certificate whose
//! fingerprint is pinned, as a router's own, which nobody signed.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_platform_verifier::BuilderVerifierExt;

/// The SHA-256 of a certificate.
pub type Fingerprint = [u8; 32];

/// Reads a fingerprint as `openssl x509 -fingerprint -sha256` prints it: 64 hex digits, with
/// colons between the bytes or without.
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
            "{text:?} is not the fingerprint of a certificate: write its SHA-256, 64 hex digits, as openssl x509 -noout -fingerprint -sha256 prints it"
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

/// Takes the certificate of the pinned fingerprint, whatever its names and its dates, and no
/// other.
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
                "its certificate is not the one of tls_fingerprint: its fingerprint is {}",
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

/// How a client checks a server, as the system trusts certificates: the same for every client,
/// made once.
///
/// A system that trusts none, as a router or a container without its bundle of certificates,
/// is said once in the log, and the program runs all the same: a server of HTTPS is then
/// believed by none, and each request to one fails, but nothing else does.
pub fn trusted() -> Arc<ClientConfig> {
    static TRUSTED: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    Arc::clone(TRUSTED.get_or_init(|| match client(None) {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!("{error}: this machine trusts no certificate, so no server of HTTPS is believed, and each request to one fails. Install its certificates of authorities, as the package ca-certificates");
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map(|builder| builder.with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth());
            match config {
                Ok(config) => Arc::new(config),
                // The provider's own versions are always there: a config is always made.
                Err(_) => Arc::new(ClientConfig::builder().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth()),
            }
        }
    }))
}

/// The same, for a client of HTTP: with the protocols it offers, HTTP/2 first.
pub fn for_http() -> ClientConfig {
    let mut config = (*trusted()).clone();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// How a client checks the server it speaks with, for a connection made again and again: by the
/// pinned fingerprint, or else as the system trusts certificates, with the config made once and
/// shared, as reading the system's certificates for each connection churns the heap.
pub fn verifying(pinned: Option<Fingerprint>) -> Result<Arc<ClientConfig>, String> {
    match pinned {
        Some(_) => client(pinned),
        None => Ok(trusted()),
    }
}

/// How a client checks the server it speaks with: by the pinned fingerprint, or else as the
/// system trusts certificates.
pub fn client(pinned: Option<Fingerprint>) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
    // A session taken up again is not checked again: each one is checked.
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
