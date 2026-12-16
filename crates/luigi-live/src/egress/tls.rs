//! The rustls client configuration: ring, the operating system trust store through
//! `rustls-platform-verifier`, and the target's optional private CA (ADR-0061 e).

use std::sync::Arc;

use rustls::{
    ClientConfig,
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, pem::PemObject},
};
use rustls_platform_verifier::Verifier;

use super::error::EgressSetupError;

/// Builds the client configuration, trusting the OS store plus `extra_roots_pem`.
pub(super) fn client_config(
    extra_roots_pem: Option<&[u8]>,
) -> Result<ClientConfig, EgressSetupError> {
    let extra_roots = extra_roots_pem.map_or_else(|| Ok(Vec::new()), parse_extra_roots)?;
    let provider = Arc::new(ring_provider());
    let verifier = Verifier::new_with_extra_roots(extra_roots, Arc::clone(&provider))
        .map_err(tls_setup_failure)?;
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|builder| {
            let mut config = builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            config
        })
        .map_err(tls_setup_failure)
}

/// The ring crypto provider: the one sqlx already uses, so the build has no aws-lc-rs.
#[allow(
    deprecated,
    reason = "rustls marks the ring provider deprecated only because ring has no post-quantum key \
              exchange; the workspace uses ring on purpose (no C toolchain for aws-lc-rs)"
)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "crate-visible on purpose: the test servers use it, and `unreachable_pub` forbids `pub`"
)]
pub(crate) fn ring_provider() -> CryptoProvider {
    ring::default_provider()
}

fn parse_extra_roots(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, EgressSetupError> {
    let roots = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| EgressSetupError::InvalidExtraRoots {
            reason: error.to_string(),
        })?;
    if roots.is_empty() {
        return Err(EgressSetupError::InvalidExtraRoots {
            reason: "the file contains no CERTIFICATE block".to_owned(),
        });
    }
    Ok(roots)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function"
)]
fn tls_setup_failure(error: rustls::Error) -> EgressSetupError {
    EgressSetupError::TlsSetup {
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_without_extra_roots_offers_http1_only() {
        let config = client_config(None).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_ne!(config.crypto_provider().cipher_suites.len(), 0);
    }

    #[test]
    fn client_config_with_empty_pem_is_rejected() {
        let error = client_config(Some(b"not a pem file")).unwrap_err();
        assert!(matches!(error, EgressSetupError::InvalidExtraRoots { .. }));
        assert!(error.to_string().contains("tls.ca_file"));
    }

    #[test]
    fn client_config_with_broken_pem_is_rejected() {
        let broken = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let error = client_config(Some(broken)).unwrap_err();
        assert!(matches!(error, EgressSetupError::InvalidExtraRoots { .. }));
    }

    #[test]
    fn client_config_with_garbage_certificate_is_rejected_by_verifier() {
        let garbage = b"-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n";
        let error = client_config(Some(garbage)).unwrap_err();
        assert!(matches!(error, EgressSetupError::TlsSetup { .. }));
        assert!(error.to_string().contains("trust store"));
    }
}
