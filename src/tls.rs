//! The TLS policy of HTTP connections Janiform opens.

use std::sync::Arc;

/// Key exchange policy for Janiform's outbound HTTP connections.
///
/// This does not configure the host's inbound listener or PostgreSQL.
/// Certificates and token signatures retain their existing algorithms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Prefer X25519MLKEM768, with classical groups and TLS 1.2 available
    /// for servers that cannot negotiate it. A classical connection does
    /// not gain hybrid protection for traffic recorded for later decryption.
    #[default]
    PreferHybrid,
    /// Require TLS 1.3 with X25519MLKEM768. Plain HTTP, classical groups
    /// and session resumption are unavailable.
    RequireHybrid,
}

/// Apply an explicit provider without reading or changing the host's
/// process-wide provider. Keep native-root loading semantics aligned with
/// reqwest's native-roots backend, including partially usable stores.
pub(crate) fn configure(
    builder: reqwest::ClientBuilder,
    policy: TlsPolicy,
    baseline_https_only: bool,
) -> Result<reqwest::ClientBuilder, String> {
    let roots = native_roots(rustls_native_certs::load_native_certs())?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let versions = if policy == TlsPolicy::RequireHybrid {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        &[&rustls::version::TLS13][..]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The library's clients use HTTP/1.1. A preconfigured rustls config
    // bypasses reqwest's ALPN setup.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    if policy == TlsPolicy::RequireHybrid {
        config.resumption = rustls::client::Resumption::disabled();
    }
    let builder = builder.use_preconfigured_tls(config);
    Ok(builder.https_only(baseline_https_only || policy == TlsPolicy::RequireHybrid))
}

fn native_roots(
    loaded: rustls_native_certs::CertificateResult,
) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let mut invalid = 0;
    for cert in loaded.certs {
        if roots.add(cert).is_err() {
            invalid += 1;
        }
    }
    if roots.is_empty() && invalid > 0 {
        // Native loader errors can contain local paths. This message
        // reaches callers through OidcError::HttpClient.
        return Err("zero valid certificates found in native root store".into());
    }
    Ok(roots)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod root_tests {
    use super::*;

    /// Native stores can be partially readable. These cases pin reqwest
    /// 0.12's load behavior, not a new trust-on-error fallback. Empty roots
    /// still cause every certificate verification to fail.
    #[test]
    fn native_root_partial_and_empty_results_keep_their_existing_meaning() {
        for valid in [false, true] {
            for invalid in [false, true] {
                for load_error in [false, true] {
                    let mut loaded = rustls_native_certs::CertificateResult::default();
                    if valid {
                        loaded.certs.push(rustls_pki_types::CertificateDer::from(
                            include_bytes!("../tests/common/tls/ca.der").to_vec(),
                        ));
                    }
                    if invalid {
                        loaded
                            .certs
                            .push(rustls_pki_types::CertificateDer::from(vec![0]));
                    }
                    if load_error {
                        loaded.errors.push(rustls_native_certs::Error {
                            context: "sentinel native store context",
                            kind: rustls_native_certs::ErrorKind::Io {
                                inner: std::io::Error::other("sentinel native read failure"),
                                path: "/sentinel-native-root-path".into(),
                            },
                        });
                    }
                    let result = native_roots(loaded);
                    assert_eq!(result.is_err(), invalid && !valid);
                    if let Ok(roots) = result {
                        assert_eq!(roots.len(), usize::from(valid));
                    } else {
                        let error = result.unwrap_err();
                        assert_eq!(error, "zero valid certificates found in native root store");
                        let display = crate::OidcError::HttpClient(error).to_string();
                        assert!(!display.contains("sentinel"));
                        assert!(!display.contains("/sentinel-native-root-path"));
                    }
                }
            }
        }
    }
}
