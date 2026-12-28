//! The host's evidence for certificate binding (ADR-0026 D107).

use std::{fmt, sync::Arc};

use http::Request;
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};

/// A client certificate whose private key the peer proved it holds on
/// **this connection**. This is not a verified client name or a principal.
///
/// The host owns the TLS handshake. Keep this value with the connection,
/// not with a user, session or TLS ticket. See [`Self::install`].
///
/// # Host example (rustls 0.23)
///
/// Request client certificates on both issuer and resource listeners. Use
/// an X.509 verifier that checks the handshake signature, disable early
/// data, and do not serve requests after a TLS error. A proxy may pass TLS
/// through but must not terminate it. Never trust a `Client-Cert` header.
///
/// Capture once after the handshake succeeds. A resumed connection can
/// report a cached chain without fresh proof. Disable session resumption
/// and tickets on listeners serving bound clients: otherwise resumed
/// connections lack proof and fail with `invalid_request` at issuance or
/// `invalid_token` at a resource, causing intermittent client failures.
/// Raw public keys are not certificates.
///
/// ```
/// use janiform::{PeerError, PeerLeaf};
/// use rustls::{HandshakeKind, ServerConnection};
///
/// fn capture(tls: &ServerConnection) -> Result<Option<PeerLeaf>, PeerError> {
///     if tls.is_handshaking() || !matches!(
///         tls.handshake_kind(),
///         Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
///     ) {
///         return Ok(None);
///     }
///     tls.peer_certificates()
///         .and_then(|chain| chain.first())
///         .map(|leaf| PeerLeaf::from_possession(leaf.as_ref()))
///         .transpose()
/// }
///
/// // In the outermost host service on this connection, before routing:
/// fn prepare<B>(request: &mut http::Request<B>, peer: &Option<PeerLeaf>) {
///     PeerLeaf::install(request, peer.as_ref());
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PeerLeaf(Arc<[u8]>);

impl fmt::Debug for PeerLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerLeaf([redacted])")
    }
}

/// The host could not supply one usable X.509 leaf.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    /// The leaf exceeds janiform's size limit.
    #[error("client certificate exceeds 65535 bytes")]
    TooLarge,
    /// The input did not parse as one X.509 certificate.
    #[error("invalid client certificate")]
    InvalidCertificate,
}

impl PeerLeaf {
    /// Attest that the host verified the client handshake signature with
    /// this leaf's key in a completed, full TLS handshake (ADR-0026 D107).
    ///
    /// Pass the first certificate's exact DER, not the chain or public key.
    /// Parsing cannot establish possession. Never use a header, early data,
    /// a resumed handshake or a certificate from a different connection.
    /// This does not attest to the issuing CA, validity period or key usage.
    ///
    /// # Errors
    ///
    /// Refuses input over 65,535 bytes or rejected by rustls-webpki's
    /// X.509 parser, including a raw public key or trailing bytes.
    pub fn from_possession(der: &[u8]) -> Result<Self, PeerError> {
        if der.len() > usize::from(u16::MAX) {
            return Err(PeerError::TooLarge);
        }
        webpki::EndEntityCert::try_from(&CertificateDer::from(der))
            .map_err(|_| PeerError::InvalidCertificate)?;
        Ok(Self(Arc::from(der)))
    }

    /// Replace any earlier proof with this connection's, or remove it
    /// when the connection supplies none. No header supplies proof.
    ///
    /// Call on **every** request, including each multiplexed stream, in
    /// the outermost host layer before any janiform route or bearer layer.
    pub fn install<B>(request: &mut Request<B>, peer: Option<&Self>) {
        let extensions = request.extensions_mut();
        extensions.remove::<Self>();
        if let Some(peer) = peer {
            extensions.insert(peer.clone());
        }
    }

    /// RFC 8705 §3.1 binds the exact leaf, even across same-key renewals.
    pub(crate) fn thumbprint(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_ref()).into()
    }
}
