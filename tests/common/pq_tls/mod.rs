//! A loopback TLS peer. Offer both groups in the hybrid case so a
//! client that silently switched back to classical TLS would still connect.

#![allow(dead_code)]

use rustls::{
    crypto::aws_lc_rs::{
        default_provider,
        kx_group::{X25519, X25519MLKEM768},
    },
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    version::{TLS12, TLS13},
    ServerConfig, SupportedProtocolVersion,
};
use std::sync::Arc;

const SERVER: &[u8] = include_bytes!("server.der");

pub fn listener(hybrid: bool) -> Arc<ServerConfig> {
    config(hybrid, SERVER, &TLS13)
}

pub fn wrong_host() -> Arc<ServerConfig> {
    config(true, include_bytes!("../tls/server.der"), &TLS13)
}

pub fn tls12() -> Arc<ServerConfig> {
    config(false, SERVER, &TLS12)
}

fn config(
    hybrid: bool,
    leaf: &'static [u8],
    version: &'static SupportedProtocolVersion,
) -> Arc<ServerConfig> {
    let mut provider = default_provider();
    provider.kx_groups = if hybrid {
        vec![X25519MLKEM768, X25519]
    } else {
        vec![X25519]
    };

    // Same deliberately public Ed25519 seeds as peer_tls: CA 1, server 2.
    // ca.pem is common/tls/ca.der in PEM. This leaf adds localhost and
    // 127.0.0.1 to test.example for clients that resolve their own hosts.
    let mut key = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    key.extend_from_slice(&[2; 32]);
    let cert = CertificateDer::from(leaf);
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivatePkcs8KeyDer::from(key).into())
            .unwrap(),
    )
}
