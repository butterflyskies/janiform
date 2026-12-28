//! The host vouches for exactly one connection (ADR-0026 D107). Real
//! rustls handshakes, in memory, including a resumed connection on which
//! rustls returns a cached chain. No system roots, external service or
//! wall clock for the handshake.
//!
//! Mutants checked against the peer tests (ADR-0003):
//! - Leave the earlier extension or read Client-Cert as a fallback:
//!   `each_stream_gets_only_its_connections_proof` fails for an anonymous stream.
//! - Admit resumption or accept a certificate before Finished: the cached
//!   chain and incomplete handshake tests fail, respectively.
//! - Skip X.509 parsing: `a_leaf_is_one_bounded_certificate_not_a_key_or_a_chain` fails.

mod common;

use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use http::Request;
use janiform::{PeerError, PeerLeaf};
use proptest::prelude::*;
use rustls::{
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    server::WebPkiClientVerifier,
    time_provider::TimeProvider,
    version::TLS13,
    ClientConfig, ClientConnection, Connection, HandshakeKind, RootCertStore, ServerConfig,
    ServerConnection,
};

const CA: &[u8] = include_bytes!("common/tls/ca.der");
const SERVER: &[u8] = include_bytes!("common/tls/server.der");
const A: &[u8] = include_bytes!("common/tls/a.der");
const B: &[u8] = include_bytes!("common/tls/b.der");

// Example host adapter: this listener verifies X.509 handshake signatures
// and doesn't accept early data. A resumed connection can have a chain
// without a fresh signature. Parsing a leaf alone wouldn't establish that.
fn proof(server: &ServerConnection) -> Result<Option<PeerLeaf>, PeerError> {
    if server.is_handshaking()
        || !matches!(
            server.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        )
    {
        return Ok(None);
    }
    server
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|leaf| PeerLeaf::from_possession(leaf.as_ref()))
        .transpose()
}

#[derive(Debug)]
struct FixedTime;

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            2_000_000_000,
        )))
    }
}

// RFC 8410 Ed25519 PKCS#8 prefix followed by a deliberately public seed.
// The test CA, server, A (and its renewal), B use bytes 1, 2, 3, 4.
fn key(byte: u8) -> PrivateKeyDer<'static> {
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend_from_slice(&[byte; 32]);
    PrivatePkcs8KeyDer::from(der).into()
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(CA)).unwrap();
    roots
}

fn listener() -> Arc<ServerConfig> {
    let provider = Arc::new(default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots()), provider.clone())
        .allow_unauthenticated()
        .build()
        .unwrap();
    Arc::new(
        ServerConfig::builder_with_details(provider, Arc::new(FixedTime))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![CertificateDer::from(SERVER)], key(2))
            .unwrap(),
    )
}

fn client(leaf: Option<(&'static [u8], u8)>) -> Arc<ClientConfig> {
    let builder =
        ClientConfig::builder_with_details(Arc::new(default_provider()), Arc::new(FixedTime))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots());
    Arc::new(match leaf {
        Some((der, seed)) => builder
            .with_client_auth_cert(vec![CertificateDer::from(der)], key(seed))
            .unwrap(),
        None => builder.with_no_client_auth(),
    })
}

fn drain(from: &mut Connection) -> Vec<u8> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    bytes
}

fn feed(to: &mut Connection, mut wire: &[u8]) {
    while !wire.is_empty() {
        assert_ne!(to.read_tls(&mut wire).unwrap(), 0);
        to.process_new_packets().unwrap();
    }
}

fn connect(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> ServerConnection {
    let name = "test.example".try_into().unwrap();
    let mut caller: Connection = ClientConnection::new(client.clone(), name).unwrap().into();
    let incoming = ServerConnection::new(server.clone()).unwrap();
    assert_eq!(proof(&incoming).unwrap(), None);
    let mut incoming = Connection::Server(incoming);
    // Include post-handshake tickets, or a second handshake won't resume.
    while caller.wants_write() || incoming.wants_write() {
        feed(&mut incoming, &drain(&mut caller));
        feed(&mut caller, &drain(&mut incoming));
    }
    assert!(!caller.is_handshaking() && !incoming.is_handshaking());
    let Connection::Server(server) = incoming else {
        unreachable!()
    };
    server
}

#[test]
fn a_visible_chain_before_finished_is_not_yet_proof() {
    let mut config = client(Some((A, 3)));
    // Fragment the last flight so we can withhold the end of Finished.
    Arc::get_mut(&mut config).unwrap().max_fragment_size = Some(32);
    let name = "test.example".try_into().unwrap();
    let mut caller: Connection = ClientConnection::new(config, name).unwrap().into();
    let mut inbound: Connection = ServerConnection::new(listener()).unwrap().into();
    feed(&mut inbound, &drain(&mut caller));
    feed(&mut caller, &drain(&mut inbound));
    let bytes = drain(&mut caller);
    let (partial, end) = bytes.split_at(bytes.len() - 1);
    feed(&mut inbound, partial);
    let Connection::Server(ref server) = inbound else {
        unreachable!()
    };
    assert!(server.is_handshaking());
    assert_eq!(server.peer_certificates().unwrap()[0].as_ref(), A);
    assert_eq!(proof(server).unwrap(), None);
    feed(&mut inbound, end);
    let Connection::Server(server) = inbound else {
        unreachable!()
    };
    assert_eq!(
        proof(&server).unwrap(),
        Some(PeerLeaf::from_possession(A).unwrap())
    );
}

#[test]
fn a_cached_chain_on_resumption_never_counts_as_possession() {
    let server = listener();
    let caller = client(Some((A, 3)));
    let fresh = connect(&caller, &server);
    assert_eq!(fresh.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        proof(&fresh).unwrap(),
        Some(PeerLeaf::from_possession(A).unwrap())
    );
    let resumed = connect(&caller, &server);
    assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(resumed.peer_certificates().unwrap()[0].as_ref(), A);
    assert_eq!(proof(&resumed).unwrap(), None);
}

#[test]
fn a_leaf_is_one_bounded_certificate_not_a_key_or_a_chain() {
    let leaf = PeerLeaf::from_possession(A).unwrap();
    assert_eq!(format!("{leaf:?}"), "PeerLeaf([redacted])");
    let cert = CertificateDer::from(A);
    let spki = webpki::EndEntityCert::try_from(&cert)
        .unwrap()
        .subject_public_key_info();
    for bad in [&[][..], spki.as_ref(), &A[..A.len() - 1], &[A, CA].concat()] {
        assert!(matches!(
            PeerLeaf::from_possession(bad),
            Err(PeerError::InvalidCertificate)
        ));
    }
    assert!(matches!(
        PeerLeaf::from_possession(&[0; 65536]),
        Err(PeerError::TooLarge)
    ));
}

#[test]
fn each_stream_gets_only_its_connections_proof() {
    let server = listener();
    let peers =
        [Some((A, 3)), Some((B, 4)), None].map(|id| proof(&connect(&client(id), &server)).unwrap());
    let expected = [Some(A), Some(B), None]
        .map(|leaf| leaf.map(|der| PeerLeaf::from_possession(der).unwrap()));
    let forged = format!(":{}:", STANDARD.encode(A));
    // Reuse the request to model a stale extension left by an outer layer.
    proptest!(|(streams in prop::collection::vec(0usize..3, 1..40))| {
        let mut request = Request::builder()
            .header("Client-Cert", &forged)
            .extension(expected[0].clone().unwrap())
            .body(()).unwrap();
        for stream in [2, 1, 0].into_iter().chain(streams) {
            PeerLeaf::install(&mut request, peers[stream].as_ref());
            prop_assert_eq!(request.extensions().get::<PeerLeaf>(), expected[stream].as_ref());
        }
    });
}

/// Use the real listener's proof at both the token route and the resource.
/// All resource requests carry a stale A and a proxy header naming A on purpose.
#[tokio::test]
async fn the_resource_requires_a_fresh_handshake_with_the_issuing_leaf() {
    use axum::body::Body;
    use common::token::{
        assertion, encode, form, jwks, known, router_with_clients, send, MCP, T0, TOKEN_PATH,
    };
    use http::header;
    use janiform::{Client, Clients};

    let workers = known();
    let worker = &workers[0];
    let registered = Client::private_key_jwt(worker.id, jwks(&[&worker.key]))
        .resources([MCP])
        .scopes(worker.scopes.iter().copied())
        .client_credentials()
        .with_certificate_binding();
    let router = router_with_clients(Clients::new([registered]).unwrap()).await;

    let listener = listener();
    let caller = client(Some((A, 3)));
    let issuing = proof(&connect(&caller, &listener)).unwrap().unwrap();
    let mut issue = Request::post(TOKEN_PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(encode(&form(
            &assertion(worker, "tls", T0),
            MCP,
            None,
        ))))
        .unwrap();
    PeerLeaf::install(&mut issue, Some(&issuing));
    let answer = send(&router, issue).await;
    assert_eq!(answer.status, 200);
    let body = answer.json();
    let token = body["access_token"].as_str().unwrap();

    let resumed = connect(&caller, &listener);
    assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
    let fresh = |identity| connect(&client(identity), &listener);
    for (connection, status) in [
        (fresh(Some((A, 3))), 200),
        (fresh(Some((B, 4))), 401),
        (fresh(None), 401),
        (resumed, 401),
    ] {
        let mut request = Request::get("/mcp/whoami")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("Client-Cert", format!(":{}:", STANDARD.encode(A)))
            .extension(issuing.clone())
            .body(Body::empty())
            .unwrap();
        PeerLeaf::install(&mut request, proof(&connection).unwrap().as_ref());
        assert_eq!(send(&router, request).await.status, status);
    }
}
