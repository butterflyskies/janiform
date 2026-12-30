//! Outbound TLS on the wire. The peer sees the negotiated group, not just
//! what the client offered. Close each connection so that discovery, both
//! key reads, the code exchange and CIMD each need their own handshake.
//! CIMD uses its public policy and the shared Setup builder; only its
//! resolver and permission to reach loopback are test-specific.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::body::Body;
use http::{header, Request, StatusCode};
use openidconnect::url::Url;
use rustls::{HandshakeKind, NamedGroup, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::cimd::transport::{FetchError, Resolve, Transport};
use crate::cimd::Setup;
use crate::{
    AuditMode, BoxFut, ClientMetadataDocuments, Config, Janiform, ManualClock, MemorySessionStore,
    OidcError, ProtectedResource, ProviderConfig, TlsPolicy,
};

use crate::oidc::test_fake_idp as fake_idp;
#[path = "../../tests/common/pq_tls/mod.rs"]
mod pq_tls;

const MODE: &str = "JANIFORM_HTTP_TLS_TEST";

// Trust the test CA only in a child running this exact case. Neither the
// environment nor the TLS provider of other tests changes.
fn run_in_child(case: &str, trust: &str) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", case, "--nocapture"])
        .env(MODE, trust)
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env_remove("SSL_CERT_DIR")
        .env_remove("SSL_CERT_FILE");
    if trust == "fixture" {
        command.env(
            "SSL_CERT_FILE",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/pq_tls/ca.pem"),
        );
    }
    let out = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("wire checks finished"),
        "{trust}: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn oidc_and_cimd_enforce_the_selected_transport_on_each_connection() {
    let Ok(mode) = std::env::var(MODE) else {
        let case = "tls::tests::oidc_and_cimd_enforce_the_selected_transport_on_each_connection";
        for trust in ["native", "fixture"] {
            run_in_child(case, trust);
        }
        return;
    };
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    tokio::time::timeout(Duration::from_secs(30), async {
        assert_eq!(TlsPolicy::default(), TlsPolicy::PreferHybrid);
        for policy in [TlsPolicy::default(), TlsPolicy::RequireHybrid] {
            if mode == "native" {
                refused(policy, pq_tls::listener(true)).await;
                continue;
            }
            accepted(policy, pq_tls::listener(true), NamedGroup::X25519MLKEM768).await;
            refused(policy, pq_tls::wrong_host()).await;
            // Resumed TLS 1.2 would have no fresh key exchange to observe.
            let mut tls12 = pq_tls::tls12();
            Arc::make_mut(&mut tls12).session_storage =
                Arc::new(rustls::server::NoServerSessionStorage {});
            for peer in [pq_tls::listener(false), tls12] {
                if policy == TlsPolicy::RequireHybrid {
                    refused(policy, peer).await;
                } else {
                    accepted(policy, peer, NamedGroup::X25519).await;
                }
            }
        }
        if mode == "fixture" {
            strict_refuses_cleartext_before_connecting().await;
        }
    })
    .await
    .unwrap();
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    println!("wire checks finished");
}

struct Loopback;

impl Resolve for Loopback {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFut<'a, std::io::Result<Vec<IpAddr>>> {
        assert_eq!(host, "localhost");
        Box::pin(async { Ok(vec![Ipv4Addr::LOCALHOST.into()]) })
    }
}

struct Peer {
    listener: TcpListener,
    tls: TlsAcceptor,
    issuer: String,
    document: Url,
    oidc: Janiform,
    cimd: Arc<dyn Transport>,
    policy: TlsPolicy,
}

const NOW: u64 = 1_700_000_000;

fn handle(issuer: &str, policy: TlsPolicy) -> Janiform {
    let provider = ProviderConfig::new(issuer, "app", "https://app.test/callback");
    let provider = match policy {
        TlsPolicy::PreferHybrid => provider,
        TlsPolicy::RequireHybrid => provider.require_hybrid(),
    };
    Janiform::new(
        Config {
            provider,
            session_ttl: Duration::from_secs(60),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(Arc::new(ManualClock::new(
        UNIX_EPOCH + Duration::from_secs(NOW),
    )))
}

impl Peer {
    async fn new(policy: TlsPolicy, config: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("https://{addr}");
        let document = Url::parse(&format!("https://localhost:{}/client", addr.port())).unwrap();
        let oidc = handle(&issuer, policy);
        let documents = ClientMetadataDocuments::new();
        let documents = match policy {
            TlsPolicy::PreferHybrid => documents,
            TlsPolicy::RequireHybrid => documents.require_hybrid(),
        };
        let cimd = Setup::allowing_loopback(documents, Arc::new(Loopback)).transport;
        Self {
            listener,
            tls: TlsAcceptor::from(config),
            issuer,
            document,
            oidc,
            cimd,
            policy,
        }
    }

    async fn reply(&self, group: NamedGroup, request: &str, body: Value) {
        let (socket, _) = self.listener.accept().await.unwrap();
        let stream = self.tls.accept(socket).await.unwrap();
        let connection = stream.get_ref().1;
        assert_eq!(
            connection.negotiated_key_exchange_group().unwrap().name(),
            group,
            "{request}"
        );
        if self.policy == TlsPolicy::RequireHybrid {
            assert_eq!(
                connection.handshake_kind(),
                Some(HandshakeKind::Full),
                "{request}"
            );
        }
        Self::respond(stream, request, body).await;
    }

    async fn respond(stream: impl AsyncRead + AsyncWrite + Unpin, request: &str, body: Value) {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("{request} HTTP/1.1\r\n"));
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = n.trim().parse().unwrap();
            }
        }
        reader.read_exact(&mut vec![0; length]).await.unwrap();
        let body = body.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        reader
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
        reader.get_mut().flush().await.unwrap();
    }

    fn no_pending_connections(self) {
        assert_eq!(
            self.listener
                .into_std()
                .unwrap()
                .accept()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    async fn reject(&self) {
        let (socket, _) = self.listener.accept().await.unwrap();
        assert!(
            self.tls.accept(socket).await.is_err(),
            "TLS unexpectedly succeeded"
        );
    }
}

async fn refused(policy: TlsPolicy, config: Arc<ServerConfig>) {
    let peer = Peer::new(policy, config).await;
    let (routes, ()) = tokio::join!(peer.oidc.routes(), peer.reject());
    assert!(matches!(routes, Err(OidcError::Discovery(_))));
    let resource = ProtectedResource::new("https://resource.test/mcp");
    let (resource, ()) = tokio::join!(peer.oidc.resource_server(&resource), peer.reject());
    assert!(matches!(resource, Err(OidcError::Discovery(_))));
    let (document, ()) = tokio::join!(peer.cimd.fetch(&peer.document), peer.reject());
    assert_eq!(document, Err(FetchError::Connect));
    // Both clients have returned. No retry, even if it too would fail.
    peer.no_pending_connections();
}

// The test transport deliberately permits loopback HTTP. Strict TLS
// must still stop both clients before they send anything.
async fn strict_refuses_cleartext_before_connecting() {
    let mut peer = Peer::new(TlsPolicy::RequireHybrid, pq_tls::listener(true)).await;
    peer.document.set_scheme("http").unwrap();
    let plain = peer.issuer.replace("https:", "http:");
    let oidc = handle(&plain, TlsPolicy::RequireHybrid);
    tokio::select! {
        _ = peer.listener.accept() => panic!("unexpected plaintext connection"),
        _ = async {
            assert!(oidc.routes().await.is_err());
            assert!(peer.cimd.fetch(&peer.document).await.is_err());
        } => {}
    }
    peer.no_pending_connections();
}

async fn accepted(policy: TlsPolicy, config: Arc<ServerConfig>, group: NamedGroup) {
    let peer = Peer::new(policy, config).await;
    let issuer = &peer.issuer;
    let metadata = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"]
    });
    let (routes, ()) = tokio::join!(peer.oidc.routes(), async {
        peer.reply(
            group,
            "GET /.well-known/openid-configuration",
            metadata.clone(),
        )
        .await;
        peer.reply(group, "GET /jwks", json!({"keys":[]})).await;
    });
    let router = routes.unwrap();
    let login = router
        .clone()
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let location = Url::parse(login.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let param = |name: &str| location.query_pairs().find(|(k, _)| k == name).unwrap().1;
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let callback = Request::get(format!("/callback?state={}&code=fixture", param("state")))
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();

    // A plausible token from an unpublished key earns a refresh, never
    // a session. Both the exchange and the refresh must use the policy.
    let signer = fake_idp::FakeIdp::start().await;
    let token = signer.mint(
        &json!({"alg":"EdDSA","kid":"missing"}),
        &json!({
            "iss":issuer, "sub":"test", "aud":"app", "nonce":param("nonce"),
            "iat":NOW, "exp":NOW+300
        }),
        fake_idp::By::Signer,
    );
    let (result, ()) = tokio::join!(router.oneshot(callback), async {
        peer.reply(
            group,
            "POST /token",
            json!({"access_token":"fixture","token_type":"Bearer","id_token":token}),
        )
        .await;
        peer.reply(group, "GET /jwks", json!({"keys":[]})).await;
    });
    assert_eq!(result.unwrap().status(), StatusCode::BAD_REQUEST);
    // External-resource discovery uses the provider policy too, rather
    // than constructing an independent default TLS client.
    let resource = ProtectedResource::new("https://resource.test/mcp");
    let (resource, ()) = tokio::join!(peer.oidc.resource_server(&resource), async {
        peer.reply(group, "GET /.well-known/openid-configuration", metadata)
            .await;
        peer.reply(group, "GET /jwks", json!({"keys":[]})).await;
    });
    assert!(resource.is_ok());
    for _ in 0..2 {
        let (document, ()) = tokio::join!(
            peer.cimd.fetch(&peer.document),
            peer.reply(group, "GET /client", json!({}))
        );
        assert_eq!(document.unwrap().body, b"{}");
    }
    if group == NamedGroup::X25519 {
        // Keep OIDC at its default. Only CIMD changes: that same peer
        // must now fail the handshake, with no retry.
        let strict = Setup::allowing_loopback(
            ClientMetadataDocuments::new().require_hybrid(),
            Arc::new(Loopback),
        );
        let (document, ()) = tokio::join!(strict.transport.fetch(&peer.document), peer.reject());
        assert_eq!(document, Err(FetchError::Connect));
        peer.no_pending_connections();
    }
}

/// How a server settles the group of a handshake.
#[derive(Clone, Copy)]
enum Server {
    Classical,
    /// Has both groups and follows the client's list of supported groups,
    /// asking again when the share for its choice was not sent.
    PicksFromTheList,
    /// Has both groups and settles for a share it was sent. rustls cannot
    /// be told to, so it is given only the group such a server would take.
    TakesAShareItWasSent,
}

/// The group the server agreed and the kind of handshake it saw.
type Seen = (NamedGroup, HandshakeKind);

/// Reads the header of the first TLS record, however it is split, and
/// returns the record's length and a stream that starts at the header.
async fn first_record(socket: TcpStream) -> (u16, impl AsyncRead + AsyncWrite + Unpin) {
    let (mut read, write) = socket.into_split();
    let mut header = [0; 5];
    read.read_exact(&mut header).await.unwrap();
    let length = u16::from_be_bytes([header[3], header[4]]);
    let replayed = std::io::Cursor::new(header).chain(read);
    (length, tokio::io::join(replayed, write))
}

/// Janiform's two default clients, kept while the server behind their one
/// address changes.
struct Running {
    peer: Peer,
    provider: reqwest::Client,
}

impl Running {
    async fn start() -> Self {
        let peer = Peer::new(TlsPolicy::default(), pq_tls::listener(false)).await;
        let config = ProviderConfig::new(&peer.issuer, "app", "https://app.test/callback");
        let issuer = openidconnect::IssuerUrl::new(peer.issuer.clone()).unwrap();
        let provider = crate::oidc::provider_client(&config, &issuer).unwrap();
        Self { peer, provider }
    }

    /// One request from each client, the provider's first.
    async fn meet(&self, server: Server) -> [Seen; 2] {
        let jwks = format!("{}/jwks", self.peer.issuer);
        let (keys, provider) = tokio::join!(
            self.provider.get(jwks).send(),
            self.handshake(server, "GET /jwks")
        );
        assert!(keys.unwrap().status().is_success());
        let (document, cimd) = tokio::join!(
            self.peer.cimd.fetch(&self.peer.document),
            self.handshake(server, "GET /client")
        );
        assert_eq!(document.unwrap().body, b"{}");
        [provider, cimd]
    }

    /// Accepts a new connection, so a client that reused one would hang.
    async fn handshake(&self, server: Server, request: &str) -> Seen {
        let (socket, _) = self.peer.listener.accept().await.unwrap();
        match server {
            Server::Classical => Self::settle(socket, false, request).await,
            Server::PicksFromTheList => Self::settle(socket, true, request).await,
            Server::TakesAShareItWasSent => {
                // Assumed from the size, not read from the key shares: a
                // hybrid share holds an ML-KEM-768 key of 1184 bytes, and
                // the rest of these clients' hello is far smaller.
                let (length, socket) = first_record(socket).await;
                Self::settle(socket, length > 1184, request).await
            }
        }
    }

    /// Sends no ticket, so no later handshake can resume.
    async fn settle(
        socket: impl AsyncRead + AsyncWrite + Unpin,
        hybrid: bool,
        request: &str,
    ) -> Seen {
        let mut config = pq_tls::listener(hybrid);
        Arc::make_mut(&mut config).send_tls13_tickets = 0;
        let stream = TlsAcceptor::from(config).accept(socket).await.unwrap();
        let connection = stream.get_ref().1;
        let seen = (
            connection.negotiated_key_exchange_group().unwrap().name(),
            connection.handshake_kind().unwrap(),
        );
        Peer::respond(stream, request, json!({})).await;
        seen
    }
}

const CLASSICAL: Seen = (NamedGroup::X25519, HandshakeKind::Full);
const HYBRID: Seen = (NamedGroup::X25519MLKEM768, HandshakeKind::Full);

#[tokio::test]
async fn a_record_header_split_across_two_writes_is_read_whole_and_replayed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let hello = [0x16, 3, 1, 0x04, 0xa1, 1];
    client.write_all(&hello[..2]).await.unwrap();
    socket.readable().await.unwrap();
    let mut reading = std::pin::pin!(first_record(socket));
    // With only the first piece there, it must wait.
    assert!(tokio::time::timeout(Duration::ZERO, &mut reading)
        .await
        .is_err());
    client.write_all(&hello[2..]).await.unwrap();
    client.shutdown().await.unwrap();
    let (length, mut stream) = reading.await;
    assert_eq!(length, 0x04a1);
    let mut replayed = Vec::new();
    stream.read_to_end(&mut replayed).await.unwrap();
    assert_eq!(replayed, hello);
}

/// A client remembers the group a server last chose, so after a classical
/// one it sends no hybrid share. A server that picks hybrid from the
/// client's list asks for that share, and the client then remembers hybrid.
#[tokio::test]
async fn a_running_client_follows_a_server_that_picks_hybrid_from_its_list() {
    if std::env::var(MODE).is_err() {
        let case = "tls::tests::a_running_client_follows_a_server_that_picks_hybrid_from_its_list";
        return run_in_child(case, "fixture");
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let running = Running::start().await;
        assert_eq!(running.meet(Server::Classical).await, [CLASSICAL; 2]);
        let retried = (
            NamedGroup::X25519MLKEM768,
            HandshakeKind::FullWithHelloRetryRequest,
        );
        assert_eq!(running.meet(Server::PicksFromTheList).await, [retried; 2]);
        assert_eq!(running.meet(Server::PicksFromTheList).await, [HYBRID; 2]);
    })
    .await
    .unwrap();
    println!("wire checks finished");
}

/// With a server that takes whatever share it is sent, the remembered
/// group keeps a running client classical. New clients reach hybrid.
#[tokio::test]
async fn a_running_client_stays_classical_with_a_server_that_takes_its_share() {
    if std::env::var(MODE).is_err() {
        let case =
            "tls::tests::a_running_client_stays_classical_with_a_server_that_takes_its_share";
        return run_in_child(case, "fixture");
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let running = Running::start().await;
        assert_eq!(running.meet(Server::Classical).await, [CLASSICAL; 2]);
        for _ in 0..2 {
            assert_eq!(
                running.meet(Server::TakesAShareItWasSent).await,
                [CLASSICAL; 2]
            );
        }
        let restarted = Running::start().await;
        assert_eq!(
            restarted.meet(Server::TakesAShareItWasSent).await,
            [HYBRID; 2]
        );
    })
    .await
    .unwrap();
    println!("wire checks finished");
}
