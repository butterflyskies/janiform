//! ADR-0027 D119: a separate resource server reads the issuer's actual
//! published keys at discovery and refresh, across an algorithm change.
//! Only the OIDC discovery document is synthetic: Janiform publishes
//! RFC 8414 metadata, not the OIDC document expected by this validator.
mod common;
#[path = "common/pq_tls/mod.rs"]
mod pq_tls;

use axum::{body::Body, routing::get, serve::Listener, Json, Router};
use common::token::{self, JWKS_PATH, MCP, T0};
use http::{Request, StatusCode};
use janiform::{
    require_principal, AuditMode, AuthorizationServerConfig, Config, Janiform, ManualClock,
    MemoryGrantStore, MemorySessionStore, MemorySigningKeyStore, ProtectedResource, ProviderConfig,
    SigningAlgorithm::{self, Ed25519, MlDsa65, Rs256},
    VerifiedPrincipal, DEFAULT_JWKS_REFETCH_INTERVAL,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

struct Https(TcpListener, TlsAcceptor);
impl Listener for Https {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (tcp, addr) = self.0.accept().await.unwrap();
        (self.1.accept(tcp).await.unwrap(), addr)
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

struct Setup {
    issuer: String,
    clock: Arc<ManualClock>,
    reads: Arc<Mutex<Vec<Value>>>,
    published: Arc<Mutex<Router>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Setup {
    async fn start() -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("https://{}/oauth", socket.local_addr().unwrap());
        let doc = json!({
            "issuer":issuer,
            "jwks_uri":format!("{issuer}/jwks"),
            "authorization_endpoint":format!("{issuer}/authorize"),
            "token_endpoint":format!("{issuer}/token"),
            "response_types_supported":["code"],
            "subject_types_supported":["public"],
            "id_token_signing_alg_values_supported":["EdDSA"]
        });
        let published = Arc::new(Mutex::new(Router::new()));
        let reads = Arc::new(Mutex::new(Vec::new()));
        let host = published.clone();
        let seen = reads.clone();
        let app = Router::new()
            .route(
                "/oauth/.well-known/openid-configuration",
                get(move || async move { Json(doc) }),
            )
            .route(
                JWKS_PATH,
                get(move || async move {
                    let router = host.lock().unwrap().clone();
                    let reply = token::call(&router, "GET", JWKS_PATH).await;
                    assert_eq!(reply.status, StatusCode::OK);
                    seen.lock().unwrap().push(reply.json());
                    (reply.status, reply.headers, reply.body)
                }),
            );
        let listener = Https(socket, TlsAcceptor::from(pq_tls::listener(true)));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            issuer,
            reads,
            published,
            clock: Arc::new(ManualClock::new(token::t0())),
            server,
        }
    }

    fn host(&self, provider: ProviderConfig) -> Janiform {
        Janiform::new(
            Config {
                provider,
                session_ttl: Duration::from_secs(3600),
            },
            Arc::new(MemorySessionStore::default()),
            AuditMode::DiagnosticOnly,
        )
        .unwrap()
        .with_clock(self.clock.clone())
    }

    fn signer(&self, keys: Arc<MemorySigningKeyStore>, alg: SigningAlgorithm) -> Router {
        let redirect = self.issuer.replace("/oauth", "/auth/callback");
        let jf = self
            .host(ProviderConfig::new(token::UPSTREAM, "app", redirect))
            .with_authorization_server(
                AuthorizationServerConfig::new(&self.issuer, [MCP])
                    .with_signing_algorithm(alg)
                    .with_key_rotation_period(Duration::from_secs(30))
                    .with_key_publish_lead(Duration::from_secs(10))
                    .with_access_token_ttl(Duration::from_secs(token::TTL)),
                token::scopes(),
                token::clients(&token::known()[..1]),
                Arc::new(MemoryGrantStore::default()),
                keys,
            )
            .unwrap();
        jf.compose(Router::new()).unwrap()
    }

    async fn issue(&self, router: &Router, now: u64, id: &str) -> String {
        let k = &token::known()[0];
        let mut claims = token::claims(k.id, id, now);
        claims["aud"] = json!(self.issuer);
        let assertion = token::sign(&token::header(&k.key), &claims, &k.key);
        let reply = token::post_token(router, &token::form(&assertion, MCP, None), &[]).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "issue {id}: {:?}",
            reply.error()
        );
        reply.json()["access_token"].as_str().unwrap().to_owned()
    }

    async fn discover(&self) -> Router {
        let jf = self.host(ProviderConfig::new(&self.issuer, "api", token::REDIRECT));
        let server = jf
            .resource_server(&ProtectedResource::new(MCP))
            .await
            .unwrap();
        Router::new()
            .route(
                "/who",
                get(|who: VerifiedPrincipal| async move {
                    format!("{}\n{}", who.subject.as_str(), who.issuer.as_str())
                }),
            )
            .route_layer(require_principal())
            .layer(server.layer())
    }

    async fn check(&self, router: &Router, token: &str) -> StatusCode {
        let reply = token::send(
            router,
            Request::get("/who")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        if reply.status == StatusCode::OK {
            assert_eq!(reply.text(), format!("indexer\n{}", self.issuer));
        }
        reply.status
    }

    fn count(&self) -> usize {
        self.reads.lock().unwrap().len()
    }
    fn check_publication(&self, index: usize, headers: &[Value]) {
        let log = self.reads.lock().unwrap();
        let keys = log[index]["keys"].as_array().unwrap();
        for header in headers {
            assert!(
                keys.iter()
                    .any(|k| k["kid"] == header["kid"] && k["alg"] == header["alg"]),
                "read {index} must carry {}",
                header["alg"]
            );
        }
    }
}

async fn rollover(from: SigningAlgorithm, to: SigningAlgorithm, old_alg: &str, new_alg: &str) {
    let s = Setup::start().await;
    let keys = Arc::new(MemorySigningKeyStore::default());
    let first = s.signer(keys.clone(), from);
    let initial = s.issue(&first, T0, "initial").await;
    *s.published.lock().unwrap() = first;
    let cold = s.discover().await;
    assert_eq!(s.count(), 1);
    s.check_publication(0, &[token::parts(&initial).0]);
    // Spend the cold reader's refresh before Next exists. This third
    // signing key is valid but never published by the fixture.
    let other = s.signer(Arc::default(), Ed25519);
    let unknown = s.issue(&other, T0, "unpublished").await;
    assert_eq!(s.check(&cold, &unknown).await, StatusCode::UNAUTHORIZED);
    assert_eq!(s.count(), 2);
    let selected = s.signer(keys, to);
    s.clock.advance(Duration::from_secs(20));
    s.issue(&selected, T0 + 20, "lead").await;
    *s.published.lock().unwrap() = selected.clone();
    // One reader relies solely on discovery. The other spends its
    // refresh during the publication lead, holding the very same set.
    let direct = s.discover().await;
    let warm = s.discover().await;
    assert_eq!(s.count(), 4);
    assert_eq!(s.check(&warm, &unknown).await, StatusCode::UNAUTHORIZED);
    assert_eq!(s.count(), 5);
    s.clock.advance(Duration::from_secs(9));
    let old = s.issue(&selected, T0 + 29, "old").await;
    s.clock.advance(Duration::from_secs(1));
    let new = s.issue(&selected, T0 + 30, "new").await;
    let headers = [token::parts(&old).0, token::parts(&new).0];
    assert_eq!(headers[0]["alg"], old_alg);
    assert_eq!(headers[1]["alg"], new_alg);
    assert_ne!(headers[0]["kid"], headers[1]["kid"]);
    for i in 0..2 {
        s.check_publication(i, &headers[..1]);
        assert_eq!(
            s.reads.lock().unwrap()[i]["keys"].as_array().unwrap().len(),
            1
        );
    }
    for i in 2..5 {
        s.check_publication(i, &headers);
    }
    let direct_status = [s.check(&direct, &old).await, s.check(&direct, &new).await];
    let warm_status = [s.check(&warm, &old).await, s.check(&warm, &new).await];
    assert_eq!(s.check(&cold, &new).await, StatusCode::UNAUTHORIZED);
    assert_eq!(s.check(&cold, &old).await, StatusCode::OK);
    s.clock
        .advance(DEFAULT_JWKS_REFETCH_INTERVAL - Duration::from_secs(31));
    assert_eq!(s.check(&cold, &new).await, StatusCode::UNAUTHORIZED);
    assert_eq!(s.count(), 5, "no new reads before cooldown ends");
    s.clock.advance(Duration::from_secs(1));
    let cold_status = [s.check(&cold, &new).await, s.check(&cold, &old).await];
    assert_eq!(
        (direct_status, warm_status, cold_status, s.count()),
        (
            [StatusCode::OK; 2],
            [StatusCode::OK; 2],
            [StatusCode::OK; 2],
            6
        ),
        "discovery [old,new], warm [old,new], cold [new,old], total key reads"
    );
    s.check_publication(5, &headers);
    s.clock
        .advance(Duration::from_secs(28 + token::TTL) - DEFAULT_JWKS_REFETCH_INTERVAL);
    for reader in [&direct, &warm, &cold] {
        assert_eq!(s.check(reader, &old).await, StatusCode::OK);
    }
    // The sets of `direct` and `warm` are 308 s old here, past the 300 s
    // refresh age (D28), and that of `cold` 268 s.
    assert_eq!(s.count(), 8, "one refresh each for the two older sets");
    s.clock.advance(Duration::from_secs(1));
    for reader in [&direct, &warm, &cold] {
        assert_eq!(s.check(reader, &old).await, StatusCode::UNAUTHORIZED);
        assert_eq!(s.check(reader, &new).await, StatusCode::OK);
    }
    assert_eq!(s.count(), 8);
}

fn probe(name: &str, from: SigningAlgorithm, to: SigningAlgorithm, old_alg: &str, new_alg: &str) {
    const MODE: &str = "JANIFORM_REMOTE_ROLLOVER";
    if std::env::var(MODE).is_ok() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(30),
                    rollover(from, to, old_alg, new_alg),
                )
                .await
                .unwrap();
            });
        println!("rollover checked");
        return;
    }
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(MODE, "1")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env_remove("SSL_CERT_DIR")
        .env(
            "SSL_CERT_FILE",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/pq_tls/ca.pem"),
        )
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && out.contains("rollover checked"),
        "{out}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn ed25519_to_ed25519() {
    probe("ed25519_to_ed25519", Ed25519, Ed25519, "EdDSA", "EdDSA")
}
#[test]
fn ed25519_to_ml_dsa() {
    probe("ed25519_to_ml_dsa", Ed25519, MlDsa65, "EdDSA", "ML-DSA-65")
}
#[test]
fn ml_dsa_to_ed25519() {
    probe("ml_dsa_to_ed25519", MlDsa65, Ed25519, "ML-DSA-65", "EdDSA")
}

// Each RSA key here is one the issuer generates, and the server that checks
// its tokens reads it with openidconnect, whose RSA is the `rsa` crate's.
#[test]
fn rs256_to_rs256() {
    probe("rs256_to_rs256", Rs256, Rs256, "RS256", "RS256")
}
#[test]
fn rs256_to_ed25519() {
    probe("rs256_to_ed25519", Rs256, Ed25519, "RS256", "EdDSA")
}
#[test]
fn ed25519_to_rs256() {
    probe("ed25519_to_rs256", Ed25519, Rs256, "EdDSA", "RS256")
}
#[test]
fn rs256_to_ml_dsa() {
    probe("rs256_to_ml_dsa", Rs256, MlDsa65, "RS256", "ML-DSA-65")
}
#[test]
fn ml_dsa_to_rs256() {
    probe("ml_dsa_to_rs256", MlDsa65, Rs256, "ML-DSA-65", "RS256")
}
