//! A host with janiform's own authorization server, for the tests that
//! issue tokens (crate-internal, D26) and send them through the real
//! bearer layer of `resource_server` (D22).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use http::{Request, StatusCode};
use tower::ServiceExt;

use super::{AuthorizationServer, Holder, TokenRequest};
use crate::bearer::{Bearer, Refusal};
use crate::clock::{Clock, ManualClock};
use crate::config::{AuthorizationServerConfig, Config, ProviderConfig};
use crate::key_maker::KeyMaker;
use crate::keys::{KeyState, SigningAlgorithm, SigningKey, SigningKeyStore};
use crate::principal::VerifiedPrincipal;
use crate::resource::ProtectedResource;
use crate::scopes::{DefaultScopes, Scope, Scopes};
use crate::session::MemorySessionStore;
use crate::{AuditMode, Janiform};

pub(crate) const ISSUER: &str = "https://app.test/oauth";
pub(crate) const UPSTREAM: &str = "https://idp.test";
/// The resources the server issues for. The first requires `notes:read`.
pub(crate) const RESOURCES: [&str; 3] = [
    "https://app.test/mcp",
    "https://app.test/files",
    "https://app.test/files/admin",
];
pub(crate) const REQUIRED: &str = "notes:read";

/// The pinned start time, in seconds after the epoch.
pub(crate) const T0: u64 = 2_000_000_000;

pub(crate) fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(T0)
}

/// The declaration: `admin` implies `notes:write`, which implies
/// `notes:read`, the one advertised; `calendar:read` implies nothing, so
/// it is a declared scope that does not grant `notes:read`.
pub(crate) fn scopes() -> Scopes {
    Scopes::new(
        [
            Scope::new("notes:read", "Read your notes").advertised(),
            Scope::new("notes:write", "Change your notes").implies(["notes:read"]),
            Scope::new("admin", "Everything").implies(["notes:write"]),
            Scope::new("calendar:read", "Read your calendar"),
        ],
        DefaultScopes::Some(vec!["notes:read".into()]),
    )
    .unwrap()
}

/// One resource server of the host: its router, which answers `/whoami`
/// with the principal, and its validator, for reading a refusal's tag.
pub(crate) struct Rs {
    pub(crate) router: Router,
    pub(crate) validator: Arc<Bearer>,
}

/// One instance of the host.
pub(crate) struct Host {
    pub(crate) jf: Janiform,
    pub(crate) servers: Vec<Rs>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// The settings a test may change.
#[derive(Clone, Copy)]
pub(crate) struct Settings {
    pub(crate) ttl: u64,
    pub(crate) rotation: u64,
    pub(crate) lead: u64,
    pub(crate) deadline: u64,
    pub(crate) interval: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ttl: 300,
            rotation: 6 * 3600,
            lead: 3600,
            deadline: 300,
            interval: 60,
        }
    }
}

async fn whoami(who: VerifiedPrincipal) -> Result<String, StatusCode> {
    if who.session.is_some() {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(format!("{}\n{}", who.subject.as_str(), who.issuer.as_str()))
}

/// Polls `jf`'s revocation list once, by hand, as its refresher's first
/// tick would: a list never refreshed refuses every bearer request, in
/// either choice of [`crate::StaleRevocations`].
pub(crate) async fn refresh_once(jf: &Janiform, clock: &Arc<dyn Clock>) {
    let server = jf.authorization_server.as_deref().unwrap();
    server
        .revocations
        .poll(&*server.grants, clock.now(), clock.monotonic())
        .await
        .unwrap();
}

pub(crate) async fn host(
    store: Arc<dyn SigningKeyStore>,
    clock: Arc<ManualClock>,
    settings: Settings,
) -> Host {
    host_selecting(None, store, clock, settings).await
}

/// [`host`], selecting `algorithm`, if any, for new signing keys. Its RSA
/// keys are fixed ones.
pub(crate) async fn host_selecting(
    algorithm: Option<SigningAlgorithm>,
    store: Arc<dyn SigningKeyStore>,
    clock: Arc<ManualClock>,
    settings: Settings,
) -> Host {
    let provider = ProviderConfig::new(UPSTREAM, "app", "https://app.test/auth/callback")
        .with_jwks_refetch_interval(Duration::from_secs(settings.interval));
    let clock: Arc<dyn Clock> = clock;
    let mut server = AuthorizationServerConfig::new(ISSUER, RESOURCES)
        .with_access_token_ttl(Duration::from_secs(settings.ttl))
        .with_key_rotation_period(Duration::from_secs(settings.rotation))
        .with_key_publish_lead(Duration::from_secs(settings.lead))
        .with_key_ring_deadline(Duration::from_secs(settings.deadline));
    if let Some(algorithm) = algorithm {
        server = server.with_signing_algorithm(algorithm);
    }
    let mut jf = Janiform::new(
        Config {
            provider,
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_authorization_server(
        server,
        scopes(),
        crate::clients::Clients::default(),
        Arc::new(crate::grants::MemoryGrantStore::default()),
        store,
    )
    .unwrap();
    let server = jf.authorization_server.as_mut().and_then(Arc::get_mut);
    server.expect("not shared yet").maker = KeyMaker::fixed();
    refresh_once(&jf, &clock).await;
    let mut servers = Vec::new();
    for (i, resource) in RESOURCES.into_iter().enumerate() {
        let mut pr = ProtectedResource::new(resource);
        if i == 0 {
            pr = pr.with_scope(REQUIRED);
        }
        let rs = jf.resource_server(&pr).await.unwrap();
        let validator = rs.layer().validator().unwrap();
        let router = Router::new()
            .route("/whoami", get(whoami))
            .layer(rs.layer());
        servers.push(Rs { router, validator });
    }
    Host { jf, servers, clock }
}

impl Host {
    pub(crate) fn server(&self) -> &AuthorizationServer {
        self.jf.authorization_server.as_deref().unwrap()
    }

    pub(crate) async fn issue(&self, req: &TokenRequest) -> String {
        self.server()
            .issue(req, &self.clock, self.clock.now())
            .await
            .unwrap()
            .token
    }

    /// The key set `/jwks` answers now, from its snapshot (#45).
    pub(crate) async fn published_keys(&self) -> serde_json::Value {
        let served = self.server().published.current(&self.clock).await.unwrap();
        serde_json::from_slice(&served.body).unwrap()
    }

    /// `GET /whoami` on resource server `i` with `token`: the subject and
    /// issuer the handler saw, or the status.
    pub(crate) async fn send(&self, i: usize, token: &str) -> Result<(String, String), StatusCode> {
        let res = self.servers[i]
            .router
            .clone()
            .oneshot(
                Request::get("/whoami")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        if status != StatusCode::OK {
            return Err(status);
        }
        let body = String::from_utf8(body.to_vec()).unwrap();
        let (subject, issuer) = body.split_once('\n').unwrap();
        Ok((subject.to_string(), issuer.to_string()))
    }

    /// The tag resource server `i` refuses `token` with, if it does.
    pub(crate) async fn refusal(&self, i: usize, token: &str) -> Option<Refusal> {
        self.servers[i]
            .validator
            .verify(token, &self.clock)
            .await
            .err()
    }
}

/// A client's token request.
pub(crate) fn client(client_id: &str, resource: &str, scope: &[&str]) -> TokenRequest {
    TokenRequest {
        holder: Holder::Client { expires_by: None },
        client_id: client_id.into(),
        resource: resource.into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        generation: 0,
    }
}

/// A user's token request, from the configured upstream.
pub(crate) fn user(subject: &str, client_id: &str, resource: &str, scope: &[&str]) -> TokenRequest {
    TokenRequest {
        holder: Holder::User {
            subject: subject.into(),
            upstream: UPSTREAM.into(),
            grant: "g-1".into(),
        },
        client_id: client_id.into(),
        resource: resource.into(),
        scope: scope.iter().map(|s| s.to_string()).collect(),
        generation: 0,
    }
}

/// The header and claims of `token`, decoded by the test.
pub(crate) fn parts(token: &str) -> (serde_json::Value, serde_json::Value) {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut it = token.split('.');
    let mut next = || serde_json::from_slice(&b64.decode(it.next().unwrap()).unwrap()).unwrap();
    (next(), next())
}

/// A compact JWS of `header` and `claims` signed by `key`.
pub(crate) fn sign(
    header: &serde_json::Value,
    claims: &serde_json::Value,
    key: &SigningKey,
) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let input = format!(
        "{}.{}",
        b64.encode(header.to_string()),
        b64.encode(claims.to_string())
    );
    format!("{input}.{}", b64.encode(key.sign(input.as_bytes())))
}

/// The Current key of the stored ring.
pub(crate) async fn current_key(store: &dyn SigningKeyStore) -> SigningKey {
    store
        .load()
        .await
        .unwrap()
        .keys()
        .iter()
        .find(|k| matches!(k.state(), KeyState::Current { .. }))
        .unwrap()
        .clone()
}
