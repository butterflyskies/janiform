//! A host with janiform's own authorization server mounted by `compose`
//! (D19a), its pre-registered clients, and the client side of the token
//! endpoint: Ed25519 client keys, client assertions (RFC 7523) and token
//! requests.
//!
//! The clients sign their assertions with `ring`'s Ed25519, not the
//! ed25519-dalek code janiform verifies with, and every value the tests
//! expect is written out here from the registrations below, never read
//! back from janiform.

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use http::{header, HeaderMap, Request, StatusCode};
use janiform::{
    require_principal, AssertionUse, AuditMode, AuthorizationServerConfig, BoxFut, Client,
    ClientId, Clients, CompareAndSet, Config, DefaultScopes, GrantStore, GrantStoreError,
    InstanceId, IssuanceCharge, IssuanceLimit, IssuanceShare, Janiform, KeyRing, KeyStoreError,
    ManualClock, MemoryGrantStore, MemorySessionStore, MemorySigningKeyStore, ProtectedResource,
    ProviderConfig, Scope, Scopes, SessionStore, SigningKeyStore, StaleRevocations,
    VerifiedPrincipal, DEFAULT_KEY_PUBLISH_LEAD,
};
use openidconnect::url::form_urlencoded;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::de::{Deserializer as _, IgnoredAny, MapAccess, Visitor};
use serde_json::{json, Value};
use tower::ServiceExt;

/// The issued-token oracle of increment 1: no JWT crate, the signature
/// checked with the published key, RFC 9068's rules written out.
#[path = "../../src/issuer/oracle.rs"]
pub mod oracle;

pub const ISSUER: &str = "https://app.test/oauth";
pub const UPSTREAM: &str = "https://idp.test";
pub const REDIRECT: &str = "https://app.test/auth/callback";
/// The token endpoint and the key set, as paths on the app's origin.
pub const TOKEN_PATH: &str = "/oauth/token";
pub const JWKS_PATH: &str = "/oauth/jwks";
/// RFC 8414, section 3.1: the well-known path, then the issuer's path.
pub const METADATA_PATH: &str = "/.well-known/oauth-authorization-server/oauth";
/// The resources the server issues for, and one it does not.
pub const MCP: &str = "https://app.test/mcp";
pub const FILES: &str = "https://app.test/files";
pub const UNCONFIGURED: &str = "https://app.test/elsewhere";
pub const RESOURCES: [&str; 2] = [MCP, FILES];
/// The access token lifetime the host configures, in seconds.
pub const TTL: u64 = 300;
/// The longest an assertion may still have to live when it arrives:
/// `exp − now` at most this (the proposed decision, written out here).
pub const MAX_ASSERTION_LIFETIME: u64 = 300;
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The pinned start time, in seconds after the epoch: far from the real
/// time, so a test that read `SystemTime::now()` could not pass by luck.
pub const T0: u64 = 2_000_000_000;

pub fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(T0)
}

/// The declaration: `admin` implies `notes:write`, which implies
/// `notes:read`; `calendar:read` implies nothing. The default for a request
/// with no `scope` is `notes:read` and `calendar:read`: wider than what
/// `indexer` and `keyless-id` are allowed, so a request of theirs with no
/// `scope` is granted `notes:read` alone.
pub fn scopes() -> Scopes {
    Scopes::new(
        [
            Scope::new("notes:read", "Read your notes").advertised(),
            Scope::new("notes:write", "Change your notes").implies(["notes:read"]),
            Scope::new("admin", "Everything").implies(["notes:write"]),
            Scope::new("calendar:read", "Read your calendar"),
        ],
        DefaultScopes::Some(vec!["notes:read".into(), "calendar:read".into()]),
    )
    .unwrap()
}

/// The declared names, and the default, as the tests know them.
pub const DECLARED: [&str; 4] = ["notes:read", "notes:write", "admin", "calendar:read"];
pub const DEFAULT: [&str; 2] = ["notes:read", "calendar:read"];

/// An Ed25519 key pair of a client, from a fixed seed byte.
pub struct ClientKey {
    pair: Ed25519KeyPair,
    pub kid: Option<&'static str>,
}

impl ClientKey {
    pub fn new(seed: u8, kid: Option<&'static str>) -> Self {
        Self {
            pair: Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap(),
            kid,
        }
    }

    /// The public key, base64url, as a JWK's `x`.
    pub fn x(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref())
    }

    /// The public JWK (RFC 8037, section 2).
    pub fn jwk(&self) -> Value {
        let mut jwk =
            json!({ "kty": "OKP", "crv": "Ed25519", "x": self.x(), "use": "sig", "alg": "EdDSA" });
        if let Some(kid) = self.kid {
            jwk["kid"] = json!(kid);
        }
        jwk
    }

    pub fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.pair.sign(input).as_ref().to_vec()
    }
}

/// A key set of `keys`, as JSON text.
pub fn jwks(keys: &[&ClientKey]) -> String {
    json!({ "keys": keys.iter().map(|k| k.jwk()).collect::<Vec<_>>() }).to_string()
}

/// A client the host registers, as the tests know it.
pub struct Known {
    pub id: &'static str,
    pub key: ClientKey,
    pub scopes: &'static [&'static str],
    pub resources: &'static [&'static str],
    pub client_credentials: bool,
}

/// The host's clients, written out:
///
/// - `indexer`: key `i1`; `notes:read` and `notes:write`; the MCP resource;
///   client credentials.
/// - `reporter`: key `r1`; `calendar:read` and `admin`; both resources;
///   client credentials.
/// - `dormant`: key `d1`; `notes:read`; the MCP resource; not registered
///   for client credentials.
/// - `keyless-id`: one key with no `kid`; `notes:read`; the files resource;
///   client credentials.
///
/// And `stranger`, whose key no client has, which is not registered.
pub fn known() -> Vec<Known> {
    vec![
        Known {
            id: "indexer",
            key: ClientKey::new(1, Some("i1")),
            scopes: &["notes:read", "notes:write"],
            resources: &[MCP],
            client_credentials: true,
        },
        Known {
            id: "reporter",
            key: ClientKey::new(2, Some("r1")),
            scopes: &["calendar:read", "admin"],
            resources: &[MCP, FILES],
            client_credentials: true,
        },
        Known {
            id: "dormant",
            key: ClientKey::new(3, Some("d1")),
            scopes: &["notes:read"],
            resources: &[MCP],
            client_credentials: false,
        },
        Known {
            id: "keyless-id",
            key: ClientKey::new(4, None),
            scopes: &["notes:read"],
            resources: &[FILES],
            client_credentials: true,
        },
    ]
}

/// A key no client has registered.
pub fn stranger_key() -> ClientKey {
    ClientKey::new(9, Some("s1"))
}

/// The registrations of `known`.
pub fn clients(known: &[Known]) -> Clients {
    Clients::new(known.iter().map(|k| {
        let mut c = Client::private_key_jwt(k.id, jwks(&[&k.key]))
            .scopes(k.scopes.iter().copied())
            .resources(k.resources.iter().copied());
        if k.client_credentials {
            c = c.client_credentials();
        }
        c
    }))
    .unwrap()
}

/// A JWT of `header` and `claims` signed with `key`, as a client makes it.
pub fn sign(header: &Value, claims: &Value, key: &ClientKey) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let input = format!(
        "{}.{}",
        b64.encode(header.to_string()),
        b64.encode(claims.to_string())
    );
    format!("{input}.{}", b64.encode(key.sign(input.as_bytes())))
}

/// The header of a correct assertion signed with `key`.
pub fn header(key: &ClientKey) -> Value {
    let mut h = json!({ "alg": "EdDSA", "typ": "client-authentication+jwt" });
    if let Some(kid) = key.kid {
        h["kid"] = json!(kid);
    }
    h
}

/// The claims of a correct assertion of `client`, made at `now` (seconds
/// after the epoch) and good for 60 s.
pub fn claims(client: &str, jti: &str, now: u64) -> Value {
    json!({
        "iss": client,
        "sub": client,
        "aud": ISSUER,
        "exp": now + 60,
        "iat": now,
        "jti": jti,
    })
}

/// A correct assertion of `client`, signed with its key.
pub fn assertion(k: &Known, jti: &str, now: u64) -> String {
    sign(&header(&k.key), &claims(k.id, jti, now), &k.key)
}

/// The form of a correct client credentials request with `assertion`.
pub fn form(assertion: &str, resource: &str, scope: Option<&str>) -> Vec<(String, String)> {
    let mut f = vec![
        ("grant_type".into(), "client_credentials".into()),
        ("client_assertion_type".into(), ASSERTION_TYPE.into()),
        ("client_assertion".into(), assertion.into()),
        ("resource".into(), resource.into()),
    ];
    if let Some(s) = scope {
        f.push(("scope".into(), s.into()));
    }
    f
}

/// One host instance: janiform composed in front of an app.
pub struct Host {
    pub jf: Arc<Janiform>,
    pub router: Router,
    pub clock: Arc<ManualClock>,
    pub keys: Arc<MemorySigningKeyStore>,
    pub grants: Arc<dyn GrantStore>,
    pub sessions: Arc<MemorySessionStore>,
}

/// The app janiform is composed in front of: `GET /app` answers `app`, any
/// other path answers 418 with `app fallback`, so a test can tell the
/// app's answer from janiform's. The MCP resource is guarded by
/// janiform's own resource server and answers `/mcp/whoami` with the
/// principal's subject and issuer.
async fn app(jf: &Janiform) -> Router {
    let rs = jf
        .resource_server(&ProtectedResource::new(MCP))
        .await
        .unwrap();
    let mcp = Router::new()
        .route("/mcp/whoami", get(whoami))
        .route_layer(require_principal())
        .layer(rs.layer());
    Router::new()
        .route("/app", get(|| async { "app" }))
        .merge(rs.metadata())
        .merge(mcp)
        .fallback(|| async { (StatusCode::IM_A_TEAPOT, "app fallback") })
}

async fn whoami(who: VerifiedPrincipal) -> String {
    format!("{}\n{}", who.subject.as_str(), who.issuer.as_str())
}

/// A host with `known`'s clients, `audit` as its audit mode, and fresh
/// stores, starting at [`t0`].
pub async fn host(known: &[Known], audit: AuditMode) -> Host {
    host_on(
        known,
        audit,
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemorySigningKeyStore::default()),
        Arc::new(MemoryGrantStore::default()),
    )
    .await
}

/// A host on the given clock and stores, so that two hosts can share them
/// and stand for two instances.
pub async fn host_on(
    known: &[Known],
    audit: AuditMode,
    clock: Arc<ManualClock>,
    keys: Arc<MemorySigningKeyStore>,
    grants: Arc<dyn GrantStore>,
) -> Host {
    host_on_with(
        known,
        audit,
        clock,
        keys,
        grants,
        Lifetimes::new(TTL, DEFAULT_KEY_PUBLISH_LEAD),
    )
    .await
}

/// [`host_on`], with a revocation list never refreshed: every valid
/// bearer token is refused 503 until the test refreshes it.
pub async fn host_on_unrefreshed(
    known: &[Known],
    audit: AuditMode,
    clock: Arc<ManualClock>,
    keys: Arc<MemorySigningKeyStore>,
    grants: Arc<dyn GrantStore>,
) -> Host {
    let mut lifetimes = Lifetimes::new(TTL, DEFAULT_KEY_PUBLISH_LEAD);
    lifetimes.refresh = false;
    host_on_with(known, audit, clock, keys, grants, lifetimes).await
}

async fn host_on_with(
    known: &[Known],
    audit: AuditMode,
    clock: Arc<ManualClock>,
    keys: Arc<MemorySigningKeyStore>,
    grants: Arc<dyn GrantStore>,
    lifetimes: Lifetimes,
) -> Host {
    let sessions = Arc::new(MemorySessionStore::default());
    let (jf, router) = compose_on(
        known,
        audit,
        clock.clone(),
        keys.clone() as Arc<dyn SigningKeyStore>,
        grants.clone(),
        sessions.clone(),
        lifetimes,
    )
    .await;
    Host {
        jf: Arc::new(jf),
        router,
        clock,
        keys,
        grants,
        sessions,
    }
}

/// A host with `known`'s clients on fresh stores, starting at [`t0`],
/// whose stale revocation list does as `stale` says, and has never been
/// refreshed: every valid bearer token is refused 503 until the test
/// refreshes it.
pub async fn host_stale(known: &[Known], stale: StaleRevocations) -> Host {
    let clock = Arc::new(ManualClock::new(t0()));
    let keys = Arc::new(MemorySigningKeyStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let sessions = Arc::new(MemorySessionStore::default());
    let mut lifetimes = Lifetimes::new(TTL, DEFAULT_KEY_PUBLISH_LEAD);
    lifetimes.stale = Some(stale);
    lifetimes.refresh = false;
    let (jf, router) = compose_on(
        known,
        AuditMode::DiagnosticOnly,
        clock.clone(),
        keys.clone() as Arc<dyn SigningKeyStore>,
        grants.clone(),
        sessions.clone(),
        lifetimes,
    )
    .await;
    Host {
        jf: Arc::new(jf),
        router,
        clock,
        keys,
        grants,
        sessions,
    }
}

/// A handle at [`t0`] on any key store, with no client, no routes and no
/// validator, for a test of the host's own calls on it.
pub fn handle_on(audit: AuditMode, keys: Arc<dyn SigningKeyStore>) -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", REDIRECT),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        audit,
    )
    .unwrap()
    .with_clock(Arc::new(ManualClock::new(t0())))
    .with_authorization_server(
        AuthorizationServerConfig::new(ISSUER, RESOURCES),
        scopes(),
        Clients::new([]).unwrap(),
        Arc::new(MemoryGrantStore::default()),
        keys,
    )
    .unwrap()
}

/// The router of a host at [`t0`] on any key store and grant store, such as
/// the failing ones below.
pub async fn router_on(
    known: &[Known],
    audit: AuditMode,
    keys: Arc<dyn SigningKeyStore>,
    grants: Arc<dyn GrantStore>,
) -> Router {
    compose_on(
        known,
        audit,
        Arc::new(ManualClock::new(t0())),
        keys,
        grants,
        Arc::new(MemorySessionStore::default()),
        Lifetimes::new(TTL, DEFAULT_KEY_PUBLISH_LEAD),
    )
    .await
    .1
}

/// The router of a host on `clock` and any key store, such as the failing
/// and counting ones below, for a test that moves time under it.
pub async fn router_on_clock(
    known: &[Known],
    keys: Arc<dyn SigningKeyStore>,
    clock: Arc<ManualClock>,
) -> Router {
    router_with_lead(known, keys, clock, DEFAULT_KEY_PUBLISH_LEAD).await
}

/// [`router_on_clock`], with a key publish lead of `lead` instead of the
/// default hour.
pub async fn router_with_lead(
    known: &[Known],
    keys: Arc<dyn SigningKeyStore>,
    clock: Arc<ManualClock>,
    lead: Duration,
) -> Router {
    compose_on(
        known,
        AuditMode::DiagnosticOnly,
        clock,
        keys,
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySessionStore::default()),
        Lifetimes::new(TTL, lead),
    )
    .await
    .1
}

/// The router of a host at [`t0`], on fresh stores, whose access tokens
/// live `ttl` seconds instead of [`TTL`].
pub async fn router_with_ttl(known: &[Known], ttl: u64) -> Router {
    router_with_ttl_on(
        known,
        ttl,
        Arc::new(MemorySigningKeyStore::default()),
        Arc::new(MemoryGrantStore::default()),
        Arc::new(ManualClock::new(t0())),
    )
    .await
}

/// [`router_with_ttl`], on `clock` and any key and grant stores.
pub async fn router_with_ttl_on(
    known: &[Known],
    ttl: u64,
    keys: Arc<dyn SigningKeyStore>,
    grants: Arc<dyn GrantStore>,
    clock: Arc<ManualClock>,
) -> Router {
    compose_on(
        known,
        AuditMode::DiagnosticOnly,
        clock,
        keys,
        grants,
        Arc::new(MemorySessionStore::default()),
        Lifetimes::new(ttl, DEFAULT_KEY_PUBLISH_LEAD),
    )
    .await
    .1
}

/// The issuance limit a host is built with: rate `I` a second, capacity
/// `B`, and each client's share as `(numerator, denominator)`.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub rate: u32,
    pub capacity: u32,
    pub share: (u32, u32),
}

/// The router of a host on `clock`, `grants` and `audit`, whose issuance
/// limit is `limit` instead of the default.
pub async fn router_with_limit(
    known: &[Known],
    audit: AuditMode,
    clock: Arc<ManualClock>,
    grants: Arc<dyn GrantStore>,
    limit: Limit,
) -> Router {
    let mut lifetimes = Lifetimes::new(TTL, DEFAULT_KEY_PUBLISH_LEAD);
    lifetimes.limit = Some(limit);
    compose_on(
        known,
        audit,
        clock,
        Arc::new(MemorySigningKeyStore::default()),
        grants,
        Arc::new(MemorySessionStore::default()),
        lifetimes,
    )
    .await
    .1
}

/// A host at [`t0`] on fresh stores, whose access tokens live `ttl`
/// seconds and whose issuance limit is `limit`: the handle, its router,
/// its clock and its grant store.
pub async fn host_with_limit(known: &[Known], ttl: u64, limit: Limit) -> Host {
    let clock = Arc::new(ManualClock::new(t0()));
    let keys = Arc::new(MemorySigningKeyStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let sessions = Arc::new(MemorySessionStore::default());
    let mut lifetimes = Lifetimes::new(ttl, DEFAULT_KEY_PUBLISH_LEAD);
    lifetimes.limit = Some(limit);
    let (jf, router) = compose_on(
        known,
        AuditMode::DiagnosticOnly,
        clock.clone(),
        keys.clone() as Arc<dyn SigningKeyStore>,
        grants.clone(),
        sessions.clone(),
        lifetimes,
    )
    .await;
    Host {
        jf: Arc::new(jf),
        router,
        clock,
        keys,
        grants,
        sessions,
    }
}

/// The access token lifetime, in seconds, and the key publish lead a
/// host is built with, its issuance limit, the default when `None`, what
/// its stale revocation list does, the default when `None`, and whether
/// its list is refreshed once before the host is handed over.
struct Lifetimes {
    ttl: u64,
    lead: Duration,
    limit: Option<Limit>,
    stale: Option<StaleRevocations>,
    refresh: bool,
}

impl Lifetimes {
    fn new(ttl: u64, lead: Duration) -> Self {
        Self {
            ttl,
            lead,
            limit: None,
            stale: None,
            refresh: true,
        }
    }
}

/// Refreshes `jf`'s revocation list once and stops: spawns its refresher,
/// waits for the first successful poll, aborts the task and awaits it, so
/// the handle can give another refresher. A list never refreshed refuses
/// every valid bearer token 503, in either choice of [`StaleRevocations`]; after
/// this the handle does as a host whose refresher stopped.
pub async fn refresh_once(jf: &Janiform) {
    let task = tokio::spawn(jf.revocation_refresher().unwrap().run());
    jf.revocations_ready().await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

async fn compose_on(
    known: &[Known],
    audit: AuditMode,
    clock: Arc<ManualClock>,
    keys: Arc<dyn SigningKeyStore>,
    grants: Arc<dyn GrantStore>,
    sessions: Arc<MemorySessionStore>,
    lifetimes: Lifetimes,
) -> (Janiform, Router) {
    compose_clients(
        clients(known),
        audit,
        clock,
        keys,
        grants,
        sessions,
        lifetimes,
    )
    .await
}

/// The router of a host at [`t0`] whose only clients are `clients`, for a
/// test that needs a registration the fixtures of [`known`] do not have.
pub async fn router_with_clients(clients: Clients) -> Router {
    compose_clients(
        clients,
        AuditMode::DiagnosticOnly,
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemorySigningKeyStore::default()),
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySessionStore::default()),
        Lifetimes::new(TTL, DEFAULT_KEY_PUBLISH_LEAD),
    )
    .await
    .1
}

async fn compose_clients(
    clients: Clients,
    audit: AuditMode,
    clock: Arc<ManualClock>,
    keys: Arc<dyn SigningKeyStore>,
    grants: Arc<dyn GrantStore>,
    sessions: Arc<MemorySessionStore>,
    lifetimes: Lifetimes,
) -> (Janiform, Router) {
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", REDIRECT),
            session_ttl: Duration::from_secs(3600),
        },
        sessions.clone(),
        audit,
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_authorization_server(
        {
            let mut c = AuthorizationServerConfig::new(ISSUER, RESOURCES)
                .with_access_token_ttl(Duration::from_secs(lifetimes.ttl))
                .with_key_publish_lead(lifetimes.lead);
            if let Some(stale) = lifetimes.stale {
                c = c.with_stale_revocations(stale);
            }
            match lifetimes.limit {
                None => c,
                Some(l) => c
                    .with_issuance_rate(l.rate)
                    .with_issuance_capacity(l.capacity)
                    .with_client_share(l.share.0, l.share.1),
            }
        },
        scopes(),
        clients,
        grants,
        keys,
    )
    .unwrap();
    if lifetimes.refresh {
        refresh_once(&jf).await;
    }
    let app = app(&jf).await;
    let router = jf.compose(app).unwrap();
    (jf, router)
}

/// The code, grant and consent operations of [`GrantStore`] (#25
/// increment 3), and the whole-store export and import (janiform#128),
/// passed to the store in `self.$inner`, for the wrapping stores here,
/// which change only the operations of increment 2.
#[macro_export]
macro_rules! delegate_code_ops {
    ($inner:ident) => {
        fn put_code(
            &self,
            code: janiform::CodeRecord,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'_, Result<janiform::CodePut, janiform::GrantStoreError>> {
            self.$inner.put_code(code, now)
        }

        fn take_code<'a>(
            &'a self,
            digest: &'a janiform::TokenDigest,
            grant: &'a janiform::GrantId,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<janiform::CodeTake, janiform::GrantStoreError>> {
            self.$inner.take_code(digest, grant, now)
        }

        fn activate_grant<'a>(
            &'a self,
            grant: &'a janiform::GrantId,
            refresh: Option<janiform::RefreshIssue>,
            live_until: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<janiform::GrantActivation, janiform::GrantStoreError>> {
            self.$inner.activate_grant(grant, refresh, live_until)
        }

        fn revoke_grant<'a>(
            &'a self,
            grant: &'a janiform::GrantId,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<Option<janiform::Revocation>, janiform::GrantStoreError>> {
            self.$inner.revoke_grant(grant, now)
        }

        fn consent<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            subject: &'a janiform::SubjectId,
            client: &'a janiform::ClientId,
            resource: &'a str,
        ) -> janiform::BoxFut<'a, Result<Option<Vec<String>>, janiform::GrantStoreError>> {
            self.$inner.consent(issuer, subject, client, resource)
        }

        fn put_consent<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            subject: &'a janiform::SubjectId,
            client: &'a janiform::ClientId,
            resource: &'a str,
            scope: &'a [String],
        ) -> janiform::BoxFut<'a, Result<(), janiform::GrantStoreError>> {
            self.$inner
                .put_consent(issuer, subject, client, resource, scope)
        }

        fn add_consent_scopes<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            subject: &'a janiform::SubjectId,
            client: &'a janiform::ClientId,
            resource: &'a str,
            scope: &'a [String],
        ) -> janiform::BoxFut<'a, Result<(), janiform::GrantStoreError>> {
            self.$inner
                .add_consent_scopes(issuer, subject, client, resource, scope)
        }

        fn revoke_consent<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            subject: &'a janiform::SubjectId,
            client: &'a janiform::ClientId,
            resource: &'a str,
        ) -> janiform::BoxFut<'a, Result<(), janiform::GrantStoreError>> {
            self.$inner
                .revoke_consent(issuer, subject, client, resource)
        }

        fn export(
            &self,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'_, Result<janiform::GrantExport, janiform::GrantStoreError>> {
            self.$inner.export(now)
        }

        fn import(
            &self,
            export: janiform::GrantExport,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'_, Result<janiform::StoreImport, janiform::GrantStoreError>> {
            self.$inner.import(export, now)
        }
    };
}

/// The refresh, revocation and revocation list operations of
/// [`GrantStore`] (#25 increment 5), passed to the store in `self.$inner`,
/// for the wrapping stores here, which change none of them.
#[macro_export]
macro_rules! delegate_refresh_ops {
    ($inner:ident) => {
        fn refresh<'a>(
            &'a self,
            digest: &'a janiform::TokenDigest,
        ) -> janiform::BoxFut<'a, Result<Option<janiform::RefreshView>, janiform::GrantStoreError>>
        {
            self.$inner.refresh(digest)
        }

        fn rotate_refresh<'a>(
            &'a self,
            presented: &'a janiform::TokenDigest,
            next: janiform::RefreshIssue,
            now: std::time::SystemTime,
            live_until: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<janiform::RefreshRotation, janiform::GrantStoreError>> {
            self.$inner.rotate_refresh(presented, next, now, live_until)
        }

        fn issue_service<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            subject: &'a janiform::SubjectId,
            live_until: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<u64, janiform::GrantStoreError>> {
            self.$inner.issue_service(issuer, subject, live_until)
        }

        fn revoke_subject<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            subject: &'a janiform::SubjectId,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<janiform::SubjectRevocation, janiform::GrantStoreError>> {
            self.$inner.revoke_subject(issuer, subject, now)
        }

        fn revoke_client<'a>(
            &'a self,
            client: &'a janiform::ClientId,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<Vec<janiform::Revocation>, janiform::GrantStoreError>> {
            self.$inner.revoke_client(client, now)
        }

        fn revoke_token<'a>(
            &'a self,
            issuer: &'a janiform::IssuerId,
            jti: &'a str,
            until: std::time::SystemTime,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<(), janiform::GrantStoreError>> {
            self.$inner.revoke_token(issuer, jti, until, now)
        }

        fn revocations_since<'a>(
            &'a self,
            cursor: Option<janiform::RevocationCursor>,
            now: std::time::SystemTime,
        ) -> janiform::BoxFut<'a, Result<janiform::RevocationPage, janiform::GrantStoreError>> {
            self.$inner.revocations_since(cursor, now)
        }
    };
}

/// The error the failing stores below report.
#[derive(Debug, thiserror::Error)]
#[error("the test store is down")]
struct Down;

/// A grant store with one failing operation, the other answered by a
/// working memory store, so a test sees which failure the endpoint
/// answers: [`FailingGrantStore::use_assertion_fails`] or
/// [`FailingGrantStore::charge_fails`].
#[derive(Debug, Default)]
pub struct FailingGrantStore {
    inner: MemoryGrantStore,
    charge_fails: bool,
    /// How many `use_assertion` calls it has had.
    pub uses: std::sync::atomic::AtomicUsize,
}

impl FailingGrantStore {
    /// Every `use_assertion` fails; every charge succeeds.
    pub fn use_assertion_fails() -> Self {
        Self::default()
    }

    /// Every `charge_issuance` fails; `use_assertion` works, so a request
    /// that went on past a failed charge would be issued a token.
    pub fn charge_fails() -> Self {
        Self {
            charge_fails: true,
            ..Self::default()
        }
    }
}

impl GrantStore for FailingGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        if self.charge_fails {
            self.inner.use_assertion(client, jti, exp, now)
        } else {
            Box::pin(async { Err(GrantStoreError::Backend(Box::new(Down))) })
        }
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        if self.charge_fails {
            Box::pin(async { Err(GrantStoreError::Backend(Box::new(Down))) })
        } else {
            self.inner.charge_issuance(share, limit, instance, now)
        }
    }

    crate::delegate_code_ops!(inner);
    crate::delegate_refresh_ops!(inner);
}

/// A memory grant store that records the `jti` of every `use_assertion`
/// call it gets, and the client and answer of every `charge_issuance`
/// call, so a test can tell whether, and in which order, the endpoint
/// asked it.
#[derive(Debug, Default)]
pub struct CountingGrantStore {
    inner: MemoryGrantStore,
    asked: std::sync::Mutex<Vec<String>>,
    charged: std::sync::Mutex<Vec<(String, IssuanceCharge)>>,
    /// Every call of either kind, in order: `use <jti>` or `charge <client>`.
    calls: std::sync::Mutex<Vec<String>>,
}

impl CountingGrantStore {
    /// The `jti` of each `use_assertion` call so far, in order.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// The client and answer of each `charge_issuance` call so far, in
    /// order.
    pub fn charged(&self) -> Vec<(String, IssuanceCharge)> {
        self.charged.lock().unwrap().clone()
    }

    /// Every call so far, in order: `use <jti>` or `charge <client>`.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

/// A share as `CountingGrantStore` records it: a client's by its id, as
/// before D57, and a principal's as `principal ISSUER SUBJECT`.
pub fn share_label(share: &IssuanceShare) -> String {
    match share {
        IssuanceShare::Client(client) => client.as_str().to_string(),
        IssuanceShare::Principal { issuer, subject } => {
            format!("principal {} {}", issuer.as_str(), subject.as_str())
        }
    }
}

impl GrantStore for CountingGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        self.asked.lock().unwrap().push(jti.to_string());
        self.calls.lock().unwrap().push(format!("use {jti}"));
        self.inner.use_assertion(client, jti, exp, now)
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("charge {}", share_label(share)));
        Box::pin(async move {
            let got = self
                .inner
                .charge_issuance(share, limit, instance, now)
                .await?;
            self.charged.lock().unwrap().push((share_label(share), got));
            Ok(got)
        })
    }

    crate::delegate_code_ops!(inner);
    crate::delegate_refresh_ops!(inner);
}

/// A memory key store whose `load` and `replace` fail once `fail` is set.
/// Unset, it lets the host be built: the resource server loads the ring
/// when it is made.
#[derive(Debug, Default)]
pub struct FailingKeyStore {
    inner: MemorySigningKeyStore,
    pub fail: AtomicBool,
}

impl FailingKeyStore {
    pub fn fail_from_now(&self) {
        self.fail.store(true, Ordering::SeqCst);
    }

    fn failing(&self) -> bool {
        self.fail.load(Ordering::SeqCst)
    }
}

impl SigningKeyStore for FailingKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        if self.failing() {
            Box::pin(async { Err(KeyStoreError::Backend(Box::new(Down))) })
        } else {
            self.inner.load()
        }
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        if self.failing() {
            Box::pin(async { Err(KeyStoreError::Backend(Box::new(Down))) })
        } else {
            self.inner.replace(expected_generation, ring)
        }
    }
}

/// A memory grant store whose `issue_service` takes `takes`, by moving
/// `clock` before it answers.
#[derive(Debug)]
pub struct SlowGrantStore {
    slow: SlowIssue,
}

/// What [`SlowGrantStore`] delegates to: its own `issue_service`, and every
/// other call of `store`, by `Deref`.
#[derive(Debug)]
struct SlowIssue {
    store: Arc<MemoryGrantStore>,
    clock: Arc<ManualClock>,
    takes: Duration,
}

impl SlowGrantStore {
    pub fn new(store: Arc<MemoryGrantStore>, clock: Arc<ManualClock>, takes: Duration) -> Self {
        Self {
            slow: SlowIssue {
                store,
                clock,
                takes,
            },
        }
    }
}

impl std::ops::Deref for SlowIssue {
    type Target = MemoryGrantStore;

    fn deref(&self) -> &MemoryGrantStore {
        &self.store
    }
}

impl SlowIssue {
    fn issue_service<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        self.clock.advance(self.takes);
        self.store.issue_service(issuer, subject, live_until)
    }
}

impl GrantStore for SlowGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        self.slow.use_assertion(client, jti, exp, now)
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        self.slow.charge_issuance(share, limit, instance, now)
    }

    crate::delegate_code_ops!(slow);
    crate::delegate_refresh_ops!(slow);
}

/// A memory key store whose next `load` takes a time given in advance, by
/// moving `clock` before it answers.
#[derive(Debug)]
pub struct SlowKeyStore {
    inner: MemorySigningKeyStore,
    clock: Arc<ManualClock>,
    /// How long the next load takes; `None` once it has.
    pub takes: std::sync::Mutex<Option<Duration>>,
}

impl SlowKeyStore {
    pub fn new(clock: Arc<ManualClock>) -> Self {
        Self {
            inner: MemorySigningKeyStore::default(),
            clock,
            takes: std::sync::Mutex::default(),
        }
    }
}

impl SigningKeyStore for SlowKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        if let Some(took) = self.takes.lock().unwrap().take() {
            self.clock.advance(took);
        }
        self.inner.load()
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        self.inner.replace(expected_generation, ring)
    }
}

/// A memory key store that counts the `load` calls it gets, so a test can
/// tell how often the key set read it.
#[derive(Debug, Default)]
pub struct CountingKeyStore {
    inner: MemorySigningKeyStore,
    loads: std::sync::atomic::AtomicUsize,
}

impl CountingKeyStore {
    /// How many times `load` has been called so far.
    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }
}

impl SigningKeyStore for CountingKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.inner.load()
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        self.inner.replace(expected_generation, ring)
    }
}

/// One answer: its status, headers and body.
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The `error` of an error response, if the body is one.
    pub fn error(&self) -> Option<String> {
        self.json()["error"].as_str().map(str::to_string)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// The names of the JSON object `body`'s own members, sorted, or a
/// name given twice. They are read one by one from the bytes: a parsed
/// [`Value`] keeps one member of a name and hides the repeat.
pub fn members_once(body: &[u8]) -> Result<Vec<String>, String> {
    struct Names;

    impl<'de> Visitor<'de> for Names {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut names = Vec::new();
            while let Some((name, IgnoredAny)) = map.next_entry()? {
                names.push(name);
            }
            Ok(names)
        }
    }

    let mut json = serde_json::Deserializer::from_slice(body);
    let mut names = json.deserialize_map(Names).expect("a JSON object");
    json.end().expect("nothing after the object");
    names.sort_unstable();
    match names.windows(2).find(|pair| pair[0] == pair[1]) {
        Some(pair) => Err(pair[0].clone()),
        None => Ok(names),
    }
}

/// Sends `req` to `router`.
pub async fn send(router: &Router, req: Request<Body>) -> Answer {
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Answer {
        status,
        headers,
        body,
    }
}

/// `pairs`, form-encoded.
pub fn encode(pairs: &[(String, String)]) -> String {
    let mut s = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

/// `POST /oauth/token` with `pairs` as a form, and `extra` headers.
pub async fn post_token(
    router: &Router,
    pairs: &[(String, String)],
    extra: &[(&str, &str)],
) -> Answer {
    let mut req =
        Request::post(TOKEN_PATH).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    send(router, req.body(Body::from(encode(pairs))).unwrap()).await
}

/// `method path` with no body.
pub async fn call(router: &Router, method: &str, path: &str) -> Answer {
    send(
        router,
        Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

/// The Current key's id in the stored ring.
pub async fn current_kid(store: &MemorySigningKeyStore) -> String {
    store
        .load()
        .await
        .unwrap()
        .keys()
        .iter()
        .find(|k| matches!(k.state(), janiform::KeyState::Current { .. }))
        .unwrap()
        .kid()
        .to_string()
}

/// A live session for `subject` in `sessions`, and the cookie that names it.
pub async fn session_cookie(sessions: &MemorySessionStore, subject: &str) -> String {
    let id = janiform::SessionId::new(format!("session-of-{subject}"));
    sessions
        .save(
            janiform::SessionRecord {
                digest: janiform::SessionDigest::of(&id),
                subject: janiform::SubjectId::new(subject),
                issuer: janiform::IssuerId::new(UPSTREAM),
                expires_at: t0() + Duration::from_secs(86_400),
                auth_time: None,
            },
            t0(),
        )
        .await
        .unwrap();
    format!("{}={}", janiform::SESSION_COOKIE, id.as_str())
}

/// The access token's header and claims, decoded by the test.
pub fn parts(token: &str) -> (Value, Value) {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut it = token.split('.');
    let mut next = || {
        serde_json::from_slice(&b64.decode(it.next().unwrap_or("")).unwrap_or_default())
            .unwrap_or(Value::Null)
    };
    (next(), next())
}
