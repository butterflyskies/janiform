//! JWT-SVID client authentication (ADR-0025) through the real token
//! endpoint, as `compose` mounts it: a workload registered under one SPIFFE
//! ID presents an SVID its trust domain signed, in the form field
//! `janiform_jwt_svid`, and gets an access token for itself.
//!
//! It holds these properties:
//!
//! - the issued token is the registered client's, within its registered
//!   grant, resource and scopes, whatever the SVID claims;
//! - the SVID is the request's only credential, and no other method is
//!   tried beside it or after it;
//! - only the registered ID's own trust domain can sign for it, though
//!   another trusted domain publishes a key under the same `kid`;
//! - `sub`, `aud`, `exp`, `nbf`, the header and the signature are each
//!   checked, on the host clock with no skew, and a failure is one answer,
//!   `invalid_client`, and charges nothing;
//! - trust follows the last complete snapshot, until its freshness deadline;
//! - an SVID may be used again until it expires, each use charged;
//! - the access token ends no later than the SVID;
//! - no SVID, claim or key id reaches an answer, a log or an audit record.
//!
//! These are example tests. The SVIDs are signed here with `ring`, or for
//! RS256 the `rsa` crate, over JSON written out in this file, and every
//! expected value is worked out from the constants below, never read back
//! from janiform. Each refusal runs beside a control that is accepted.
//!
//! Mutations seen to fail, then discarded: select example.org for every
//! domain (the shared-kid case), ignore mixed form credentials (the other
//! method beside the SVID), and omit the expiry cap (the token lifetime).

mod common;

use std::sync::{Arc, Barrier};
use std::time::Duration;

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use http::{Request, StatusCode};
use janiform::{
    require_principal, AuditMode, AuditOutcome, AuditPoint, AuthorizationServerConfig, Client,
    Clients, Config, GrantStore, Janiform, ManualClock, MemoryGrantStore, MemorySessionStore,
    MemorySigningKeyStore, OnFail, ProtectedResource, ProviderConfig, SigningKeyStore, SpiffeTrust,
    VerifiedPrincipal,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};

use common::audit::{required, Decide, Sink};
use common::keys::{compact, shared_rsa};
use common::token::{
    assertion, call, form, jwks, known, parts, post_token, refresh_once, scopes, send, t0, Answer,
    CountingGrantStore, Known, Limit, SlowKeyStore, ASSERTION_TYPE, FILES, ISSUER, MCP,
    METADATA_PATH, REDIRECT, RESOURCES, T0, TTL, UPSTREAM,
};
use common::trace::{install_all, CollectAll};

/// The form field, and the name the method is advertised under.
const METHOD: &str = "janiform_jwt_svid";
const DOMAIN: &str = "example.org";
const PARTNER_DOMAIN: &str = "partner.test";
/// The registered workload, and its client id.
const INDEXER_ID: &str = "spiffe://example.org/jobs/indexer";
const INDEXER: &str = "nightly-indexer";
/// The workload of the second trust domain, and its client id.
const PARTNER_ID: &str = "spiffe://partner.test/jobs/sync";
const PARTNER: &str = "partner-sync";
/// How long a snapshot is trusted, in seconds.
const MAX_AGE: u64 = 900;
/// The longest an SVID may still have to live, in seconds: above the 300 s
/// `private_key_jwt` allows an assertion, so a limit taken from there shows.
const MAX_REMAINING: u64 = 600;
/// How long the SVIDs made by [`claims`] live, in seconds.
const SVID_TTL: u64 = 120;

// ----- The trust domain's side -----

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A P-256 JWT-SVID signing key of a trust domain, made for one test.
struct Authority {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    kid: &'static str,
}

impl Authority {
    fn new(kid: &'static str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self { pair, rng, kid }
    }

    /// The public JWK as a SPIFFE bundle publishes it: `use` `jwt-svid`, a
    /// `kid`, and no `alg`.
    fn jwk(&self) -> Value {
        // SEC 1, section 2.3.3: 4, then x and y, 32 bytes each.
        let point = self.pair.public_key().as_ref();
        assert_eq!((point.len(), point[0]), (65, 4));
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64(&point[1..33]),
            "y": b64(&point[33..]),
            "use": "jwt-svid",
            "kid": self.kid,
        })
    }

    /// ES256 over `input`: `r` and `s`, 32 bytes each (RFC 7518, 3.4).
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.pair.sign(&self.rng, input).unwrap().as_ref().to_vec()
    }

    /// The header of a correct SVID signed with this key.
    fn header(&self) -> Value {
        json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid })
    }

    /// `claims` signed with this key, under its correct header.
    fn svid(&self, claims: &Value) -> String {
        self.svid_with(&self.header(), claims)
    }

    fn svid_with(&self, header: &Value, claims: &Value) -> String {
        compact(header, claims, |input| self.sign(input))
    }
}

/// The claims of a correct SVID of `id`, made at `now` (seconds after the
/// epoch) and good for [`SVID_TTL`].
fn claims(id: &str, now: u64) -> Value {
    json!({ "sub": id, "aud": ISSUER, "exp": now + SVID_TTL })
}

/// `base` with `name` set to `value`.
fn with(base: &Value, name: &str, value: Value) -> Value {
    let mut v = base.clone();
    v[name] = value;
    v
}

/// `base` without `name`.
fn without(base: &Value, name: &str) -> Value {
    let mut v = base.clone();
    v.as_object_mut().unwrap().remove(name).unwrap();
    v
}

/// A SPIFFE bundle of `jwks`, with the two members beside `keys` that a
/// full bundle carries.
fn bundle_of(jwks: &[Value]) -> String {
    json!({ "keys": jwks, "spiffe_sequence": 1, "spiffe_refresh_hint": 60 }).to_string()
}

/// `domain`'s entry in a snapshot: the bundle of `keys`.
fn bundle(domain: &str, keys: &[&Authority]) -> (String, String) {
    let jwks: Vec<Value> = keys.iter().map(|k| k.jwk()).collect();
    (domain.to_string(), bundle_of(&jwks))
}

// ----- The host's side -----

/// A trust configuration of `domains`, holding no snapshot yet.
fn trust_of(domains: &[&str]) -> SpiffeTrust {
    let domains: Vec<String> = domains.iter().map(|d| d.to_string()).collect();
    SpiffeTrust::new(
        domains,
        Duration::from_secs(MAX_AGE),
        Duration::from_secs(MAX_REMAINING),
    )
    .unwrap()
}

/// A trust configuration of [`DOMAIN`] whose snapshot at [`t0`] is `keys`.
fn trusting(keys: &[&Authority]) -> SpiffeTrust {
    let trust = trust_of(&[DOMAIN]);
    trust.replace([bundle(DOMAIN, keys)], t0()).unwrap();
    trust
}

/// The registration under test: `notes:read` and `notes:write` at the MCP
/// resource, by client credentials.
fn indexer(trust: &SpiffeTrust) -> Client {
    Client::jwt_svid(INDEXER, INDEXER_ID, trust.clone())
        .scopes(["notes:read", "notes:write"])
        .resources([MCP])
        .client_credentials()
}

fn partner(trust: &SpiffeTrust) -> Client {
    Client::jwt_svid(PARTNER, PARTNER_ID, trust.clone())
        .scopes(["notes:read"])
        .resources([MCP])
        .client_credentials()
}

/// The registration of a `private_key_jwt` client of the shared fixtures.
fn key_client(k: &Known) -> Client {
    Client::private_key_jwt(k.id, jwks(&[&k.key]))
        .scopes(k.scopes.iter().copied())
        .resources(k.resources.iter().copied())
        .client_credentials()
}

/// What a host is built on; [`Setup::new`] gives fresh stores at [`t0`].
struct Setup {
    audit: AuditMode,
    clock: Arc<ManualClock>,
    grants: Arc<dyn GrantStore>,
    keys: Arc<dyn SigningKeyStore>,
    limit: Option<Limit>,
}

impl Setup {
    fn new() -> Self {
        Self {
            audit: AuditMode::DiagnosticOnly,
            clock: Arc::new(ManualClock::new(t0())),
            grants: Arc::new(MemoryGrantStore::default()),
            keys: Arc::new(MemorySigningKeyStore::default()),
            limit: None,
        }
    }
}

fn janiform(audit: AuditMode) -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", REDIRECT),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        audit,
    )
    .unwrap()
}

async fn whoami(who: VerifiedPrincipal) -> String {
    format!("{}\n{}", who.subject.as_str(), who.issuer.as_str())
}

/// The router of a host whose clients are `clients`: janiform composed in
/// front of an app whose `/mcp/whoami` is guarded by janiform's own
/// resource server.
async fn compose(clients: Vec<Client>, setup: Setup) -> Router {
    let mut config = AuthorizationServerConfig::new(ISSUER, RESOURCES)
        .with_access_token_ttl(Duration::from_secs(TTL));
    if let Some(l) = setup.limit {
        config = config
            .with_issuance_rate(l.rate)
            .with_issuance_capacity(l.capacity)
            .with_client_share(l.share.0, l.share.1);
    }
    let jf = janiform(setup.audit)
        .with_clock(setup.clock)
        .with_authorization_server(
            config,
            scopes(),
            Clients::new(clients).unwrap(),
            setup.grants,
            setup.keys,
        )
        .unwrap();
    refresh_once(&jf).await;
    let rs = jf
        .resource_server(&ProtectedResource::new(MCP))
        .await
        .unwrap();
    let app = Router::new()
        .route("/mcp/whoami", get(whoami))
        .route_layer(require_principal())
        .layer(rs.layer());
    jf.compose(app).unwrap()
}

/// A host at [`t0`] with the one client [`indexer`], and its clock.
async fn indexer_host(trust: &SpiffeTrust) -> (Router, Arc<ManualClock>) {
    let setup = Setup::new();
    let clock = setup.clock.clone();
    (compose(vec![indexer(trust)], setup).await, clock)
}

// ----- The workload's side -----

type Form = Vec<(String, String)>;

/// A correct client credentials request of `client` with `svid`.
fn svid_form(client: &str, svid: &str) -> Form {
    vec![
        ("grant_type".into(), "client_credentials".into()),
        ("client_id".into(), client.into()),
        (METHOD.into(), svid.into()),
        ("resource".into(), MCP.into()),
    ]
}

/// `base` with the parameter `name` added.
fn plus(base: &Form, name: &str, value: &str) -> Form {
    let mut f = base.clone();
    f.push((name.into(), value.into()));
    f
}

async fn ask(router: &Router, client: &str, svid: &str) -> Answer {
    post_token(router, &svid_form(client, svid), &[]).await
}

/// `GET /mcp/whoami` with `token` as the bearer token.
async fn open_resource(router: &Router, token: &str) -> Answer {
    send(
        router,
        Request::get("/mcp/whoami")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

fn assert_ok(got: &Answer, what: &str) {
    assert_eq!(got.status, StatusCode::OK, "{what}: {}", got.text());
    assert!(got.json()["access_token"].is_string(), "{what}");
}

/// The one answer to a failed credential, whatever failed.
fn assert_invalid_client(got: &Answer, what: &str) {
    assert_eq!(
        got.status,
        StatusCode::UNAUTHORIZED,
        "{what}: {}",
        got.text()
    );
    assert_eq!(got.json(), json!({ "error": "invalid_client" }), "{what}");
}

/// A request whose shape is refused. RFC 6749, section 5.2, allows either
/// code for more than one method, and ADR-0025 does not choose.
fn assert_refused_shape(got: &Answer, what: &str) {
    let want = match got.status {
        StatusCode::BAD_REQUEST => "invalid_request",
        StatusCode::UNAUTHORIZED => "invalid_client",
        other => panic!("{what}: {other}: {}", got.text()),
    };
    assert_eq!(got.json(), json!({ "error": want }), "{what}");
}

fn access_claims(got: &Answer) -> Value {
    parts(got.json()["access_token"].as_str().unwrap()).1
}

// ----- What a mapped workload gets -----

/// A valid SVID gets a token that opens the resource as the client, at
/// janiform's issuer: the SPIFFE ID and the SVID's other claims, a scope
/// among them, give it nothing. The SVID itself does not open the resource.
#[tokio::test]
async fn a_registered_workload_gets_a_token_as_its_client() {
    let key = Authority::new("a");
    let (router, _clock) = indexer_host(&trusting(&[&key])).await;
    let mut c = claims(INDEXER_ID, T0);
    c["scope"] = json!("admin");
    c["iss"] = json!("https://spire.example.org");
    let svid = key.svid(&c);

    let got = ask(&router, INDEXER, &svid).await;
    assert_ok(&got, "a valid SVID");
    assert_eq!(got.json()["scope"], json!("notes:read"));
    assert_eq!(got.json().get("refresh_token"), None);
    let issued = access_claims(&got);
    assert_eq!(issued["sub"], json!(INDEXER));
    assert_eq!(issued["iss"], json!(ISSUER));
    assert_eq!(issued.get("jf_idp"), None);

    let token = got.json()["access_token"].as_str().unwrap().to_string();
    let who = open_resource(&router, &token).await;
    assert_eq!(who.status, StatusCode::OK);
    assert_eq!(who.text(), format!("{INDEXER}\n{ISSUER}"));
    assert_eq!(
        open_resource(&router, &svid).await.status,
        StatusCode::UNAUTHORIZED,
        "an SVID is not an access token"
    );
}

/// An authenticated workload is held to its registration: a scope or a
/// resource it is not allowed, and a client not registered for the grant,
/// are each refused with their own code.
#[tokio::test]
async fn an_svid_grants_nothing_beyond_the_registration() {
    let key = Authority::new("a");
    let trust = trusting(&[&key]);
    let svid = key.svid(&claims(INDEXER_ID, T0));
    let (router, _clock) = indexer_host(&trust).await;
    let base = svid_form(INDEXER, &svid);

    let wide = post_token(&router, &plus(&base, "scope", "admin"), &[]).await;
    assert_eq!(wide.json(), json!({ "error": "invalid_scope" }));
    let mut elsewhere = base.clone();
    elsewhere.retain(|(name, _)| name != "resource");
    let elsewhere = plus(&elsewhere, "resource", FILES);
    let got = post_token(&router, &elsewhere, &[]).await;
    assert_eq!(got.json(), json!({ "error": "invalid_target" }));
    let allowed = post_token(&router, &plus(&base, "scope", "notes:write"), &[]).await;
    assert_ok(&allowed, "control: an allowed scope");
    assert_eq!(allowed.json()["scope"], json!("notes:write"));

    let dormant = Client::jwt_svid(INDEXER, INDEXER_ID, trust.clone())
        .scopes(["notes:read"])
        .resources([MCP]);
    let router = compose(vec![dormant], Setup::new()).await;
    let got = ask(&router, INDEXER, &svid).await;
    assert_eq!(got.json(), json!({ "error": "unauthorized_client" }));
}

/// RS256 is accepted beside ES256, and an RSA key verifies no other
/// algorithm: PS256 over the same key is refused.
#[tokio::test]
async fn an_rs256_svid_is_accepted_and_a_ps256_one_refused() {
    let rsa = shared_rsa();
    let public = rsa.jwk();
    let jwk = json!({
        "kty": "RSA", "n": public["n"], "e": public["e"], "use": "jwt-svid", "kid": "r",
    });
    let trust = trust_of(&[DOMAIN]);
    trust
        .replace([(DOMAIN.to_string(), bundle_of(&[jwk]))], t0())
        .unwrap();
    let (router, _clock) = indexer_host(&trust).await;
    let c = claims(INDEXER_ID, T0);
    let rs256 = compact(&json!({ "alg": "RS256", "kid": "r" }), &c, |i| rsa.rs256(i));
    assert_ok(&ask(&router, INDEXER, &rs256).await, "RS256");
    let ps256 = compact(&json!({ "alg": "PS256", "kid": "r" }), &c, |i| rsa.ps256(i));
    assert_invalid_client(&ask(&router, INDEXER, &ps256).await, "PS256");
}

// ----- One credential -----

/// An SVID beside any other credential is refused, though each is valid:
/// neither is tried, so nothing is charged and no assertion is used. The
/// control, the same SVID alone, gets a token.
#[tokio::test]
async fn an_svid_beside_another_credential_is_refused_and_neither_is_tried() {
    let key = Authority::new("a");
    let k = known();
    let store = Arc::new(CountingGrantStore::default());
    let clients = vec![indexer(&trusting(&[&key])), key_client(&k[0])];
    let router = compose(
        clients,
        Setup {
            grants: store.clone(),
            ..Setup::new()
        },
    )
    .await;
    let svid = key.svid(&claims(INDEXER_ID, T0));
    let base = svid_form(INDEXER, &svid);
    let signed = assertion(&k[0], "mixed", T0);

    // Valid for `indexer` by its assertion alone, were the SVID ignored.
    let other_method = plus(&form(&signed, MCP, None), METHOD, &svid);
    let both = plus(
        &plus(&base, "client_assertion_type", ASSERTION_TYPE),
        "client_assertion",
        &signed,
    );
    for (what, f) in [
        ("a client secret", plus(&base, "client_secret", "s")),
        ("an empty secret", plus(&base, "client_secret", "")),
        ("an empty assertion", plus(&base, "client_assertion", "")),
        (
            "an empty assertion type",
            plus(&base, "client_assertion_type", ""),
        ),
        ("an assertion", plus(&base, "client_assertion", &signed)),
        (
            "an assertion type",
            plus(&base, "client_assertion_type", ASSERTION_TYPE),
        ),
        ("an assertion and its type", both),
        ("another client's assertion", other_method.clone()),
        (
            "another client's assertion and id",
            plus(&other_method, "client_id", k[0].id),
        ),
    ] {
        assert_refused_shape(&post_token(&router, &f, &[]).await, what);
    }
    for value in ["Basic aW5kZXhlcjpz".to_string(), format!("Bearer {svid}")] {
        let got = post_token(&router, &base, &[("authorization", &value)]).await;
        assert_refused_shape(&got, "an Authorization header");
    }
    let twice = post_token(&router, &plus(&base, METHOD, &svid), &[]).await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST);
    assert_eq!(twice.json(), json!({ "error": "invalid_request" }));
    assert_eq!(store.calls(), Vec::<String>::new(), "neither was tried");

    assert_ok(&post_token(&router, &base, &[]).await, "the SVID alone");
    let alone = post_token(&router, &form(&signed, MCP, None), &[]).await;
    assert_ok(&alone, "the assertion alone, its jti unused");
}

/// Each client authenticates by its registered method only: an SVID for a
/// `private_key_jwt` client, an SVID sent as a JWT bearer assertion, and no
/// credential at all are refused, as is an SVID with no `client_id`.
#[tokio::test]
async fn a_client_uses_only_its_registered_method() {
    let key = Authority::new("a");
    let k = known();
    let clients = vec![indexer(&trusting(&[&key])), key_client(&k[0])];
    let router = compose(clients, Setup::new()).await;
    let svid = key.svid(&claims(INDEXER_ID, T0));

    let got = ask(&router, k[0].id, &svid).await;
    assert_invalid_client(&got, "an SVID for a private_key_jwt client");
    let as_assertion = plus(&form(&svid, MCP, None), "client_id", INDEXER);
    let got = post_token(&router, &as_assertion, &[]).await;
    assert_invalid_client(&got, "an SVID as an assertion");
    let mut bare = svid_form(INDEXER, &svid);
    bare.retain(|(name, _)| name != METHOD);
    assert_invalid_client(&post_token(&router, &bare, &[]).await, "no credential");
    let mut unnamed = svid_form(INDEXER, &svid);
    unnamed.retain(|(name, _)| name != "client_id");
    assert_refused_shape(&post_token(&router, &unnamed, &[]).await, "no client_id");

    assert_ok(&ask(&router, INDEXER, &svid).await, "control");
}

/// An extra SVID must not be ignored on either revocation path. The same
/// valid assertion works afterwards: the refusal did not consume it.
#[tokio::test]
async fn revocation_never_falls_back_when_the_svid_field_is_present() {
    use common::refresh::{post_revoke, revoke_form};
    let k = known();
    let router = compose(
        vec![
            Client::public("desktop", ["https://client.example/callback"]),
            key_client(&k[0]),
        ],
        Setup::new(),
    )
    .await;
    let signed = assertion(&k[0], "mixed-revoke", T0);
    let private = plus(
        &plus(
            &revoke_form(k[0].id, "unknown", None),
            "client_assertion_type",
            ASSERTION_TYPE,
        ),
        "client_assertion",
        &signed,
    );
    for clean in [revoke_form("desktop", "unknown", None), private] {
        for extra in ["", "unexpected"] {
            assert_invalid_client(
                &post_revoke(&router, &plus(&clean, METHOD, extra), &[]).await,
                "mixed revocation",
            );
        }
        assert_eq!(
            post_revoke(&router, &clean, &[]).await.status,
            StatusCode::OK
        );
    }
}

/// The method is for client credentials only: with another grant, and at
/// the revocation endpoint, a valid SVID authenticates nobody, so the
/// request is refused before it is charged or its client recorded.
#[tokio::test]
async fn an_svid_authenticates_only_the_client_credentials_grant() {
    let key = Authority::new("a");
    let sink = Sink::acking();
    let store = Arc::new(CountingGrantStore::default());
    let router = compose(
        vec![indexer(&trusting(&[&key]))],
        Setup {
            audit: required(&sink, &Decide::new(OnFail::Proceed)),
            grants: store.clone(),
            ..Setup::new()
        },
    )
    .await;
    let svid = key.svid(&claims(INDEXER_ID, T0));
    for (grant, credential) in [
        ("authorization_code", "code"),
        ("refresh_token", "refresh_token"),
    ] {
        let f: Form = vec![
            ("grant_type".into(), grant.into()),
            ("client_id".into(), INDEXER.into()),
            (METHOD.into(), svid.clone()),
            (credential.into(), "unknown".into()),
        ];
        let got = post_token(&router, &f, &[]).await;
        assert!(got.status.is_client_error(), "{grant}: {}", got.status);
        // An authenticated client would get as far as its unknown code or
        // refresh token.
        assert_ne!(got.error().as_deref(), Some("invalid_grant"), "{grant}");
    }
    let revoke: Form = vec![
        ("client_id".into(), INDEXER.into()),
        (METHOD.into(), svid.clone()),
        ("token".into(), "unknown".into()),
    ];
    let got = send(
        &router,
        Request::post("/oauth/revoke")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(common::token::encode(&revoke)))
            .unwrap(),
    )
    .await;
    assert!(got.status.is_client_error(), "revoke: {}", got.status);
    assert_eq!(store.calls(), Vec::<String>::new());
    assert!(sink.records().iter().all(|r| r.client_id.is_none()));

    assert_ok(&ask(&router, INDEXER, &svid).await, "control");
}

// ----- The credential's checks -----

/// A correct SVID with one thing changed is `invalid_client`, the same
/// answer as for an unknown client, and is never charged. The controls,
/// changed in ways the profile allows, each get a token.
#[tokio::test]
async fn an_svid_wrong_in_one_thing_is_refused_and_never_charged() {
    let key = Authority::new("a");
    let stranger = Authority::new("a");
    let store = Arc::new(CountingGrantStore::default());
    let router = compose(
        vec![indexer(&trusting(&[&key]))],
        Setup {
            grants: store.clone(),
            ..Setup::new()
        },
    )
    .await;
    let c = claims(INDEXER_ID, T0);
    let h = key.header();
    let good = key.svid(&c);
    let claim = |name: &str, value: Value| key.svid(&with(&c, name, value));
    let head = |name: &str, value: Value| key.svid_with(&with(&h, name, value), &c);

    let segments: Vec<&str> = good.split('.').collect();
    let widened = with(&c, "exp", json!(T0 + SVID_TTL + 1)).to_string();
    let hs256 = compact(&with(&h, "alg", json!("HS256")), &c, |input| {
        let public = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.pair.public_key().as_ref());
        ring::hmac::sign(&public, input).as_ref().to_vec()
    });
    let refused = [
        // Whom it names.
        (
            "a path below",
            claim("sub", json!(format!("{INDEXER_ID}/a"))),
        ),
        (
            "a path above",
            claim("sub", json!("spiffe://example.org/jobs")),
        ),
        (
            "another case",
            claim("sub", json!("spiffe://example.org/jobs/Indexer")),
        ),
        ("the client id as sub", claim("sub", json!(INDEXER))),
        ("no sub", key.svid(&without(&c, "sub"))),
        // For whom.
        (
            "the token endpoint as aud",
            claim("aud", json!(format!("{ISSUER}/token"))),
        ),
        ("the resource as aud", claim("aud", json!(MCP))),
        ("a second audience", claim("aud", json!([ISSUER, MCP]))),
        ("an empty aud", claim("aud", json!([]))),
        ("no aud", key.svid(&without(&c, "aud"))),
        // When.
        ("exp now", claim("exp", json!(T0))),
        ("no exp", key.svid(&without(&c, "exp"))),
        ("exp a string", claim("exp", json!((T0 + 60).to_string()))),
        (
            "exp over the limit",
            claim("exp", json!(T0 + MAX_REMAINING + 1)),
        ),
        ("nbf to come", claim("nbf", json!(T0 + 1))),
        ("nbf null", claim("nbf", Value::Null)),
        // The header.
        ("another typ", head("typ", json!("at+jwt"))),
        ("an unknown kid", head("kid", json!("b"))),
        ("kid null", head("kid", Value::Null)),
        ("crit", head("crit", json!(["exp"]))),
        ("an embedded key", head("jwk", stranger.jwk())),
        ("a key URL", head("jku", json!("https://example.org/keys"))),
        ("RS256 with an EC key", head("alg", json!("RS256"))),
        ("HS256 keyed with the public key", hs256),
        (
            "alg none",
            compact(&with(&h, "alg", json!("none")), &c, |_| Vec::new()),
        ),
        // The signature.
        ("a stranger's signature", stranger.svid(&c)),
        (
            "claims changed after signing",
            format!(
                "{}.{}.{}",
                segments[0],
                b64(widened.as_bytes()),
                segments[2]
            ),
        ),
        ("no signature", format!("{}.{}.", segments[0], segments[1])),
        ("two segments", format!("{}.{}", segments[0], segments[1])),
        ("four segments", format!("{good}.{}", segments[2])),
        ("not a JWS", "not-a-jws".to_string()),
    ];
    for (what, svid) in &refused {
        assert_invalid_client(&ask(&router, INDEXER, svid).await, what);
    }
    assert_invalid_client(&ask(&router, "nobody", &good).await, "an unknown client");
    assert_eq!(store.calls(), Vec::<String>::new(), "nothing was charged");

    let accepted = [
        ("unchanged", good.clone()),
        ("aud a list of one", claim("aud", json!([ISSUER]))),
        ("nbf now", claim("nbf", json!(T0))),
        ("exp at the limit", claim("exp", json!(T0 + MAX_REMAINING))),
        ("typ JOSE", head("typ", json!("JOSE"))),
        ("no typ", key.svid_with(&without(&h, "typ"), &c)),
        ("no kid", key.svid_with(&without(&h, "kid"), &c)),
    ];
    for (what, svid) in &accepted {
        assert_ok(&ask(&router, INDEXER, svid).await, what);
    }
    assert_eq!(
        store.calls(),
        vec![format!("charge {INDEXER}"); accepted.len()],
        "each accepted request is charged once, and records no jti"
    );
}

/// An SVID is live exactly while the host clock is before its `exp`.
#[tokio::test]
async fn an_svid_is_dead_at_its_expiry_on_the_host_clock() {
    let key = Authority::new("a");
    let (router, clock) = indexer_host(&trusting(&[&key])).await;
    let svid = key.svid(&claims(INDEXER_ID, T0));
    clock.set(t0() + Duration::from_secs(SVID_TTL - 1));
    assert_ok(&ask(&router, INDEXER, &svid).await, "1 s before");
    clock.set(t0() + Duration::from_secs(SVID_TTL));
    assert_invalid_client(&ask(&router, INDEXER, &svid).await, "at exp");
}

// ----- Trust domains -----

/// Two trusted domains publish different keys under one `kid`. Each signs
/// for its own workload, and neither for the other's, with the `kid` named
/// or left out; nor does a client take the other's own SVID.
#[tokio::test]
async fn a_domain_cannot_sign_for_another_though_they_share_a_kid() {
    let ours = Authority::new("shared");
    let theirs = Authority::new("shared");
    let trust = trust_of(&[DOMAIN, PARTNER_DOMAIN]);
    trust
        .replace(
            [bundle(DOMAIN, &[&ours]), bundle(PARTNER_DOMAIN, &[&theirs])],
            t0(),
        )
        .unwrap();
    let router = compose(vec![indexer(&trust), partner(&trust)], Setup::new()).await;
    for (client, id, own, other) in [
        (INDEXER, INDEXER_ID, &ours, &theirs),
        (PARTNER, PARTNER_ID, &theirs, &ours),
    ] {
        let c = claims(id, T0);
        assert_ok(&ask(&router, client, &own.svid(&c)).await, client);
        let forged = ask(&router, client, &other.svid(&c)).await;
        assert_invalid_client(&forged, "the other domain's key");
        let no_kid = other.svid_with(&without(&other.header(), "kid"), &c);
        let forged = ask(&router, client, &no_kid).await;
        assert_invalid_client(&forged, "the other domain's key, unnamed");
    }
    let partners = theirs.svid(&claims(PARTNER_ID, T0));
    let got = ask(&router, INDEXER, &partners).await;
    assert_invalid_client(&got, "the other client's SVID");
}

/// Old, then both, then new: a key verifies exactly while the snapshot in
/// force holds it, from the next request on, through a clone of the trust
/// the client was registered with. While both are trusted, a `kid` still
/// picks one key.
#[tokio::test]
async fn a_key_verifies_only_while_the_snapshot_holds_it() {
    let old = Authority::new("old");
    let new = Authority::new("new");
    let trust = trust_of(&[DOMAIN]);
    let (router, _clock) = indexer_host(&trust).await;
    let c = claims(INDEXER_ID, T0);
    let (by_old, by_new) = (old.svid(&c), new.svid(&c));

    let got = ask(&router, INDEXER, &by_old).await;
    assert_invalid_client(&got, "before any snapshot");
    trust.replace([bundle(DOMAIN, &[&old])], t0()).unwrap();
    assert_ok(&ask(&router, INDEXER, &by_old).await, "old, old trusted");
    assert_invalid_client(&ask(&router, INDEXER, &by_new).await, "new, too early");

    trust
        .replace([bundle(DOMAIN, &[&old, &new])], t0())
        .unwrap();
    assert_ok(&ask(&router, INDEXER, &by_old).await, "old, both trusted");
    assert_ok(&ask(&router, INDEXER, &by_new).await, "new, both trusted");
    let no_kid = new.svid_with(&without(&new.header(), "kid"), &c);
    assert_ok(&ask(&router, INDEXER, &no_kid).await, "new, unnamed");
    let misnamed = new.svid_with(&old.header(), &c);
    let got = ask(&router, INDEXER, &misnamed).await;
    assert_invalid_client(&got, "new, named as old");

    trust.replace([bundle(DOMAIN, &[&new])], t0()).unwrap();
    assert_invalid_client(&ask(&router, INDEXER, &by_old).await, "old, removed");
    assert_ok(&ask(&router, INDEXER, &by_new).await, "new, alone");
}

/// A complete update that leaves a domain out withdraws it at once, and
/// only it; a later update that has it again restores it.
#[tokio::test]
async fn a_domain_missing_from_an_update_is_withdrawn() {
    let ours = Authority::new("ours");
    let theirs = Authority::new("theirs");
    let trust = trust_of(&[DOMAIN, PARTNER_DOMAIN]);
    let whole = || [bundle(DOMAIN, &[&ours]), bundle(PARTNER_DOMAIN, &[&theirs])];
    trust.replace(whole(), t0()).unwrap();
    let router = compose(vec![indexer(&trust), partner(&trust)], Setup::new()).await;
    let ours_svid = ours.svid(&claims(INDEXER_ID, T0));
    let theirs_svid = theirs.svid(&claims(PARTNER_ID, T0));
    assert_ok(&ask(&router, INDEXER, &ours_svid).await, "before");

    trust
        .replace([bundle(PARTNER_DOMAIN, &[&theirs])], t0())
        .unwrap();
    assert_invalid_client(&ask(&router, INDEXER, &ours_svid).await, "withdrawn");
    assert_ok(&ask(&router, PARTNER, &theirs_svid).await, "the other");

    trust.replace(whole(), t0()).unwrap();
    assert_ok(&ask(&router, INDEXER, &ours_svid).await, "restored");
}

/// A snapshot is trusted for `max_age` from its own update, and no longer.
/// A failed update changes nothing, not even for a domain whose bundle in
/// it was good, and does not put the deadline off; a good one does.
#[tokio::test]
async fn a_snapshot_is_trusted_until_its_deadline_and_a_failed_update_does_not_renew_it() {
    let old = Authority::new("old");
    let new = Authority::new("new");
    let trust = trust_of(&[DOMAIN, PARTNER_DOMAIN]);
    trust.replace([bundle(DOMAIN, &[&old])], t0()).unwrap();
    let (router, clock) = indexer_host(&trust).await;
    let at = |secs: u64| t0() + Duration::from_secs(secs);
    let fresh = |key: &Authority, secs: u64| key.svid(&claims(INDEXER_ID, T0 + secs));

    clock.set(at(600));
    let failed = trust.replace(
        [
            bundle(DOMAIN, &[&new]),
            (PARTNER_DOMAIN.to_string(), "not json".to_string()),
        ],
        at(600),
    );
    assert!(failed.is_err());
    let got = ask(&router, INDEXER, &fresh(&new, 600)).await;
    assert_invalid_client(&got, "a key of the failed update");
    let got = ask(&router, INDEXER, &fresh(&old, 600)).await;
    assert_ok(&got, "a key of the last good update");

    clock.set(at(MAX_AGE - 1));
    let got = ask(&router, INDEXER, &fresh(&old, MAX_AGE - 1)).await;
    assert_ok(&got, "1 s before the deadline");
    clock.set(at(MAX_AGE));
    let got = ask(&router, INDEXER, &fresh(&old, MAX_AGE)).await;
    assert_invalid_client(&got, "at the deadline");

    trust
        .replace([bundle(DOMAIN, &[&new])], at(MAX_AGE))
        .unwrap();
    let got = ask(&router, INDEXER, &fresh(&new, MAX_AGE)).await;
    assert_ok(&got, "after a good update");
    clock.set(at(2 * MAX_AGE - 1));
    let got = ask(&router, INDEXER, &fresh(&new, 2 * MAX_AGE - 1)).await;
    assert_ok(&got, "1 s before the new deadline");
    clock.set(at(2 * MAX_AGE));
    let got = ask(&router, INDEXER, &fresh(&new, 2 * MAX_AGE)).await;
    assert_invalid_client(&got, "at the new deadline");
}

/// Only a public `jwt-svid` key with a `kid` of its own ever verifies an
/// SVID. A key for another use is passed over, since a full bundle carries
/// X.509 authorities too. ADR-0025 does not say whether each other kind
/// here is passed over or fails the update, so both are taken: a good key
/// beside it works exactly when the update was accepted.
#[tokio::test]
async fn only_a_public_jwt_svid_key_with_a_kid_verifies() {
    let control = Authority::new("control");
    let odd = Authority::new("odd");
    let twin = Authority::new("odd");
    let c = claims(INDEXER_ID, T0);
    let secret = [7u8; 32];
    let symmetric = compact(&json!({ "alg": "HS256", "kid": "odd" }), &c, |input| {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        ring::hmac::sign(&key, input).as_ref().to_vec()
    });
    for (what, passed_over, keys, svid) in [
        (
            "an X.509 authority",
            true,
            vec![with(&odd.jwk(), "use", json!("x509-svid"))],
            odd.svid(&c),
        ),
        (
            "use sig",
            true,
            vec![with(&odd.jwk(), "use", json!("sig"))],
            odd.svid(&c),
        ),
        (
            "no kid",
            false,
            vec![without(&odd.jwk(), "kid")],
            odd.svid_with(&without(&odd.header(), "kid"), &c),
        ),
        (
            "one kid for two keys",
            false,
            vec![odd.jwk(), twin.jwk()],
            odd.svid(&c),
        ),
        (
            "a private key",
            false,
            vec![with(&odd.jwk(), "d", json!(b64(&secret)))],
            odd.svid(&c),
        ),
        (
            "a symmetric key",
            false,
            vec![json!({ "kty": "oct", "k": b64(&secret), "use": "jwt-svid", "kid": "odd" })],
            symmetric,
        ),
    ] {
        let trust = trust_of(&[DOMAIN]);
        let mut all = vec![control.jwk()];
        all.extend(keys);
        let updated = trust
            .replace([(DOMAIN.to_string(), bundle_of(&all))], t0())
            .is_ok();
        assert!(updated || !passed_over, "{what} failed the update");
        let (router, _clock) = indexer_host(&trust).await;
        assert_invalid_client(&ask(&router, INDEXER, &svid).await, what);
        let beside = ask(&router, INDEXER, &control.svid(&c)).await;
        if updated {
            assert_ok(&beside, &format!("the good key beside {what}"));
        } else {
            assert_invalid_client(&beside, &format!("the failed update with {what}"));
        }
    }
}

// ----- Replay and expiry -----

/// One SVID presented by four callers at once, on four threads, gets four
/// tokens, each charged to the client's share, and no single-use record is
/// made of it. The fifth use is over the share, 503. At its expiry the SVID
/// gets nothing. A `private_key_jwt` assertion at the same endpoint still
/// works only once.
#[tokio::test]
async fn an_svid_may_be_replayed_until_its_expiry_and_each_use_is_charged() {
    const USES: usize = 4;
    let key = Authority::new("a");
    let k = known();
    let store = Arc::new(CountingGrantStore::default());
    let setup = Setup {
        grants: store.clone(),
        // Each client holds 4 and regains one every 2 s; the deployment
        // holds 8.
        limit: Some(Limit {
            rate: 1,
            capacity: 8,
            share: (1, 2),
        }),
        ..Setup::new()
    };
    let clock = setup.clock.clone();
    let clients = vec![indexer(&trusting(&[&key])), key_client(&k[0])];
    let router = compose(clients, setup).await;
    let once = form(&assertion(&k[0], "once", T0), MCP, None);
    assert_ok(&post_token(&router, &once, &[]).await, "an assertion");
    let replayed = post_token(&router, &once, &[]).await;
    assert_invalid_client(&replayed, "the assertion again");

    let svid = key.svid(&claims(INDEXER_ID, T0));
    let start = Barrier::new(USES);
    let answers: Vec<Answer> = std::thread::scope(|s| {
        let callers: Vec<_> = (0..USES)
            .map(|_| {
                s.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    start.wait();
                    rt.block_on(ask(&router, INDEXER, &svid))
                })
            })
            .collect();
        callers.into_iter().map(|c| c.join().unwrap()).collect()
    });
    let mut issued = std::collections::HashSet::new();
    for got in &answers {
        assert_ok(got, "a concurrent use");
        issued.insert(access_claims(got)["jti"].as_str().unwrap().to_string());
    }
    assert_eq!(issued.len(), USES, "each use has a token of its own");
    let mut expected = vec![
        "charge indexer".to_string(),
        "use once".to_string(),
        "charge indexer".to_string(),
        "use once".to_string(),
    ];
    expected.extend(vec![format!("charge {INDEXER}"); USES]);
    assert_eq!(store.calls(), expected);

    let over = ask(&router, INDEXER, &svid).await;
    assert_eq!(over.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(over.header("retry-after"), Some("2"));
    assert!(over.body.is_empty(), "{}", over.text());

    clock.set(t0() + Duration::from_secs(SVID_TTL));
    let charged = store.calls().len();
    assert_invalid_client(&ask(&router, INDEXER, &svid).await, "at its expiry");
    assert_eq!(
        store.calls().len(),
        charged,
        "an expired use is not charged"
    );
}

/// The access token ends at the earlier of its own lifetime and the SVID's
/// expiry, and `expires_in` says so.
#[tokio::test]
async fn the_access_token_ends_no_later_than_the_svid() {
    let key = Authority::new("a");
    let (router, clock) = indexer_host(&trusting(&[&key])).await;
    // How long the SVID has left, and the access token's lifetime.
    for (left, want) in [
        (1, 1),
        (100, 100),
        (TTL - 1, TTL - 1),
        (TTL, TTL),
        (TTL + 1, TTL),
        (MAX_REMAINING, TTL),
    ] {
        let svid = key.svid(&with(&claims(INDEXER_ID, T0), "exp", json!(T0 + left)));
        let got = ask(&router, INDEXER, &svid).await;
        assert_ok(&got, &format!("{left} s left"));
        assert_eq!(access_claims(&got)["exp"], json!(T0 + want), "{left} s");
        assert_eq!(got.json()["expires_in"], json!(want), "{left} s");
    }
    // The cap is the SVID's expiry, not its lifetime counted from now.
    let svid = key.svid(&claims(INDEXER_ID, T0));
    clock.set(t0() + Duration::from_secs(90));
    let got = ask(&router, INDEXER, &svid).await;
    assert_ok(&got, "a cached SVID");
    assert_eq!(access_claims(&got)["exp"], json!(T0 + SVID_TTL));
    assert_eq!(got.json()["expires_in"], json!(SVID_TTL - 90));
}

/// The cap holds however long the signing takes: a key ring read of 5 s
/// comes out of `expires_in`, and one that outlasts the SVID gets no token.
#[tokio::test]
async fn a_slow_issuance_does_not_outlive_the_svid() {
    for (takes, left) in [(5, Some(5)), (10, None), (15, None)] {
        let key = Authority::new("a");
        let setup = Setup::new();
        let ring = Arc::new(SlowKeyStore::new(setup.clock.clone()));
        let setup = Setup {
            keys: ring.clone(),
            ..setup
        };
        let router = compose(vec![indexer(&trusting(&[&key]))], setup).await;
        let svid = key.svid(&with(&claims(INDEXER_ID, T0), "exp", json!(T0 + 10)));
        *ring.takes.lock().unwrap() = Some(Duration::from_secs(takes));
        let got = ask(&router, INDEXER, &svid).await;
        assert_eq!(*ring.takes.lock().unwrap(), None, "{takes} s: one load");
        let Some(left) = left else {
            assert_eq!(
                got.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{takes} s: {}",
                got.text()
            );
            assert_eq!(got.json().get("access_token"), None);
            continue;
        };
        assert_ok(&got, &format!("{takes} s"));
        assert_eq!(access_claims(&got)["exp"], json!(T0 + 10));
        assert_eq!(got.json()["expires_in"], json!(left));
    }
}

// ----- What is kept and shown -----

/// Everything secret or taken from the credential here is marked `canary`:
/// the key id, claims beside and in place of the correct ones, and the
/// malformed inputs. Accepted or refused, no answer, `tracing` event or
/// audit record holds the word, or any segment of an SVID sent; nor does
/// the error of a refused update.
#[tokio::test]
async fn no_svid_claim_or_key_id_reaches_an_answer_a_log_or_the_audit() {
    let logs = CollectAll::default();
    let _guard = install_all(&logs);
    let key = Authority::new("kid-canary");
    let trust = trusting(&[&key]);
    let sink = Sink::acking();
    let router = compose(
        vec![indexer(&trust)],
        Setup {
            audit: required(&sink, &Decide::new(OnFail::Proceed)),
            ..Setup::new()
        },
    )
    .await;

    let mut c = claims(INDEXER_ID, T0);
    c["jti"] = json!("jti-canary");
    c["note"] = json!("claim-canary");
    let claim = |name: &str, value: Value| key.svid(&with(&c, name, value));
    let good = key.svid(&c);
    let stranger = Authority::new("other-kid-canary");
    let refused = [
        stranger.svid(&c),
        stranger.svid_with(&key.header(), &c),
        claim("sub", json!("spiffe://example.org/jobs/sub-canary")),
        claim("aud", json!("https://aud-canary.test")),
        claim("exp", json!(T0)),
        claim("nbf", json!("nbf-canary")),
        key.svid_with(&with(&key.header(), "alg", json!("alg-canary")), &c),
        "malformed-canary".to_string(),
    ];

    let mut answers = vec![ask(&router, INDEXER, &good).await];
    assert_ok(&answers[0], "the accepted SVID");
    for svid in &refused {
        let got = ask(&router, INDEXER, svid).await;
        assert_invalid_client(&got, "a refused SVID");
        answers.push(got);
    }
    let base = svid_form(INDEXER, &good);
    let mixed = plus(&base, "client_secret", "secret-canary");
    answers.push(post_token(&router, &mixed, &[]).await);
    let header = format!("Bearer {good}");
    answers.push(post_token(&router, &base, &[("authorization", &header)]).await);
    answers.push(post_token(&router, &plus(&base, "scope", "admin"), &[]).await);
    answers.push(open_resource(&router, &good).await);

    let records = sink.records();
    // One record for each request to the token endpoint; the resource
    // server is not an audit point.
    assert_eq!(records.len(), answers.len() - 1, "{records:?}");
    assert!(records.iter().all(|r| r.point == AuditPoint::Token));
    assert_eq!(records[0].outcome, AuditOutcome::Ok);
    assert_eq!(
        records[0].client_id.as_ref().map(|id| id.as_str()),
        Some(INDEXER)
    );
    for r in &records[1..=refused.len()] {
        assert_eq!(r.outcome, AuditOutcome::Rejected);
        assert_eq!(r.reason, Some("invalid_client"));
        assert_eq!(r.client_id, None, "a claimed id is not recorded");
    }

    let events = logs.0.lock().unwrap().clone();
    let audited = events
        .iter()
        .filter(|e| e["target"] == "janiform::audit")
        .count();
    assert_eq!(audited, records.len(), "the subscriber saw every decision");
    let mut kept = vec![
        ("the audit records", format!("{records:?}")),
        ("the logs", format!("{events:?}")),
        (
            "the access token",
            format!(
                "{:?}",
                parts(answers[0].json()["access_token"].as_str().unwrap())
            ),
        ),
    ];
    for a in &answers {
        kept.push(("an answer", format!("{:?} {}", a.headers, a.text())));
    }
    for bad in [
        "bundle-canary".to_string(),
        json!({ "keys": "bundle-canary" }).to_string(),
        bundle_of(&[with(&key.jwk(), "x", json!("x-canary"))]),
    ] {
        if let Err(e) = trust.replace([(DOMAIN.to_string(), bad)], t0()) {
            kept.push(("an update's error", format!("{e} {e:?}")));
        }
    }

    let sent = refused.iter().chain([&good]);
    let segments: Vec<&str> = sent
        .flat_map(|svid| svid.split('.'))
        .filter(|s| !s.is_empty())
        .collect();
    for (place, text) in &kept {
        assert!(!text.contains("canary"), "{place}: {text}");
        for s in &segments {
            assert!(!text.contains(s), "{place} holds {s}: {text}");
        }
    }
}

/// The method is advertised at the token endpoint exactly when a client is
/// registered for it, and never for revocation. A host with no such client
/// refuses the field as it refuses any request with no credential.
#[tokio::test]
async fn the_method_is_advertised_only_where_a_client_has_it() {
    const TOKEN_METHODS: &str = "token_endpoint_auth_methods_supported";
    const REVOKE_METHODS: &str = "revocation_endpoint_auth_methods_supported";
    let key = Authority::new("a");
    let k = known();
    let svid = key.svid(&claims(INDEXER_ID, T0));

    let off = compose(vec![key_client(&k[0])], Setup::new()).await;
    let without_it = call(&off, "GET", METADATA_PATH).await;
    assert_eq!(without_it.status, StatusCode::OK);
    assert!(!without_it.text().contains(METHOD), "{}", without_it.text());
    let shipped = json!(["private_key_jwt", "none"]);
    assert_eq!(without_it.json()[TOKEN_METHODS], shipped);
    let got = ask(&off, k[0].id, &svid).await;
    assert_invalid_client(&got, "the field where it is off");

    // Registered for the method, but not for the one grant that takes it.
    let trust = trusting(&[&key]);
    let no_grant = Client::jwt_svid(INDEXER, INDEXER_ID, trust.clone());
    let idle = compose(vec![key_client(&k[0]), no_grant], Setup::new()).await;
    let doc = call(&idle, "GET", METADATA_PATH).await.json();
    assert_eq!(doc[TOKEN_METHODS], shipped);

    let clients = vec![key_client(&k[0]), indexer(&trust)];
    let on = compose(clients, Setup::new()).await;
    let doc = call(&on, "GET", METADATA_PATH).await.json();
    let mut methods: Vec<&str> = doc[TOKEN_METHODS]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    methods.sort_unstable();
    assert_eq!(methods, [METHOD, "none", "private_key_jwt"]);
    assert_eq!(doc[REVOKE_METHODS], shipped);
}

// ----- Registration -----

/// Whether `clients` are refused, by [`Clients::new`] or when the server is
/// assembled: ADR-0025 allows either.
fn registration_refused(clients: Vec<Client>) -> bool {
    let Ok(clients) = Clients::new(clients) else {
        return true;
    };
    janiform(AuditMode::DiagnosticOnly)
        .with_authorization_server(
            AuthorizationServerConfig::new(ISSUER, RESOURCES),
            scopes(),
            clients,
            Arc::new(MemoryGrantStore::default()),
            Arc::new(MemorySigningKeyStore::default()),
        )
        .is_err()
}

/// A client is bound to one valid SPIFFE ID (SPIFFE-ID, section 2) of a
/// configured trust domain, and an ID to one client. No snapshot is needed
/// to register.
#[test]
fn a_registration_binds_one_client_to_one_id_of_a_configured_domain() {
    let trust = trust_of(&[DOMAIN]);
    let named = |id: &str, spiffe_id: &str| Client::jwt_svid(id, spiffe_id, trust.clone());
    assert!(registration_refused(vec![indexer(&trust).refresh_token()]));
    assert!(registration_refused(vec![
        indexer(&trust).redirect_uris(["https://app.example/callback"])
    ]));
    assert!(!registration_refused(vec![
        named("a", INDEXER_ID),
        named("b", "spiffe://example.org/jobs/reporter"),
    ]));
    for bad in [
        "",
        "example.org/jobs/indexer",
        "https://example.org/jobs/indexer",
        "spiffe:///jobs/indexer",
        "spiffe://Example.org/jobs/indexer",
        "spiffe://user@example.org/jobs/indexer",
        "spiffe://example.org:8443/jobs/indexer",
        "spiffe://example.org/jobs/indexer/",
        "spiffe://example.org/jobs//indexer",
        "spiffe://example.org/jobs/../indexer",
        "spiffe://example.org/jobs/%69ndexer",
        "spiffe://example.org/jobs/indexer?a=b",
        "spiffe://example.org/jobs/indexer#a",
        "spiffe://unconfigured.test/jobs/indexer",
    ] {
        assert!(registration_refused(vec![named("a", bad)]), "{bad:?}");
    }
    assert!(
        registration_refused(vec![named("a", INDEXER_ID), named("b", INDEXER_ID)]),
        "one ID for two clients"
    );
    assert!(
        registration_refused(vec![
            named("a", INDEXER_ID),
            named("a", "spiffe://example.org/jobs/reporter"),
        ]),
        "two IDs for one client"
    );
}

/// A trust domain is configured by its bare name (SPIFFE-ID, section 2.1).
#[test]
fn a_trust_domain_that_is_not_a_bare_name_is_refused() {
    let new = |domain: &str| {
        SpiffeTrust::new(
            [domain.to_string()],
            Duration::from_secs(MAX_AGE),
            Duration::from_secs(MAX_REMAINING),
        )
    };
    assert!(new(DOMAIN).is_ok());
    for bad in [
        "",
        "Example.org",
        "spiffe://example.org",
        "example.org/jobs",
        "example.org:8443",
    ] {
        assert!(new(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn joint_registration_refuses_svid_certificate_binding() {
    let spiffe = trust_of(&[DOMAIN]);
    assert!(Clients::new([indexer(&spiffe)]).is_ok());
    assert!(
        matches!(Clients::new([indexer(&spiffe).with_certificate_binding()]),
        Err(janiform::ClientError::CertificateBindingUnsupported {id}) if id == INDEXER)
    );
}

#[tokio::test]
async fn joint_mixed_credentials_cannot_choose_either_method_even_with_proof() {
    use common::token::{encode, TOKEN_PATH};
    use janiform::PeerLeaf;
    let authority = Authority::new("a");
    let k = known();
    let store = Arc::new(CountingGrantStore::default());
    let router = compose(
        vec![
            indexer(&trusting(&[&authority])),
            key_client(&k[0]).with_certificate_binding(),
        ],
        Setup {
            grants: store.clone(),
            ..Setup::new()
        },
    )
    .await;
    let metadata = call(&router, "GET", METADATA_PATH).await.json();
    assert_eq!(metadata["tls_client_certificate_bound_access_tokens"], true);
    assert!(metadata["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(METHOD)));
    assert!(!metadata["revocation_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(METHOD)));
    let peer = PeerLeaf::from_possession(include_bytes!("common/tls/a.der")).unwrap();
    let issue = async |params: &Form| {
        let mut req = Request::post(TOKEN_PATH)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(encode(params)))
            .unwrap();
        PeerLeaf::install(&mut req, Some(&peer));
        send(&router, req).await
    };
    let svid = authority.svid(&claims(INDEXER_ID, T0));
    let signed = assertion(&k[0], "combined", T0);
    let alone = form(&signed, MCP, None);
    let mixed = plus(&alone, METHOD, &svid);
    for f in [
        &mixed,
        &plus(&mixed, "client_id", INDEXER),
        &plus(&mixed, "client_id", k[0].id),
    ] {
        assert_refused_shape(&issue(f).await, "both with TLS");
    }
    assert_eq!(store.calls(), Vec::<String>::new());
    let service = issue(&alone).await;
    assert_ok(&service, "assertion after mixed");
    assert_eq!(
        access_claims(&service)["cnf"]["x5t#S256"],
        "m0vwE7QLnsfadxhCknqvTClpAJP-_EVZwC0cswcEPP4"
    );
    assert_eq!(
        open_resource(&router, service.json()["access_token"].as_str().unwrap())
            .await
            .status,
        401
    );
    let workload = issue(&svid_form(INDEXER, &svid)).await;
    assert_ok(&workload, "svid with incidental TLS");
    let claims = access_claims(&workload);
    assert!(claims.get("cnf").is_none());
    assert_eq!(claims["exp"], T0 + SVID_TTL);
    assert_eq!(
        open_resource(&router, workload.json()["access_token"].as_str().unwrap())
            .await
            .status,
        200
    );
}
