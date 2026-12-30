//! A controlled OpenID provider for the negative cases a real provider will
//! not produce: an ID token naming the wrong issuer, one signed with a key
//! the provider never published, one signed with a symmetric algorithm, and a
//! token endpoint that never answers. Positive flows use Dex; this provider
//! also serves a correct token, as a control showing that its negatives fail
//! only for the reason under test.
//!
//! It also rotates its signing keys on request, counts the requests to its
//! key set, and can fail or hold them, for the key refresh tests (ADR-0008).
//!
//! For the bearer tests (ADR-0010) it mints access tokens directly, with
//! whatever header and claims a test gives, signed by the key it names
//! ([`FakeIdp::mint`]), and can publish a symmetric key in its key set.
//!
//! It runs in-process on a local port. `/authorize` records the nonce under a
//! fresh code and redirects straight back, `/token` answers according to the
//! current [`Mode`] with the nonce recorded for the code it is given.

#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::extract::{Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use chrono::Utc;
use openidconnect::core::{
    CoreEdDsaPrivateSigningKey, CoreHmacKey, CoreIdToken, CoreIdTokenClaims,
    CoreJwsSigningAlgorithm,
};
use openidconnect::{
    Audience, EmptyAdditionalClaims, IssuerUrl, JsonWebKeyId, Nonce, PrivateSigningKey,
    StandardClaims, SubjectIdentifier,
};
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

pub const CLIENT_ID: &str = "fake-client";
pub const APP_SECRET: &str = "fake-client-secret-of-at-least-32-bytes";
pub const REDIRECT_URL: &str = "http://app.test/auth/callback";
pub const SUBJECT: &str = "fake-user";

/// What `/token` answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A correct ID token: published key, right issuer, audience and nonce.
    Good,
    /// Correctly signed, but `iss` names another issuer.
    WrongIssuer,
    /// Signed with a key the provider never published, under the published
    /// key's id.
    ForeignKey,
    /// HS256 with the client secret as the key, an algorithm the provider
    /// advertises.
    SymmetricHs256,
    /// The token endpoint never answers.
    Hang,
    /// Correctly signed, but `aud` names another client.
    WrongAudience,
    /// Correctly signed, but carrying a nonce this login never sent.
    WrongNonce,
    /// Names a published key id with an ES256 header, an asymmetric
    /// algorithm that the published Ed25519 key cannot verify.
    WrongKeyType,
    /// Correct but for its header's `alg`: `Ed25519`, the RFC 9864 name of
    /// what the published key and discovery call `EdDSA`.
    NamedEd25519,
}

/// Which key signs a token from [`FakeIdp::mint`]. The header is the
/// test's own in every case: the key does not change it.
#[derive(Debug, Clone)]
pub enum By {
    /// The key that signs ID tokens now (EdDSA).
    Signer,
    /// Signing key `i` (EdDSA), published or not.
    Key(usize),
    /// A key the provider never published (EdDSA).
    Foreign,
    /// HMAC-SHA256 keyed with these bytes.
    Hmac(Vec<u8>),
    /// No signature at all: the token ends in an empty segment.
    Unsigned,
}

/// The number of signing keys the provider holds. Key 0 is the one it
/// starts with; [`FakeIdp::rotate`] moves to the next.
pub const KEYS: usize = 3;

/// The key id of each signing key.
pub const KIDS: [&str; KEYS] = [KID, "rotated-1", "rotated-2"];

/// What makes the signature of an ID token.
type Sign = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

struct Inner {
    issuer: String,
    mode: Mutex<Mode>,
    /// The header of [`Mode::Good`]'s ID tokens and what signs them, in
    /// place of the signing key ([`FakeIdp::sign_id_tokens`]).
    id_token_signer: Mutex<Option<(Value, Sign)>>,
    /// What `/token` answers in place of any mode's answer.
    token_answer: Mutex<Option<(StatusCode, &'static str, String)>>,
    token_time: Mutex<Option<SystemTime>>,
    /// The nonce each issued code was sent with.
    nonces: Mutex<HashMap<String, String>>,
    codes: AtomicUsize,
    token_requests: AtomicUsize,
    keys: Vec<CoreEdDsaPrivateSigningKey>,
    /// Which of `keys` signs ID tokens.
    signer: Mutex<usize>,
    /// Which of `keys` `/jwks` publishes.
    published: Mutex<Vec<usize>>,
    foreign: CoreEdDsaPrivateSigningKey,
    jwks_requests: AtomicUsize,
    jwks_fail: AtomicBool,
    jwks_hold: AtomicBool,
    jwks_entered: tokio::sync::Notify,
    jwks_release: tokio::sync::Notify,
    /// Extra JWKs `/jwks` publishes beside the signing keys.
    extra: Mutex<Vec<Value>>,
    /// The `auth_time` ID tokens carry, in seconds after the epoch, if any.
    auth_time: Mutex<Option<i64>>,
    /// The `sub` ID tokens carry.
    subject: Mutex<String>,
    /// The query string of every `/authorize` request, in order.
    authorize_queries: Mutex<Vec<String>>,
    /// The discovery document's `claims_supported`, or none.
    claims_supported: Mutex<Option<Vec<String>>>,
    /// The discovery document's `code_challenge_methods_supported`.
    pkce_methods: Mutex<Vec<String>>,
    /// The path answered with a redirect, if any ([`FakeIdp::move_away`]).
    moved: Mutex<Option<&'static str>>,
    /// The redirects answered there.
    redirected: AtomicUsize,
    /// Requests that followed such a redirect.
    followed: AtomicUsize,
}

pub struct FakeIdp {
    pub issuer: String,
    inner: Arc<Inner>,
    task: tokio::task::JoinHandle<()>,
}

/// A fresh Ed25519 key as PKCS#8 PEM: the fixed DER prefix for an Ed25519
/// private key followed by a random 32-byte seed.
fn ed25519_pem() -> String {
    let seed: [u8; 32] = rand::random();
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
}

const KID: &str = "published";

impl FakeIdp {
    pub async fn start() -> FakeIdp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = |kid: &str| {
            CoreEdDsaPrivateSigningKey::from_ed25519_pem(
                &ed25519_pem(),
                Some(JsonWebKeyId::new(kid.into())),
            )
            .unwrap()
        };
        let inner = Arc::new(Inner {
            issuer: issuer.clone(),
            mode: Mutex::new(Mode::Good),
            id_token_signer: Mutex::new(None),
            token_answer: Mutex::new(None),
            token_time: Mutex::new(None),
            nonces: Mutex::new(HashMap::new()),
            codes: AtomicUsize::new(0),
            token_requests: AtomicUsize::new(0),
            keys: KIDS.iter().map(|kid| key(kid)).collect(),
            signer: Mutex::new(0),
            published: Mutex::new(vec![0]),
            // Same key id as the published key: only the signature differs.
            foreign: key(KID),
            jwks_requests: AtomicUsize::new(0),
            jwks_fail: AtomicBool::new(false),
            jwks_hold: AtomicBool::new(false),
            jwks_entered: tokio::sync::Notify::new(),
            jwks_release: tokio::sync::Notify::new(),
            extra: Mutex::new(Vec::new()),
            auth_time: Mutex::new(None),
            subject: Mutex::new(SUBJECT.to_string()),
            authorize_queries: Mutex::new(Vec::new()),
            claims_supported: Mutex::new(None),
            pkce_methods: Mutex::new(vec!["S256".to_string()]),
            moved: Mutex::new(None),
            redirected: AtomicUsize::new(0),
            followed: AtomicUsize::new(0),
        });
        let endpoints = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token));
        let app = endpoints
            .clone()
            .nest("/moved", endpoints)
            .layer(axum::middleware::from_fn_with_state(
                inner.clone(),
                redirect,
            ))
            .with_state(inner.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        FakeIdp {
            issuer,
            inner,
            task,
        }
    }

    pub fn set_mode(&self, mode: Mode) {
        *self.inner.mode.lock().unwrap() = mode;
    }

    /// Makes `/token` answer exactly this from now on.
    pub fn answer_token_with(&self, status: StatusCode, content_type: &'static str, body: String) {
        *self.inner.token_answer.lock().unwrap() = Some((status, content_type, body));
    }

    /// Pins ID-token issuance time; expiry remains five minutes later.
    /// Unset providers keep using real time, as Dex does.
    pub fn set_token_time(&self, at: SystemTime) {
        *self.inner.token_time.lock().unwrap() = Some(at);
    }

    /// Makes ID tokens carry `auth_time` (seconds after the epoch), or
    /// none, from now on (OIDC Core 1.0, section 2).
    pub fn set_auth_time(&self, auth_time: Option<i64>) {
        *self.inner.auth_time.lock().unwrap() = auth_time;
    }

    /// Makes the discovery document list `claims` as `claims_supported`,
    /// or leave it out (at first), from now on.
    pub fn set_claims_supported(&self, claims: Option<&[&str]>) {
        *self.inner.claims_supported.lock().unwrap() =
            claims.map(|c| c.iter().map(|s| s.to_string()).collect());
    }

    /// Makes the discovery document list `methods` as its PKCE methods
    /// (`S256` at first), from now on.
    pub fn set_pkce_methods(&self, methods: &[&str]) {
        *self.inner.pkce_methods.lock().unwrap() = methods.iter().map(|s| s.to_string()).collect();
    }

    /// Makes ID tokens name `subject` from now on ([`SUBJECT`] at first).
    pub fn set_subject(&self, subject: &str) {
        *self.inner.subject.lock().unwrap() = subject.to_string();
    }

    /// The query string of every `/authorize` request so far, in order.
    pub fn authorize_queries(&self) -> Vec<String> {
        self.inner.authorize_queries.lock().unwrap().clone()
    }

    /// Rotates the signing key: the next key signs from now on, and `/jwks`
    /// publishes it beside the one it replaces.
    pub fn rotate(&self) {
        let mut signer = self.inner.signer.lock().unwrap();
        let old = *signer;
        *signer = old + 1;
        *self.inner.published.lock().unwrap() = vec![old, old + 1];
    }

    /// Signs ID tokens with key `i` from now on.
    pub fn sign_with(&self, i: usize) {
        *self.inner.signer.lock().unwrap() = i;
    }

    /// Gives the ID tokens of [`Mode::Good`] exactly `header`, and the
    /// signature `sign` makes, from now on. Their claims stay the same.
    pub fn sign_id_tokens(
        &self,
        header: Value,
        sign: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) {
        *self.inner.id_token_signer.lock().unwrap() = Some((header, Box::new(sign)));
    }

    /// Signs the ID tokens of [`Mode::Good`] with the signing key again.
    pub fn sign_id_tokens_with_the_signer(&self) {
        *self.inner.id_token_signer.lock().unwrap() = None;
    }

    /// Publishes exactly the keys `keys` at `/jwks` from now on.
    pub fn publish(&self, keys: &[usize]) {
        *self.inner.published.lock().unwrap() = keys.to_vec();
    }

    /// The key id of signing key `i`.
    pub fn kid(i: usize) -> &'static str {
        KIDS[i]
    }

    /// The key id of the key that signs ID tokens now.
    pub fn signer_kid(&self) -> &'static str {
        KIDS[*self.inner.signer.lock().unwrap()]
    }

    /// The published form of signing key `i`, as `/jwks` serves it.
    pub fn public_jwk(&self, i: usize) -> Value {
        serde_json::to_value(self.inner.keys[i].as_verification_key()).unwrap()
    }

    /// Publishes a symmetric (`oct`) key with `secret` and key id `kid` at
    /// `/jwks` beside the signing keys, as no real provider should.
    pub fn publish_symmetric(&self, kid: &str, secret: &[u8]) {
        let k = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
        self.publish_jwk(json!({ "kty": "oct", "kid": kid, "k": k }));
    }

    /// Makes `/jwks` publish exactly `jwks` from now on, and none of the
    /// signing keys.
    pub fn serve_only(&self, jwks: Vec<Value>) {
        self.inner.published.lock().unwrap().clear();
        *self.inner.extra.lock().unwrap() = jwks;
    }

    /// Publishes `jwk` at `/jwks` beside the signing keys.
    pub fn publish_jwk(&self, jwk: Value) {
        self.inner.extra.lock().unwrap().push(jwk);
    }

    /// The public form of the key the provider never published. Its key id
    /// is the first signing key's.
    pub fn foreign_public_jwk(&self) -> Value {
        serde_json::to_value(self.inner.foreign.as_verification_key()).unwrap()
    }

    /// A compact JWS with exactly `header` and `claims`, signed by `by`.
    /// The header is not adjusted to the key: a test that wants a correct
    /// token names the matching `alg` and `kid` itself.
    pub fn mint(&self, header: &Value, claims: &Value, by: By) -> String {
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        self.sign_input(&input, by)
    }

    /// `input` (the encoded header and payload, joined by a dot) followed
    /// by a dot and its signature by `by`, for a payload a JSON value
    /// cannot express, such as a field given twice.
    pub fn sign_input(&self, input: &str, by: By) -> String {
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let eddsa = |key: &CoreEdDsaPrivateSigningKey| {
            key.sign(&CoreJwsSigningAlgorithm::EdDsa, input.as_bytes())
                .unwrap()
        };
        let sig = match by {
            By::Signer => eddsa(&self.inner.keys[*self.inner.signer.lock().unwrap()]),
            By::Key(i) => eddsa(&self.inner.keys[i]),
            By::Foreign => eddsa(&self.inner.foreign),
            By::Hmac(secret) => CoreHmacKey::new(secret)
                .sign(&CoreJwsSigningAlgorithm::HmacSha256, input.as_bytes())
                .unwrap(),
            By::Unsigned => Vec::new(),
        };
        format!("{input}.{}", b64(&sig))
    }

    /// Makes `path` answer 307, which keeps the method and the body, from
    /// now on: to a twin of it that answers as `path` did.
    pub fn move_away(&self, path: &'static str) {
        *self.inner.moved.lock().unwrap() = Some(path);
    }

    /// How many requests [`FakeIdp::move_away`] has answered with a redirect.
    pub fn redirected(&self) -> usize {
        self.inner.redirected.load(Ordering::SeqCst)
    }

    /// How many requests followed a redirect of [`FakeIdp::move_away`].
    pub fn followed(&self) -> usize {
        self.inner.followed.load(Ordering::SeqCst)
    }

    /// How many requests have reached the handler of `/jwks`, including
    /// discovery's. One that [`FakeIdp::move_away`] redirects does not.
    pub fn jwks_requests(&self) -> usize {
        self.inner.jwks_requests.load(Ordering::SeqCst)
    }

    /// Every call that reached the token endpoint's handler, including
    /// rejected code replays. One that [`FakeIdp::move_away`] redirects
    /// does not.
    pub fn token_requests(&self) -> usize {
        self.inner.token_requests.load(Ordering::SeqCst)
    }

    /// Makes `/jwks` answer 500 while `fail` is set.
    pub fn fail_jwks(&self, fail: bool) {
        self.inner.jwks_fail.store(fail, Ordering::SeqCst);
    }

    /// Makes every later `/jwks` request wait until [`FakeIdp::release_jwks`].
    pub fn hold_jwks(&self) {
        self.inner.jwks_hold.store(true, Ordering::SeqCst);
    }

    /// Waits until a held `/jwks` request has arrived.
    pub async fn jwks_entered(&self) {
        self.inner.jwks_entered.notified().await;
    }

    /// Answers the held `/jwks` requests, and holds no more.
    pub fn release_jwks(&self) {
        self.inner.jwks_hold.store(false, Ordering::SeqCst);
        self.inner.jwks_release.notify_waiters();
    }

    /// Plays the browser at the provider: returns the path and query of the
    /// redirect back to the app.
    pub async fn sign_in(&self, authorize_url: &str) -> String {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = http.get(authorize_url).send().await.unwrap();
        let loc = resp.headers()["location"].to_str().unwrap().to_string();
        // The app is `http://app.test` for the login tests, and
        // `https://app.test` where it is an authorization server too.
        loc.strip_prefix("http://app.test")
            .or_else(|| loc.strip_prefix("https://app.test"))
            .unwrap()
            .to_string()
    }
}

impl Drop for FakeIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn redirect(
    State(idp): State<Arc<Inner>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path().to_string();
    if path.starts_with("/moved/") {
        idp.followed.fetch_add(1, Ordering::SeqCst);
    }
    if *idp.moved.lock().unwrap() == Some(path.as_str()) {
        idp.redirected.fetch_add(1, Ordering::SeqCst);
        return Redirect::temporary(&format!("/moved{path}")).into_response();
    }
    next.run(request).await
}

async fn discovery(State(idp): State<Arc<Inner>>) -> impl IntoResponse {
    let i = &idp.issuer;
    let mut doc = json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA", "HS256"],
        "code_challenge_methods_supported": *idp.pkce_methods.lock().unwrap(),
    });
    if let Some(claims) = idp.claims_supported.lock().unwrap().clone() {
        doc["claims_supported"] = json!(claims);
    }
    Json(doc)
}

async fn jwks(State(idp): State<Arc<Inner>>) -> axum::response::Response {
    idp.jwks_requests.fetch_add(1, Ordering::SeqCst);
    if idp.jwks_hold.load(Ordering::SeqCst) {
        // The release future exists before the test can learn of this
        // request, so a release cannot be missed.
        let released = idp.jwks_release.notified();
        idp.jwks_entered.notify_one();
        released.await;
    }
    if idp.jwks_fail.load(Ordering::SeqCst) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let published = idp.published.lock().unwrap().clone();
    let mut keys: Vec<Value> = published
        .iter()
        .map(|&i| serde_json::to_value(idp.keys[i].as_verification_key()).unwrap())
        .collect();
    keys.extend(idp.extra.lock().unwrap().iter().cloned());
    Json(json!({ "keys": keys })).into_response()
}

#[derive(Deserialize)]
struct AuthorizeParams {
    redirect_uri: String,
    state: String,
    nonce: String,
}

async fn authorize(
    State(idp): State<Arc<Inner>>,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
    Query(p): Query<AuthorizeParams>,
) -> impl IntoResponse {
    idp.authorize_queries
        .lock()
        .unwrap()
        .push(raw.unwrap_or_default());
    let code = format!("fake-code-{}", idp.codes.fetch_add(1, Ordering::SeqCst));
    idp.nonces.lock().unwrap().insert(code.clone(), p.nonce);
    Redirect::to(&format!("{}?code={code}&state={}", p.redirect_uri, p.state))
}

/// The `code` field of a form-encoded token request. Codes issued here are
/// URL-safe, so no decoding is needed.
fn form_code(body: &str) -> Option<&str> {
    body.split('&').find_map(|kv| kv.strip_prefix("code="))
}

async fn token(State(idp): State<Arc<Inner>>, body: String) -> axum::response::Response {
    idp.token_requests.fetch_add(1, Ordering::SeqCst);
    if let Some((status, content_type, answer)) = idp.token_answer.lock().unwrap().clone() {
        return (status, [(CONTENT_TYPE, content_type)], answer).into_response();
    }
    let mode = *idp.mode.lock().unwrap();
    if mode == Mode::Hang {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
    let nonce = form_code(&body)
        .and_then(|c| idp.nonces.lock().unwrap().get(c).cloned())
        .unwrap_or_default();
    let nonce = match mode {
        Mode::WrongNonce => format!("not-{nonce}"),
        _ => nonce,
    };
    let issuer = match mode {
        Mode::WrongIssuer => "http://wrong-issuer.test".to_string(),
        _ => idp.issuer.clone(),
    };
    let audience = match mode {
        Mode::WrongAudience => "another-client".to_string(),
        _ => CLIENT_ID.to_string(),
    };
    let now = idp
        .token_time
        .lock()
        .unwrap()
        .map(chrono::DateTime::<Utc>::from)
        .unwrap_or_else(Utc::now);
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(issuer).unwrap(),
        vec![Audience::new(audience)],
        now + chrono::Duration::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new(idp.subject.lock().unwrap().clone())),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(nonce)))
    .set_auth_time(
        idp.auth_time
            .lock()
            .unwrap()
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
    );
    if mode == Mode::WrongKeyType {
        return token_response(es256_under_published_kid(&claims));
    }
    if mode == Mode::Good {
        if let Some((header, sign)) = &*idp.id_token_signer.lock().unwrap() {
            let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            let input = format!(
                "{}.{}",
                b64(header.to_string().as_bytes()),
                b64(&serde_json::to_vec(&claims).unwrap()),
            );
            return token_response(format!("{input}.{}", b64(&sign(input.as_bytes()))));
        }
    }
    let signer_index = *idp.signer.lock().unwrap();
    let signer = &idp.keys[signer_index];
    if mode == Mode::NamedEd25519 {
        return token_response(named_ed25519(&claims, signer, KIDS[signer_index]));
    }
    let id_token = match mode {
        Mode::ForeignKey => CoreIdToken::new(
            claims,
            &idp.foreign,
            CoreJwsSigningAlgorithm::EdDsa,
            None,
            None,
        ),
        Mode::SymmetricHs256 => CoreIdToken::new(
            claims,
            &CoreHmacKey::new(APP_SECRET.as_bytes()),
            CoreJwsSigningAlgorithm::HmacSha256,
            None,
            None,
        ),
        _ => CoreIdToken::new(claims, signer, CoreJwsSigningAlgorithm::EdDsa, None, None),
    }
    .unwrap();
    token_response(id_token.to_string())
}

fn token_response(id_token: String) -> axum::response::Response {
    Json(json!({
        "access_token": "fake-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    }))
    .into_response()
}

/// A compact JWS of `claims` whose header names `kid` with `Ed25519`, and
/// whose signature by `key` is good.
fn named_ed25519(
    claims: &CoreIdTokenClaims,
    key: &CoreEdDsaPrivateSigningKey,
    kid: &str,
) -> String {
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let input = format!(
        "{}.{}",
        b64(json!({ "alg": "Ed25519", "kid": kid })
            .to_string()
            .as_bytes()),
        b64(&serde_json::to_vec(claims).unwrap()),
    );
    let sig = key
        .sign(&CoreJwsSigningAlgorithm::EdDsa, input.as_bytes())
        .unwrap();
    format!("{input}.{}", b64(&sig))
}

/// A compact JWS whose header names the published key id with ES256. The
/// signature is random bytes: verification has to fail at the key lookup,
/// because no published key is an EC key, before any signature is read.
fn es256_under_published_kid(claims: &CoreIdTokenClaims) -> String {
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let header = json!({ "alg": "ES256", "kid": KID });
    // An ES256 signature is 64 bytes: r and s.
    let (r, s): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(&serde_json::to_vec(claims).unwrap()),
        b64(&[r, s].concat()),
    )
}
