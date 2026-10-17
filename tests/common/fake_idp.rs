//! A controlled OpenID provider for the negative cases a real provider will
//! not produce: an ID token naming the wrong issuer, one signed with a key
//! the provider never published, one signed with a symmetric algorithm, and a
//! token endpoint that never answers. Positive flows use Dex; this provider
//! also serves a correct token, as a control showing that its negatives fail
//! only for the reason under test.
//!
//! It runs in-process on a local port. `/authorize` records the nonce and
//! redirects straight back with a fixed code, `/token` answers according to
//! the current [`Mode`].

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, State};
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
}

struct Inner {
    issuer: String,
    mode: Mutex<Mode>,
    nonce: Mutex<Option<String>>,
    published: CoreEdDsaPrivateSigningKey,
    foreign: CoreEdDsaPrivateSigningKey,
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
            nonce: Mutex::new(None),
            published: key(KID),
            // Same key id as the published key: only the signature differs.
            foreign: key(KID),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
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

    /// Plays the browser at the provider: returns the path and query of the
    /// redirect back to the app.
    pub async fn sign_in(&self, authorize_url: &str) -> String {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = http.get(authorize_url).send().await.unwrap();
        let loc = resp.headers()["location"].to_str().unwrap().to_string();
        loc.strip_prefix("http://app.test").unwrap().to_string()
    }
}

impl Drop for FakeIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn discovery(State(idp): State<Arc<Inner>>) -> impl IntoResponse {
    let i = &idp.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA", "HS256"],
        "code_challenge_methods_supported": ["S256"],
    }))
}

async fn jwks(State(idp): State<Arc<Inner>>) -> impl IntoResponse {
    Json(json!({ "keys": [idp.published.as_verification_key()] }))
}

#[derive(Deserialize)]
struct AuthorizeParams {
    redirect_uri: String,
    state: String,
    nonce: String,
}

async fn authorize(
    State(idp): State<Arc<Inner>>,
    Query(p): Query<AuthorizeParams>,
) -> impl IntoResponse {
    *idp.nonce.lock().unwrap() = Some(p.nonce);
    Redirect::to(&format!(
        "{}?code=fake-code&state={}",
        p.redirect_uri, p.state
    ))
}

async fn token(State(idp): State<Arc<Inner>>) -> axum::response::Response {
    let mode = *idp.mode.lock().unwrap();
    if mode == Mode::Hang {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
    let nonce = idp.nonce.lock().unwrap().clone().unwrap_or_default();
    let issuer = match mode {
        Mode::WrongIssuer => "http://wrong-issuer.test".to_string(),
        _ => idp.issuer.clone(),
    };
    let now = Utc::now();
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(issuer).unwrap(),
        vec![Audience::new(CLIENT_ID.into())],
        now + chrono::Duration::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new(SUBJECT.into())),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(nonce)));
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
        _ => CoreIdToken::new(
            claims,
            &idp.published,
            CoreJwsSigningAlgorithm::EdDsa,
            None,
            None,
        ),
    }
    .unwrap();
    Json(json!({
        "access_token": "fake-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    }))
    .into_response()
}
