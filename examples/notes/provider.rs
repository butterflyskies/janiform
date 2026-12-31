//! Demo only. Anyone here can choose either fictional person. This is not
//! authentication for a real app. Janiform still runs its normal OIDC flow:
//! discovery, a one-use code bound to PKCE and a signed ID token.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{from_fn, Next};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use openidconnect::core::{
    CoreEdDsaPrivateSigningKey, CoreIdToken, CoreIdTokenClaims, CoreJwsSigningAlgorithm,
};
use openidconnect::url::{form_urlencoded, Url};
use openidconnect::{
    Audience, EmptyAdditionalClaims, IssuerUrl, JsonWebKeyId, Nonce, PrivateSigningKey,
    StandardClaims, SubjectIdentifier,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const CLIENT_ID: &str = "notes";
pub const APP_SECRET: &str = "notes-demo-only";

struct Provider {
    issuer: String,
    callback: Url,
    key: CoreEdDsaPrivateSigningKey,
    pending: Mutex<HashMap<String, Login>>,
}

// Each window gets its own pending choice. Choosing a person exchanges
// the form handle for a new, one-use code; there is no global current user.
struct Login {
    started: Instant,
    nonce: String,
    state: String,
    challenge: String,
    subject: Option<String>,
}

fn random_id() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub async fn start(redirect_uri: &str) -> String {
    // Different hosts, not just ports: the app's localhost cookies don't
    // belong at the provider. Never listen beyond loopback.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let issuer = format!("http://{host}");
    // As in tests/common/fake_idp.rs: PKCS#8 Ed25519 prefix, fresh seed.
    let mut key = vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    key.extend_from_slice(&rand::random::<[u8; 32]>());
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(key)
    );
    let provider = Arc::new(Provider {
        issuer: issuer.clone(),
        callback: Url::parse(redirect_uri).unwrap(),
        key: CoreEdDsaPrivateSigningKey::from_ed25519_pem(
            &pem,
            Some(JsonWebKeyId::new("demo".into())),
        )
        .unwrap(),
        pending: Mutex::default(),
    });
    let keys = json!({"keys": [provider.key.as_verification_key()]});
    let discovery = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "code_challenge_methods_supported": ["S256"],
    });
    let routes = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|| async move { Json(discovery) }),
        )
        .route("/jwks", get(|| async move { Json(keys) }))
        .route("/authorize", get(authorize))
        .route("/choose", post(choose))
        .route("/token", post(token))
        .with_state(provider)
        .layer(from_fn(move |req: Request, next: Next| {
            let valid = req
                .headers()
                .get(header::HOST)
                .is_some_and(|v| v == host.as_str());
            async move {
                if !valid {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                (
                    [
                        (header::CACHE_CONTROL, "no-store"),
                        (header::REFERRER_POLICY, "same-origin"),
                        (
                            header::CONTENT_SECURITY_POLICY,
                            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
                        ),
                    ],
                    next.run(req).await,
                )
                    .into_response()
            }
        }));
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    issuer
}

#[derive(Deserialize)]
struct Authorization {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    nonce: String,
    code_challenge_method: String,
    code_challenge: String,
}

async fn authorize(
    State(p): State<Arc<Provider>>,
    Query(a): Query<Authorization>,
) -> Result<Html<String>, StatusCode> {
    if a.client_id != CLIENT_ID
        || a.redirect_uri != p.callback.as_str()
        || a.response_type != "code"
        || !a.scope.split_ascii_whitespace().any(|s| s == "openid")
        || a.state.is_empty()
        || a.nonce.is_empty()
        || a.code_challenge_method != "S256"
        || a.code_challenge.len() != 43
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let flow = random_id();
    let mut pending = p.pending.lock().unwrap();
    pending.retain(|_, x| x.started.elapsed() < LIFETIME);
    if pending.len() >= 64 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    pending.insert(
        flow.clone(),
        Login {
            started: Instant::now(),
            nonce: a.nonce,
            state: a.state,
            challenge: a.code_challenge,
            subject: None,
        },
    );
    Ok(Html(format!(
        r#"<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Notes · Demo sign-in</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body {{margin: 10vh auto; max-width: 30rem; padding: 1rem; color: #273d36;
       background: #f3eee2; font: 1rem/1.5 system-ui, sans-serif}}
h1 {{font: bold 2rem Georgia, serif}}
button {{border: none; border-radius: .4rem; cursor: pointer; background: #225949;
         color: white; padding: .7rem 1.5rem; font: inherit}}
</style>
Janiform Notes / Saturday hike
<h1>Choose a person</h1>
<p><strong>Demo only.</strong> These are fictional accounts. No password needed.</p>
<p>Choose Bob in a normal window. Open the notes app in a private window and choose Alice there.</p>
<form method="post" action="/choose">
<input type="hidden" name="flow" value="{flow}">
<button name="subject" value="bob">Bob</button>
<button name="subject" value="alice">Alice</button>
</form></html>"#
    )))
}

const LIFETIME: Duration = Duration::from_secs(300);

// Axum's form extractor is optional. Read just the required fields,
// refusing an empty or repeated parameter.
fn field(body: &str, name: &str) -> Result<String, StatusCode> {
    let mut values = form_urlencoded::parse(body.as_bytes()).filter(|(key, _)| key == name);
    let (_, value) = values.next().ok_or(StatusCode::BAD_REQUEST)?;
    if value.is_empty() || values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(value.into_owned())
}

async fn choose(
    State(p): State<Arc<Provider>>,
    headers: HeaderMap,
    body: String,
) -> Result<Redirect, StatusCode> {
    if !headers
        .get(header::ORIGIN)
        .is_some_and(|v| v == p.issuer.as_str())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let subject = field(&body, "subject")?;
    if !matches!(subject.as_str(), "alice" | "bob") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let flow = field(&body, "flow")?;
    let mut pending = p.pending.lock().unwrap();
    let mut login = pending.remove(&flow).ok_or(StatusCode::BAD_REQUEST)?;
    if login.subject.is_some() || login.started.elapsed() >= LIFETIME {
        return Err(StatusCode::BAD_REQUEST);
    }
    login.subject = Some(subject);
    let code = random_id();
    let mut callback = p.callback.clone();
    callback
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &login.state);
    pending.insert(code, login);
    Ok(Redirect::to(callback.as_str()))
}

async fn token(
    State(p): State<Arc<Provider>>,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, StatusCode> {
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT_ID}:{APP_SECRET}"))
    );
    if !headers
        .get(header::AUTHORIZATION)
        .is_some_and(|v| v == basic.as_str())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if field(&body, "grant_type")? != "authorization_code"
        || field(&body, "redirect_uri")? != p.callback.as_str()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let code = field(&body, "code")?;
    let verifier = field(&body, "code_verifier")?;
    let login = p
        .pending
        .lock()
        .unwrap()
        .remove(&code)
        .ok_or(StatusCode::BAD_REQUEST)?;
    if login.started.elapsed() >= LIFETIME
        || URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != login.challenge
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let subject = login.subject.ok_or(StatusCode::BAD_REQUEST)?;
    let now = Utc::now();
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(p.issuer.clone()).unwrap(),
        vec![Audience::new(CLIENT_ID.into())],
        now + chrono::Duration::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new(subject)),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(login.nonce)));
    let token =
        CoreIdToken::new(claims, &p.key, CoreJwsSigningAlgorithm::EdDsa, None, None).unwrap();
    Ok(Json(
        json!({"access_token":random_id(),"token_type":"Bearer","expires_in":300,"id_token":token.to_string()}),
    ))
}
