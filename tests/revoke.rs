//! `POST {issuer}/revoke` (RFC 7009; #25 increment 5; design page,
//! "Revocation"): it answers alike for a token that exists and one that
//! does not, and changes only grants of the authenticated client
//! (invariant 22), while a missing `token` is `invalid_request` (RFC
//! 7009, section 2.1); a revoked grant, or a revoked access token, never opens
//! the resource again (21, D12); its answers carry `Cache-Control:
//! no-store` (26); and under `AuditMode::Required` with `Reject`, a
//! rejected revocation has still revoked, and a rejected refresh returns
//! no token and leaves its grant as it was (28, and the definition of
//! "refused" on the design page).
//!
//! Mutant: the signature check of `/revoke`'s access-token path made a
//! no-op, so a client's own JWT naming another token's `jti` lists it
//! (`revoke_lists_no_jti_from_a_token_that_fails_a_check`, invariant 22).

mod common;

use common::audit::{required, Decide, Sink};
use common::authorize::{
    code_for, redeem_form, verifier, whoami_with, Opts, Req, CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT,
};
use common::refresh::{
    post_revoke, refresh, refresh_form, refused, revoke, revoke_form, revoked_answer, setup,
    tokens, web_grant, with_assertion, DESKTOP, WEB,
};
use common::token::post_token;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ed25519_dalek::Signer as _;
use http::StatusCode;
use janiform::{
    Actor, AuditOutcome, AuditPoint, Clock, KeyState, MemorySigningKeyStore, OnFail, Revocation,
    SigningKeyStore,
};
use serde_json::{json, Value};

// ----- Alike for every token (invariant 22) -----

/// A refresh token of this client, an access token of this client, a
/// well-formed token janiform never issued, and garbage, each with and
/// without a hint, all get the same answer: 200, an empty body, no-store
/// (RFC 7009, section 2.2).
#[tokio::test]
async fn revoke_answers_alike_for_a_token_that_exists_and_one_that_does_not() {
    // Invariants 22 and 26.
    let mut s = setup(Opts::default()).await;
    let a = web_grant(&mut s, 1).await;
    let b = web_grant(&mut s, 2).await;
    let unknown = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let cases: [(&str, Option<&str>); 5] = [
        (&a.refresh, None),
        (&b.access, Some("access_token")),
        (unknown, None),
        (unknown, Some("refresh_token")),
        ("%%garbage%%", None),
    ];
    let mut seen = Vec::new();
    for (token, hint) in cases {
        let got = post_revoke(&s.h.router, &revoke_form(WEB, token, hint), &[]).await;
        revoked_answer(&got);
        seen.push((
            got.status,
            got.body.clone(),
            got.header("cache-control").map(str::to_string),
        ));
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
    // And it did revoke what existed.
    refused(
        &refresh(&s.h.router, WEB, &a.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(whoami_with(&s.h, &b.access).await, Err(401));
}

/// `token` is REQUIRED (RFC 7009, section 2.1): an authenticated request
/// with none, or with an empty one, is `invalid_request`, 400, no-store
/// (RFC 6749, section 5.2), and revokes nothing. Client authentication
/// comes first: an unauthenticated confidential client with no token is
/// still `invalid_client`.
#[tokio::test]
async fn revoke_without_a_token_is_invalid_request_after_client_authentication() {
    // Invariants 22 and 26.
    let mut s = setup(Opts::default()).await;
    let a = web_grant(&mut s, 1).await;
    let missing: Vec<(String, String)> = vec![("client_id".into(), WEB.into())];
    for form in [missing, revoke_form(WEB, "", Some("refresh_token"))] {
        let got = post_revoke(&s.h.router, &form, &[]).await;
        assert_eq!(
            got.status,
            StatusCode::BAD_REQUEST,
            "{form:?}: {}",
            got.text()
        );
        assert_eq!(got.error().as_deref(), Some("invalid_request"), "{form:?}");
        assert_eq!(got.header("cache-control"), Some("no-store"), "{form:?}");
    }
    let unauthenticated: Vec<(String, String)> = vec![("client_id".into(), CONFIDENTIAL_ID.into())];
    let got = post_revoke(&s.h.router, &unauthenticated, &[]).await;
    assert_eq!(got.status, StatusCode::UNAUTHORIZED, "{}", got.text());
    assert_eq!(got.error().as_deref(), Some("invalid_client"));
    assert_eq!(got.header("cache-control"), Some("no-store"));
    // Nothing was revoked.
    tokens(&refresh(&s.h.router, WEB, &a.refresh).await);
}

/// A refresh token's revocation revokes its grant with every refresh
/// token in it, and the access tokens it issued stop opening the
/// resource (the grant entry, D12).
#[tokio::test]
async fn revoking_a_refresh_token_revokes_its_grant_and_every_token_in_it() {
    // Invariants 21 and 22.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    assert!(whoami_with(&s.h, &second.access).await.is_ok());
    revoked_answer(&revoke(&s.h.router, WEB, &second.refresh).await);
    refused(
        &refresh(&s.h.router, WEB, &second.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(whoami_with(&s.h, &second.access).await, Err(401));
    assert_eq!(whoami_with(&s.h, &first.access).await, Err(401));
}

/// Revoking an access token refuses that token from the next request on,
/// on the instance that revoked (D12), and leaves its grant live: the
/// grant still refreshes, and the new access token opens the resource.
#[tokio::test]
async fn revoking_an_access_token_refuses_that_token_only() {
    // Invariants 21 and 22; 47, this instance.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    assert!(whoami_with(&s.h, &first.access).await.is_ok());
    revoked_answer(&revoke(&s.h.router, WEB, &first.access).await);
    assert_eq!(whoami_with(&s.h, &first.access).await, Err(401));
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    assert!(whoami_with(&s.h, &second.access).await.is_ok());
}

/// A confidential client revokes with its assertion, `private_key_jwt`,
/// which the metadata lists for this endpoint beside `none` (RFC 8414,
/// section 2): its grant no longer refreshes.
#[tokio::test]
async fn a_confidential_client_revokes_with_its_assertion() {
    // Invariants 21 and 22.
    let mut s = setup(Opts::default()).await;
    let v = verifier(1);
    let req = Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &v).scope("notes:read");
    let code = code_for(&s.h, &mut s.b, &req).await;
    let now =
        s.h.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
    let redeem = redeem_form(
        CONFIDENTIAL_ID,
        &code,
        Some(CONFIDENTIAL_REDIRECT),
        Some(&v),
        None,
    );
    let first = tokens(&post_token(&s.h.router, &with_assertion(redeem, "r1", now), &[]).await);
    assert!(whoami_with(&s.h, &first.access).await.is_ok());
    let form = with_assertion(
        revoke_form(CONFIDENTIAL_ID, &first.refresh, None),
        "r2",
        now,
    );
    revoked_answer(&post_revoke(&s.h.router, &form, &[]).await);
    assert_eq!(whoami_with(&s.h, &first.access).await, Err(401));
    let again = with_assertion(
        refresh_form(CONFIDENTIAL_ID, &first.refresh, None, None),
        "r3",
        now,
    );
    refused(
        &post_token(&s.h.router, &again, &[]).await,
        400,
        "invalid_grant",
    );
}

/// Another client's tokens are left as they were: `desktop` revoking
/// `web`'s refresh and access tokens gets the same 200, and `web`'s grant
/// still refreshes and its token still opens the resource.
#[tokio::test]
async fn revoke_changes_only_grants_of_the_authenticated_client() {
    // Invariant 22.
    let mut s = setup(Opts::default()).await;
    let web = web_grant(&mut s, 1).await;
    revoked_answer(&revoke(&s.h.router, DESKTOP, &web.refresh).await);
    revoked_answer(&revoke(&s.h.router, DESKTOP, &web.access).await);
    assert!(whoami_with(&s.h, &web.access).await.is_ok());
    tokens(&refresh(&s.h.router, WEB, &web.refresh).await);
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}

/// The header and claims set of a compact JWS, as JSON.
fn parts(token: &str) -> (Value, Value) {
    let mut it = token.split('.');
    let mut next = || serde_json::from_slice(&unb64(it.next().unwrap())).unwrap();
    (next(), next())
}

/// `header` and `claims` signed with the Ed25519 key of `seed`.
fn sign(header: &Value, claims: &Value, seed: &[u8; 32]) -> String {
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = ed25519_dalek::SigningKey::from_bytes(seed).sign(input.as_bytes());
    format!("{input}.{}", b64(&sig.to_bytes()))
}

/// `token` with the first byte of its signature flipped.
fn flipped(token: &str) -> String {
    let (input, sig) = token.rsplit_once('.').unwrap();
    let mut sig = unb64(sig);
    sig[0] ^= 1;
    format!("{input}.{}", b64(&sig))
}

/// The seed of the key `kid` in `keys`, read from its stored form.
async fn seed_of(keys: &MemorySigningKeyStore, kid: &str) -> [u8; 32] {
    let ring = keys.load().await.unwrap();
    let key = ring
        .keys()
        .iter()
        .find(|k| k.kid() == kid)
        .expect("the token's key is in the ring");
    let stored = serde_json::to_value(key).unwrap();
    unb64(stored["seed"].as_str().unwrap()).try_into().unwrap()
}

/// `claims`, or a header, with `name` set to `value`.
fn with(claims: &Value, name: &str, value: Value) -> Value {
    let mut c = claims.clone();
    c[name] = value;
    c
}

/// `/revoke` lists a `jti` only from a token that passes every check of
/// janiform's own: its signature under the published key, its issuer and
/// its expiry. A live token's `jti` carried by a token with a flipped
/// signature byte, signed by a key janiform never held (under the real
/// `kid`), naming another issuer, or expired, each answers 200 and lists
/// nothing: the live token still opens the resource. Otherwise a client
/// could sign its own token naming another's `jti` and have it refused.
/// The control: the same claims signed with janiform's key revoke it.
#[tokio::test]
async fn revoke_lists_no_jti_from_a_token_that_fails_a_check() {
    // Invariant 22; D12, D32.
    let keys = stored("EdDSA", None).await;
    let mut s = setup(Opts {
        keys: Some(keys.clone()),
        ..Opts::default()
    })
    .await;
    let live = web_grant(&mut s, 1).await;
    let (header, claims) = parts(&live.access);
    let seed = seed_of(&keys, header["kid"].as_str().unwrap()).await;
    let now =
        s.h.clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
    let cases = [
        ("a flipped signature byte", flipped(&live.access)),
        ("a foreign key", sign(&header, &claims, &[7; 32])),
        (
            "a foreign issuer",
            sign(
                &header,
                &with(&claims, "iss", json!("https://other.test/oauth")),
                &seed,
            ),
        ),
        (
            "an expired token",
            sign(&header, &with(&claims, "exp", json!(now - 1)), &seed),
        ),
    ];
    for (what, token) in &cases {
        revoked_answer(&revoke(&s.h.router, WEB, token).await);
        assert!(
            whoami_with(&s.h, &live.access).await.is_ok(),
            "{what}: the live token still opens the resource"
        );
        let entries =
            s.h.grants
                .revocations_since(None, s.h.clock.now())
                .await
                .unwrap()
                .entries;
        assert!(
            !entries
                .iter()
                .any(|e| matches!(e, Revocation::Token { .. })),
            "{what}: no token entry written: {entries:?}"
        );
    }
    let resigned = sign(&header, &claims, &seed);
    revoked_answer(&revoke(&s.h.router, WEB, &resigned).await);
    assert_eq!(
        whoami_with(&s.h, &live.access).await,
        Err(401),
        "control: janiform's own signature over the same claims revokes"
    );
}

/// RFC 9864 names `Ed25519` what RFC 8037 named `EdDSA`. An own token whose
/// header says `Ed25519` opens the resource, and `/revoke` recognizes it as
/// its client's: revoked, it is refused from the next request on.
#[tokio::test]
async fn an_own_token_that_names_ed25519_is_accepted_and_can_be_revoked() {
    // Invariants 21 and 22.
    let keys = stored("EdDSA", None).await;
    let mut s = setup(Opts {
        keys: Some(keys.clone()),
        ..Opts::default()
    })
    .await;
    let live = web_grant(&mut s, 1).await;
    let (header, claims) = parts(&live.access);
    assert_eq!(header["alg"], "EdDSA", "what janiform writes");
    let seed = seed_of(&keys, header["kid"].as_str().unwrap()).await;
    let token = sign(&with(&header, "alg", json!("Ed25519")), &claims, &seed);
    assert!(whoami_with(&s.h, &token).await.is_ok());
    revoked_answer(&revoke(&s.h.router, WEB, &token).await);
    assert_eq!(whoami_with(&s.h, &token).await, Err(401));
}

/// A signature algorithm by the `alg` janiform writes for it.
const ALGS: [&str; 4] = ["EdDSA", "ML-DSA-65", "ML-DSA-87", "RS256"];

/// A key of `alg` as a store holds it, in `state`: the one `seed` makes, or
/// for RS256 the fixed key of that number.
fn stored_key(alg: &str, seed: u8, state: Value) -> Value {
    let t = json!({ "secs_since_epoch": 1_700_000_000u64, "nanos_since_epoch": 0 });
    let mut key = json!({ "created_at": t, "state": state });
    match alg {
        "EdDSA" => key["seed"] = json!(b64(&[seed; 32])),
        "RS256" => {
            key["alg"] = json!(alg);
            key["rsa_pkcs8"] = json!(b64(common::rs256::pkcs8(seed.into())));
        }
        _ => {
            key["alg"] = json!(alg);
            key["ml_dsa_seed"] = json!(b64(&[seed; 32]));
        }
    }
    key
}

/// A store whose ring holds a Current key of `current`, new enough that no
/// rotation is due, and a Next key of `next` when given.
async fn stored(current: &str, next: Option<&str>) -> Arc<MemorySigningKeyStore> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let since = json!({ "secs_since_epoch": now, "nanos_since_epoch": 0 });
    let mut held = vec![stored_key(
        current,
        1,
        json!({ "state": "current", "since": since }),
    )];
    held.extend(next.map(|alg| stored_key(alg, 2, json!({ "state": "next" }))));
    let ring = serde_json::from_value(json!({ "generation": 1, "keys": held })).unwrap();
    let keys = Arc::new(MemorySigningKeyStore::default());
    keys.replace(0, ring).await.unwrap();
    keys
}

/// The `alg` of `token`'s header.
fn alg_of(token: &str) -> String {
    parts(token).0["alg"].as_str().unwrap().to_string()
}

/// `/revoke` answers 200 for a token it does not recognize too (RFC 7009,
/// section 2.2), so each algorithm's token is shown accepted before the
/// call and refused after it, and its grant's next token accepted.
#[tokio::test]
async fn an_access_token_of_each_algorithm_is_refused_once_revoked() {
    // Invariants 21 and 22; ADR-0027 D119.
    for alg in ALGS {
        let mut s = setup(Opts {
            keys: Some(stored(alg, None).await),
            ..Opts::default()
        })
        .await;
        let live = web_grant(&mut s, 1).await;
        assert_eq!(alg_of(&live.access), alg);
        assert!(whoami_with(&s.h, &live.access).await.is_ok(), "{alg}");
        revoked_answer(&revoke(&s.h.router, WEB, &live.access).await);
        assert_eq!(whoami_with(&s.h, &live.access).await, Err(401), "{alg}");
        let next = tokens(&refresh(&s.h.router, WEB, &live.refresh).await);
        assert!(whoami_with(&s.h, &next.access).await.is_ok(), "{alg}");
    }
}

/// A rotation from a key of one algorithm to one of another, each way, and
/// from one RSA key to the next: a
/// token the now Retired key signed is accepted until `/revoke` is given
/// it, and refused from then on, while the new key's token is accepted.
#[tokio::test]
async fn a_live_token_of_a_retired_key_is_revoked_across_a_rollover() {
    // Invariants 21 and 22; ADR-0027 D119.
    for (from, to) in [
        ("EdDSA", "ML-DSA-65"),
        ("ML-DSA-65", "EdDSA"),
        ("EdDSA", "ML-DSA-87"),
        ("ML-DSA-87", "EdDSA"),
        ("ML-DSA-65", "ML-DSA-87"),
        ("RS256", "EdDSA"),
        ("EdDSA", "RS256"),
        ("RS256", "ML-DSA-65"),
        ("ML-DSA-65", "RS256"),
        ("RS256", "RS256"),
    ] {
        let keys = stored(from, Some(to)).await;
        let mut s = setup(Opts {
            keys: Some(keys.clone()),
            ..Opts::default()
        })
        .await;
        let what = format!("{from} to {to}");
        let old = web_grant(&mut s, 1).await;
        assert_eq!(alg_of(&old.access), from, "{what}");
        let _ =
            s.h.jf
                .rotate_signing_key(&Actor::Host("key-rotation-job"), false)
                .await
                .unwrap();
        let new = web_grant(&mut s, 2).await;
        assert_eq!(alg_of(&new.access), to, "{what}");
        let retired = parts(&old.access).0["kid"].clone();
        assert!(
            keys.load()
                .await
                .unwrap()
                .keys()
                .iter()
                .any(|k| *k.kid() == retired && matches!(k.state(), KeyState::Retired { .. })),
            "{what}: the old token's key is Retired"
        );
        assert!(whoami_with(&s.h, &old.access).await.is_ok(), "{what}");
        revoked_answer(&revoke(&s.h.router, WEB, &old.access).await);
        assert_eq!(whoami_with(&s.h, &old.access).await, Err(401), "{what}");
        assert!(whoami_with(&s.h, &new.access).await.is_ok(), "{what}");
    }
}

/// A confidential client that does not authenticate gets `invalid_client`
/// (design page, "Revocation"), and nothing is revoked; an unknown
/// client id is `invalid_client` too.
#[tokio::test]
async fn an_unauthenticated_client_gets_invalid_client_and_revokes_nothing() {
    // Invariant 22.
    let mut s = setup(Opts::default()).await;
    let web = web_grant(&mut s, 1).await;
    for client in [CONFIDENTIAL_ID, "nobody"] {
        let a = revoke(&s.h.router, client, &web.refresh).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{client}: {}", a.text());
        assert_eq!(a.error().as_deref(), Some("invalid_client"));
        assert_eq!(a.header("cache-control"), Some("no-store"));
        // It sent no `Authorization` header, so there is no scheme to name.
        assert_eq!(a.header("www-authenticate"), None);
    }
    // A public client that does send one is told its scheme (RFC 6749,
    // section 5.2).
    let form = revoke_form(WEB, &web.refresh, None);
    for (sent, challenge) in [
        ("Basic d2ViOg==", r#"Basic realm="janiform""#),
        ("Digest username=\"web\"", r#"Digest realm="janiform""#),
    ] {
        let a = post_revoke(&s.h.router, &form, &[("authorization", sent)]).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{sent}: {}", a.text());
        assert_eq!(a.error().as_deref(), Some("invalid_client"), "{sent}");
        assert_eq!(a.header("www-authenticate"), Some(challenge), "{sent}");
    }
    tokens(&refresh(&s.h.router, WEB, &web.refresh).await);
}

// ----- Audit `Reject` (invariant 28) -----

/// The `Revoke` record follows the revocation, as logout's does: a
/// rejected write answers the host's status, and the grant is revoked all
/// the same (design page, "Audit").
#[tokio::test]
async fn a_rejected_revocation_has_still_revoked() {
    // Invariant 28.
    let sink = Sink::failing_at(&[AuditPoint::Revoke]);
    let mut s = setup(Opts {
        audit: required(
            &sink,
            &Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE)),
        ),
        ..Opts::default()
    })
    .await;
    let first = web_grant(&mut s, 1).await;
    let a = revoke(&s.h.router, WEB, &first.refresh).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.text());
    assert!(
        sink.summary()
            .iter()
            .any(|(p, o, _)| *p == AuditPoint::Revoke && *o == AuditOutcome::Ok),
        "{:?}",
        sink.summary()
    );
    refused(
        &refresh(&s.h.router, WEB, &first.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(whoami_with(&s.h, &first.access).await, Err(401));
}

/// A refresh whose record is rejected returns no token, and, since the
/// write comes before `rotate_refresh`, spends nothing: the same token
/// refreshes once the sink is let through (invariant 44's write order).
#[tokio::test]
async fn a_rejected_refresh_returns_no_token_and_leaves_the_grant_as_it_was() {
    // Invariants 28 and 44.
    let sink = Sink::failing_at(&[AuditPoint::Token]);
    // The redemption's write proceeds, the first refresh's is rejected,
    // and every later one proceeds.
    let decide = Decide::in_order(&[
        OnFail::Proceed,
        OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE),
        OnFail::Proceed,
    ]);
    let mut s = setup(Opts {
        audit: required(&sink, &decide),
        ..Opts::default()
    })
    .await;
    let first = web_grant(&mut s, 1).await;
    let a = refresh(&s.h.router, WEB, &first.refresh).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.text());
    assert!(!a.text().contains("access_token"), "{}", a.text());
    assert_eq!(decide.asked(), [AuditPoint::Token, AuditPoint::Token]);
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    assert!(whoami_with(&s.h, &second.access).await.is_ok());
}
