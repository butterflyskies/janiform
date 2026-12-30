//! The authorization server's routes as `compose` mounts them (#25
//! increment 2): the token endpoint's request shape, the metadata document
//! (RFC 8414) and the key set, the cross-origin answers of D20 on those
//! routes, their blindness to cookies (design invariant 27), client
//! registration (ADR-0016), and the routing cases of D19a and D19b.
//!
//! These are example tests (ADR-0003, tier 2): what each pins is
//! configuration, transport or routing, not a tier-1 invariant. The
//! client-authentication, audience and scope invariants are in
//! `tests/token_model.rs`.
//!
//! Invariant 27 is held here by a property test.
//!
//! Mutants this file is to fail under (ADR-0003), with the invariant each
//! breaks and, in brackets, its name in `scripts/mutants-token.sh`. That
//! script is the one list: it applies each as a one-line edit, runs the
//! test targets that are to kill it, and reverts it. Run `sh
//! scripts/mutants-token.sh` from the repository root (`DRY=1` shows each
//! edit without running cargo):
//! - 27 (`27-cookie`, `27-cookie-token`): retired at this commit as
//!   equivalent, since D45's route table strips cookies on cookie-free
//!   routes; invariant 27 is held by `27-token-cookie` in
//!   `scripts/mutants-authorize.sh` (`tests/token_code.rs`);
//! - D19a, an issuer path over the app's own (`d19a-shadow`): `if url.origin() == issuer.origin() && reserves(path, url.path())` became `if false && url.origin() == …` in `src/lib.rs`;
//! - the key set on a failing store (`jwks-failing`): in `jwks` in `src/token.rs`, `cors(StatusCode::INTERNAL_SERVER_ERROR.into_response())` became `cors(json(StatusCode::OK, &serde_json::json!({ "keys": [] })))`;
//! - `expires_in` from another lifetime (`expires-in`): in `token` in `src/token.rs`, `issued.expires_in` became `MAX_ASSERTION_LIFETIME.as_secs()`;
//! - `expires_in` the whole lifetime, however long the signing took (`expires-in-full`): the same became `e.server.config.access_token_ttl().as_secs()`;
//! - a token that expired while the ring was read (`expires-in-spent`): in `issue` in `src/issuer.rs`, `.ok_or(IssueError::Expired)?` became `.unwrap_or(1)`;
//! - D12a, `iat` read as the ring is, not when the record's `live_until` was (`iat-late`): in `issue` in `src/issuer.rs`, `let iat = from` became `let iat = now`;
//! - registration, a key with no `kid` beside another (`keys-kidless`): in `parse_keys` in `src/clients.rs`, `if keys.len() > 1 && keys.iter().any(|k| k.kid.is_none()) {` became `if false {`;
//! - registration, a small-order key (`keys-weak`): in `parse_keys`, `.filter(|k| !k.is_weak())` became `.filter(|_| true)`;
//! - 23, one key by `kid` (`23-key-choice`): in `authenticate` in `src/token.rs`, `(Some(k), None) => k,` became `(Some(k), _) => k,`, so an assertion with no `kid` takes a client's first key;
//! - the `jti` cap, one byte over (`jti-cap-over`): in `authenticate`, `if jti.len() > crate::MAX_JTI_BYTES {` became `if jti.len() > crate::MAX_JTI_BYTES + 1 {`, so a 257-byte `jti` reaches the store;
//! - the `jti` cap, at the cap (`jti-cap-at`): the same `>` became `>=`, so a 256-byte `jti` is refused.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::routing::{any, get, post};
use axum::Router;
use http::{header, HeaderValue, Request, StatusCode};
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, AuthorizationServerConfig, Client, ClientError, Clients,
    Clock, Config, ConfigError, GrantStore, IssuerId, Janiform, ManualClock, MemoryGrantStore,
    MemorySessionStore, MemorySigningKeyStore, OnFail, ProviderConfig, Revocation, SubjectId,
    DEFAULT_ACCESS_TOKEN_TTL, DEFAULT_JWKS_REFETCH_INTERVAL, DEFAULT_KEY_PUBLISH_LEAD,
    MAX_JTI_BYTES,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use serde_json::json;

use common::audit::{Decide, Sink};
use common::token::{
    assertion, call, claims, encode, form, header, host, jwks, known, members_once, parts,
    post_token, router_on, router_on_clock, router_with_clients, router_with_lead, router_with_ttl,
    router_with_ttl_on, scopes, send, session_cookie, sign, t0, ClientKey, CountingGrantStore,
    CountingKeyStore, FailingKeyStore, SlowGrantStore, SlowKeyStore, ASSERTION_TYPE, FILES, ISSUER,
    JWKS_PATH, MAX_ASSERTION_LIFETIME, MCP, METADATA_PATH, REDIRECT, T0, TOKEN_PATH, TTL, UPSTREAM,
};

// ----- End to end -----

/// A token from `/token` opens the MCP resource through janiform's own
/// layer, as the client: the round trip of ADR-0013 through the endpoint.
#[tokio::test]
async fn a_token_from_the_endpoint_opens_the_resource_as_the_client() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let got = post_token(
        &h.router,
        &form(&assertion(&k[0], "e2e", T0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    let token = got.json()["access_token"].as_str().unwrap().to_string();
    let who = send(
        &h.router,
        Request::get("/mcp/whoami")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(who.status, StatusCode::OK);
    assert_eq!(who.text(), format!("indexer\n{ISSUER}"));
    // Control: with no token the resource refuses.
    assert_eq!(
        call(&h.router, "GET", "/mcp/whoami").await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ----- The request's shape -----

/// A body that is not a form, a parameter given twice, and two assertions
/// are `invalid_request` (RFC 6749, section 3.2); a correct request beside
/// them is answered with a token.
#[tokio::test]
async fn a_malformed_request_is_invalid_request() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let json_body = send(
        &h.router,
        Request::post(TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"grant_type":"client_credentials"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(json_body.status, StatusCode::BAD_REQUEST);
    assert_eq!(json_body.json(), json!({ "error": "invalid_request" }));
    let mut twice = form(&assertion(&k[0], "twice-1", T0), MCP, None);
    twice.push(("client_assertion".into(), assertion(&k[0], "twice-2", T0)));
    let got = post_token(&h.router, &twice, &[]).await;
    assert_eq!(got.status, StatusCode::BAD_REQUEST);
    assert_eq!(got.json(), json!({ "error": "invalid_request" }));
    let mut scope_twice = form(&assertion(&k[0], "twice-3", T0), MCP, Some("notes:read"));
    scope_twice.push(("scope".into(), "notes:write".into()));
    assert_eq!(
        post_token(&h.router, &scope_twice, &[])
            .await
            .error()
            .as_deref(),
        Some("invalid_request")
    );
    // Control.
    let ok = post_token(
        &h.router,
        &form(&assertion(&k[0], "control", T0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
}

/// A request with no `scope` is granted the declared default's names that
/// the client is allowed, directly or through an implication (D9), and no
/// other: the default is `notes:read calendar:read`; `indexer`, allowed
/// `notes:read` and `notes:write`, gets `notes:read`, and `reporter`,
/// allowed `admin` (which implies `notes:read`) and `calendar:read`, gets
/// both.
#[tokio::test]
async fn no_scope_grants_only_the_default_names_the_client_is_allowed() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    for (client, jti, want) in [
        (&k[0], "default-1", "notes:read"),
        (&k[1], "default-2", "notes:read calendar:read"),
    ] {
        let got = post_token(
            &h.router,
            &form(&assertion(client, jti, T0), MCP, None),
            &[],
        )
        .await;
        assert_eq!(got.status, StatusCode::OK, "{}: {}", client.id, got.text());
        assert_eq!(got.json()["scope"], json!(want), "{}", client.id);
    }
}

/// A parameter sent with no value is treated as omitted (RFC 6749, section
/// 3.2): an empty `scope` gets the default, and an empty `client_secret`
/// is not a second method.
#[tokio::test]
async fn an_empty_parameter_is_treated_as_omitted() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let mut f = form(&assertion(&k[0], "empty-1", T0), MCP, Some(""));
    f.push(("client_secret".into(), String::new()));
    let got = post_token(&h.router, &f, &[]).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    assert_eq!(got.json()["scope"], json!("notes:read"));
}

/// Unrecognised parameters are ignored (RFC 6749, section 3.2).
#[tokio::test]
async fn an_unrecognised_parameter_is_ignored() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let mut f = form(&assertion(&k[0], "extra", T0), MCP, None);
    f.push(("audience".into(), "https://elsewhere.test".into()));
    assert_eq!(post_token(&h.router, &f, &[]).await.status, StatusCode::OK);
}

/// An `Authorization` header is another authentication method beside the
/// assertion: `invalid_client`, 401, with a `WWW-Authenticate` naming the
/// scheme the client used (RFC 6749, sections 2.3 and 5.2).
#[tokio::test]
async fn an_authorization_header_is_refused_with_its_scheme() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let f = form(&assertion(&k[0], "basic", T0), MCP, None);
    let got = post_token(&h.router, &f, &[("authorization", "Basic aW5kZXhlcjpz")]).await;
    assert_eq!(got.status, StatusCode::UNAUTHORIZED);
    assert_eq!(got.json(), json!({ "error": "invalid_client" }));
    assert_eq!(
        got.header("www-authenticate"),
        Some(r#"Basic realm="janiform""#)
    );
    // The refused request did not use the assertion's `jti`.
    let again = post_token(&h.router, &f, &[]).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
}

/// The answer to an otherwise correct request that carries `Authorization:
/// sent`, which must be `invalid_client`, 401. `sent` is bytes, since a
/// header may hold some that are not ASCII.
async fn refusal_of(sent: &[u8]) -> common::token::Answer {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let f = form(&assertion(&k[0], "scheme", T0), MCP, None);
    let got = send(
        &h.router,
        Request::post(TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::AUTHORIZATION,
                HeaderValue::from_bytes(sent).unwrap(),
            )
            .body(Body::from(encode(&f)))
            .unwrap(),
    )
    .await;
    let sent = String::from_utf8_lossy(sent);
    assert_eq!(got.status, StatusCode::UNAUTHORIZED, "{sent:?}");
    assert_eq!(got.json(), json!({ "error": "invalid_client" }), "{sent:?}");
    got
}

/// The `WWW-Authenticate` value of [`refusal_of`] `sent`.
async fn challenge_to(sent: &[u8]) -> Option<HeaderValue> {
    let got = refusal_of(sent).await;
    got.headers.get(header::WWW_AUTHENTICATE).cloned()
}

/// A scheme of the IANA registry is answered with a challenge that names it
/// (RFC 6749, section 5.2), in the registry's spelling whatever case the
/// client used, with janiform's realm. What follows the scheme does not
/// matter, not even that it is there or is ASCII.
#[tokio::test]
async fn the_challenge_names_the_registered_scheme_the_client_used() {
    for scheme in [
        "Basic",
        "Bearer",
        "Concealed",
        "Digest",
        "DPoP",
        "GNAP",
        "HOBA",
        "Mutual",
        "Negotiate",
        "OAuth",
        "PrivateToken",
        "SCRAM-SHA-1",
        "SCRAM-SHA-256",
        "vapid",
    ] {
        let challenge = format!("{scheme} realm=\"janiform\"");
        let upper = [scheme.to_ascii_uppercase().as_bytes(), b" x\xe9"].concat();
        for sent in [&upper[..], scheme.as_bytes()] {
            assert_eq!(
                challenge_to(sent).await.as_ref().map(HeaderValue::as_bytes),
                Some(challenge.as_bytes()),
                "{:?}",
                String::from_utf8_lossy(sent)
            );
        }
    }
}

/// An `Authorization` header that starts with no scheme of the registry is
/// refused like any other, with no challenge.
#[tokio::test]
async fn an_authorization_header_with_no_registered_scheme_gets_no_challenge() {
    for sent in [
        &b""[..],
        b" Basic x",
        b"Dig\"est x",
        b"Basic,Digest x",
        b"Digest\tx",
        b"Dig\xe9st x",
        "Dig\u{e9}st x".as_bytes(),
        b"Custom x",
        b"Basi x",
        b"Basicx x",
    ] {
        assert_eq!(
            challenge_to(sent).await,
            None,
            "{:?}",
            String::from_utf8_lossy(sent)
        );
    }
}

/// No part of a token in the `Authorization` header is in the answer, in a
/// header or the body: neither one sent after its scheme, nor one sent with
/// the scheme forgotten, which stands where a scheme would.
#[tokio::test]
async fn no_part_of_a_token_in_the_authorization_header_is_answered() {
    const JWT: &str = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl";
    for (sent, challenge) in [
        (JWT.to_string(), None),
        (format!("{JWT} "), None),
        (format!("{JWT} foo"), None),
        (format!("Bearer {JWT}"), Some(r#"Bearer realm="janiform""#)),
    ] {
        let got = refusal_of(sent.as_bytes()).await;
        assert_eq!(got.header("www-authenticate"), challenge, "{sent:?}");
        for part in JWT.split('.') {
            for (name, value) in &got.headers {
                let value = String::from_utf8_lossy(value.as_bytes());
                assert!(!value.contains(part), "{sent:?}: {name}: {value}");
            }
            assert!(!got.text().contains(part), "{sent:?}: {}", got.text());
        }
    }
}

/// The success response: RFC 6749 section 5.1 JSON, no-store, and the
/// legacy `Pragma: no-cache` the same section requires.
#[tokio::test]
async fn the_success_response_is_rfc_6749_json_and_no_store() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let got = post_token(
        &h.router,
        &form(
            &assertion(&k[1], "shape", T0),
            FILES,
            Some("admin calendar:read admin"),
        ),
        &[],
    )
    .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    assert_eq!(got.header("cache-control"), Some("no-store"));
    assert_eq!(got.header("pragma"), Some("no-cache"));
    assert!(got
        .header("content-type")
        .is_some_and(|c| c.starts_with("application/json")));
    let body = got.json();
    let mut members: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["access_token", "expires_in", "scope", "token_type"]
    );
    // A name asked for twice is granted once.
    assert_eq!(body["scope"], json!("admin calendar:read"));
}

/// A success response names each member once on the wire (RFC 6749, section
/// 3.2). The check reads the bytes of the body, and refuses one written
/// here with a name given twice, also when one copy is spelled with an
/// escape.
#[tokio::test]
async fn a_success_response_names_each_member_once_on_the_wire() {
    for twice in [
        r#"{"scope":"a","token_type":"Bearer","scope":"a"}"#,
        r#"{"scope":"a","token_type":"Bearer","sc\u006fpe":"b"}"#,
    ] {
        assert_eq!(
            members_once(twice.as_bytes()),
            Err("scope".to_string()),
            "{twice}"
        );
    }
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let got = post_token(
        &h.router,
        &form(&assertion(&k[0], "once", T0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    assert_eq!(
        members_once(&got.body).unwrap(),
        ["access_token", "expires_in", "scope", "token_type"]
    );
}

/// `expires_in` and the token's `exp` are the configured access token
/// lifetime: a host whose lifetime, 120 s, is none of the other hosts'
/// [`TTL`], the assertion maximum and the default, all 300 s, answers
/// `expires_in` 120, and its token's `iat` is the host clock and its `exp`
/// 120 s later.
#[tokio::test]
async fn expires_in_and_exp_are_the_configured_lifetime() {
    const SHORT: u64 = 120;
    for other in [
        TTL,
        MAX_ASSERTION_LIFETIME,
        DEFAULT_ACCESS_TOKEN_TTL.as_secs(),
    ] {
        assert_ne!(SHORT, other, "the lifetime must tell its source");
    }
    let k = known();
    let router = router_with_ttl(&k, SHORT).await;
    let got = post_token(&router, &form(&assertion(&k[0], "ttl", T0), MCP, None), &[]).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    let body = got.json();
    assert_eq!(body["expires_in"], json!(SHORT));
    let (_, token_claims) = parts(body["access_token"].as_str().unwrap());
    assert_eq!(token_claims["iat"], json!(T0));
    assert_eq!(token_claims["exp"], json!(T0 + SHORT));
}

/// `expires_in` is what is left of the token once it is signed (#234;
/// RFC 6749, section 5.1), in whole seconds rounded down and at least 1,
/// and a token that expired while the ring was read is never answered: the
/// request gets a 500.
#[tokio::test]
async fn expires_in_is_what_is_left_when_the_answer_is_made() {
    let ms = Duration::from_millis;
    // The lifetime, how far past T0 the clock starts, how long the load
    // takes, and the `expires_in` answered.
    for (ttl, start, takes, want) in [
        (120, ms(0), ms(15_000), Some(105)),
        (120, ms(900), ms(0), Some(119)),
        (120, ms(0), ms(500), Some(119)),
        // The last part of a second is answered as 1, not 0.
        (10, ms(0), ms(9_500), Some(1)),
        // Expired at its `exp`, and after it.
        (10, ms(0), ms(10_000), None),
        (10, ms(0), ms(15_000), None),
        (1, ms(950), ms(100), None),
    ] {
        let k = known();
        let clock = Arc::new(ManualClock::new(t0() + start));
        let keys = Arc::new(SlowKeyStore::new(clock.clone()));
        let grants = Arc::new(MemoryGrantStore::default());
        let router = router_with_ttl_on(&k, ttl, keys.clone(), grants, clock).await;
        let case = format!("{ttl} s, from {start:?}, a load of {takes:?}");
        *keys.takes.lock().unwrap() = Some(takes);
        let got = post_token(
            &router,
            &form(&assertion(&k[0], "left", T0), MCP, None),
            &[],
        )
        .await;
        assert_eq!(*keys.takes.lock().unwrap(), None, "{case}: one load");
        let Some(left) = want else {
            assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR, "{case}");
            continue;
        };
        assert_eq!(got.status, StatusCode::OK, "{case}: {}", got.text());
        let body = got.json();
        let (_, claims) = parts(body["access_token"].as_str().unwrap());
        assert_eq!(claims["iat"], json!(T0), "{case}");
        assert_eq!(claims["exp"], json!(T0 + ttl), "{case}");
        assert_eq!(body["expires_in"], json!(left), "{case}");
    }
}

/// However long an issuance takes, its token's `exp` + 60 s is within the
/// `live_until` its subject's record was given (D12a, #245), so a revocation
/// while the token lives writes an entry that outlasts it. Each case delays
/// one step after that record's time was read: the grant store's (Syne), or
/// the ring's load, within the 30 s signing budget and over it, where the
/// ring is read again (Ari).
#[tokio::test]
async fn a_slow_issuance_never_outlives_what_its_record_covers() {
    let s = Duration::from_secs;
    for (grant, ring) in [
        (s(0), s(0)),
        (s(5), s(0)),
        (s(70), s(0)),
        (s(0), s(15)),
        (s(0), s(31)),
        (s(31), s(31)),
    ] {
        let case = format!("grant step {grant:?}, ring load {ring:?}");
        let k = known();
        let clock = Arc::new(ManualClock::new(t0()));
        let keys = Arc::new(SlowKeyStore::new(clock.clone()));
        let grants = Arc::new(MemoryGrantStore::default());
        let slow = Arc::new(SlowGrantStore::new(grants.clone(), clock.clone(), grant));
        let router = router_with_ttl_on(&k, TTL, keys.clone(), slow, clock.clone()).await;
        *keys.takes.lock().unwrap() = Some(ring);
        let got = post_token(
            &router,
            &form(&assertion(&k[0], "slow", T0), MCP, None),
            &[],
        )
        .await;
        assert_eq!(got.status, StatusCode::OK, "{case}: {}", got.text());
        let body = got.json();
        let (_, claims) = parts(body["access_token"].as_str().unwrap());
        let exp = claims["exp"].as_u64().unwrap();
        assert_eq!(exp, T0 + TTL, "{case}");
        assert_eq!(
            body["expires_in"],
            json!(TTL - (grant + ring).as_secs()),
            "{case}"
        );
        let revoked = grants
            .revoke_subject(
                &IssuerId::new(ISSUER),
                &SubjectId::new(claims["sub"].as_str().unwrap()),
                clock.now(),
            )
            .await
            .unwrap();
        let [Revocation::Subject { until, .. }] = revoked.entries[..] else {
            panic!("{case}: {:?}", revoked.entries);
        };
        assert!(t0() + s(TTL + 60) <= until, "{case}: {until:?}");
    }
}

/// An optional assertion member given as `null` is present, not absent: an
/// otherwise correct, signed and fresh assertion whose `nbf` (RFC 7519,
/// section 4.1.5: a NumericDate), `kid` (RFC 7515, section 4.1.4: a
/// string) or `typ` is `null` is `invalid_client`. The same assertion with
/// the member absent gets a token, under the same `jti`, which the refusal
/// did not use.
#[tokio::test]
async fn a_null_optional_member_is_refused_and_an_absent_one_accepted() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    // `indexer` has one key, so an assertion with no `kid` names it.
    let c = &k[0];
    for (i, (in_header, name)) in [(false, "nbf"), (true, "kid"), (true, "typ")]
        .into_iter()
        .enumerate()
    {
        let jti = format!("null-{i}");
        let mut hd = common::token::header(&c.key);
        let mut cl = claims(c.id, &jti, T0);
        let part = if in_header { &mut hd } else { &mut cl };
        part[name] = serde_json::Value::Null;
        let got = post_token(&h.router, &form(&sign(&hd, &cl, &c.key), MCP, None), &[]).await;
        assert_eq!(got.status, StatusCode::UNAUTHORIZED, "{name} null");
        assert_eq!(
            got.error().as_deref(),
            Some("invalid_client"),
            "{name} null"
        );
        let part = if in_header { &mut hd } else { &mut cl };
        part.as_object_mut().unwrap().remove(name);
        let got = post_token(&h.router, &form(&sign(&hd, &cl, &c.key), MCP, None), &[]).await;
        assert_eq!(got.status, StatusCode::OK, "{name} absent: {}", got.text());
    }
}

/// A `jti` of up to 256 bytes reaches the grant store and gets a token; one
/// a byte longer, in an assertion otherwise correct and signed, is
/// `invalid_client`, audited as a refusal of client authentication with no
/// client named, and the store is never asked about it, so a backend
/// whose keys hold 256 bytes never sees a longer one. The cap counts UTF-8
/// bytes, not characters: 129 two-byte characters are 258 bytes, refused.
#[tokio::test]
async fn a_jti_over_256_bytes_is_refused_before_the_store_is_asked() {
    assert_eq!(MAX_JTI_BYTES, 256, "the cap the contract documents");
    let k = known();
    let c = &k[0];
    let sink = Sink::acking();
    let store = Arc::new(CountingGrantStore::default());
    let router = router_on(
        &k,
        AuditMode::Required {
            sink: sink.clone(),
            on_fail: Decide::new(OnFail::Proceed),
        },
        Arc::new(MemorySigningKeyStore::default()),
        store.clone(),
    )
    .await;
    let at_cap = ["a".repeat(256), "é".repeat(128)];
    let over = ["a".repeat(257), "é".repeat(129)];
    for jti in &at_cap {
        let got = post_token(&router, &form(&assertion(c, jti, T0), MCP, None), &[]).await;
        assert_eq!(
            got.status,
            StatusCode::OK,
            "{} bytes: {}",
            jti.len(),
            got.text()
        );
    }
    for jti in &over {
        let got = post_token(&router, &form(&assertion(c, jti, T0), MCP, None), &[]).await;
        assert_eq!(got.status, StatusCode::UNAUTHORIZED, "{} bytes", jti.len());
        assert_eq!(got.json(), json!({ "error": "invalid_client" }));
    }
    assert_eq!(
        store.asked(),
        at_cap,
        "only the jti within the cap were asked"
    );
    let records = sink.records();
    let refusals: Vec<_> = records
        .iter()
        .filter(|r| r.outcome == AuditOutcome::Rejected)
        .collect();
    assert_eq!(refusals.len(), over.len(), "{records:?}");
    for r in refusals {
        assert_eq!(r.point, AuditPoint::Token);
        assert_eq!(r.reason, Some("invalid_client"));
        assert_eq!(r.client_id, None, "no client was authenticated");
    }
}

// ----- Methods, CORS and cookies (D19a, D20; invariants 26, 27, 29) -----

/// A wrong method on an endpoint is janiform's 405, of which only the
/// status is held: it is axum's default answer, with no CORS or cache
/// header. A preflight is answered for any origin, without credentials.
#[tokio::test]
async fn methods_and_preflights_on_the_endpoints() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    assert_eq!(
        call(&h.router, "GET", TOKEN_PATH).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        call(&h.router, "PUT", TOKEN_PATH).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        call(&h.router, "POST", JWKS_PATH).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        call(&h.router, "POST", METADATA_PATH).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    for path in [TOKEN_PATH, JWKS_PATH, METADATA_PATH] {
        let pre = send(
            &h.router,
            Request::options(path)
                .header("origin", "https://client.example")
                .header("access-control-request-method", "POST")
                .header(
                    "access-control-request-headers",
                    "authorization, content-type",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(pre.status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(
            pre.header("access-control-allow-origin"),
            Some("*"),
            "{path}"
        );
        let headers = pre
            .header("access-control-allow-headers")
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            headers.contains("authorization") && headers.contains("content-type"),
            "{path}"
        );
        assert!(
            pre.header("access-control-allow-methods").is_some(),
            "{path}"
        );
        assert_eq!(
            pre.header("access-control-allow-credentials"),
            None,
            "{path}"
        );
    }
}

/// The handlers' answers sampled here, a token, two refusals, and the key
/// set and the metadata, carry `Access-Control-Allow-Origin: *` and never
/// `Access-Control-Allow-Credentials`; the token endpoint's carry
/// `Cache-Control: no-store` and `Pragma: no-cache`. Answers no handler
/// gives, such as the 405 above, are not covered here.
#[tokio::test]
async fn the_handlers_answers_carry_cors_and_the_token_endpoints_no_store() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let answers = vec![
        post_token(
            &h.router,
            &form(&assertion(&k[0], "c1", T0), MCP, None),
            &[],
        )
        .await,
        post_token(&h.router, &form("not-a-jwt", MCP, None), &[]).await,
        post_token(&h.router, &[("grant_type".into(), "password".into())], &[]).await,
    ];
    for a in &answers {
        assert_eq!(a.header("access-control-allow-origin"), Some("*"));
        assert_eq!(a.header("access-control-allow-credentials"), None);
        assert_eq!(a.header("cache-control"), Some("no-store"));
        assert_eq!(a.header("pragma"), Some("no-cache"));
    }
    for path in [JWKS_PATH, METADATA_PATH] {
        let a = call(&h.router, "GET", path).await;
        assert_eq!(a.status, StatusCode::OK, "{path}");
        assert_eq!(a.header("access-control-allow-origin"), Some("*"), "{path}");
        assert_eq!(a.header("access-control-allow-credentials"), None, "{path}");
    }
}

/// One case of invariant 27: the request of client `client` for resource
/// `target` with `scope`, sent with no cookie, with a live session's
/// cookie, and with a stranger cookie, gets the same answer each time: the
/// same status and body, and when a token is issued, the same token header
/// and claims but for the token's own `jti`, which is random per issuance.
/// The assertion changes `jti` per send, so each is fresh. The key set and
/// the metadata answer alike with and without the live cookie. Returns the
/// status, for the fixed case's control.
async fn sends_alike(
    client: usize,
    target: usize,
    scope: Option<&'static str>,
) -> Result<StatusCode, TestCaseError> {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let live = session_cookie(&h.sessions, "someone").await;
    let resource = [MCP, FILES, "https://app.test/elsewhere"][target];
    let mut seen = Vec::new();
    for (i, cookie) in [None, Some(live.as_str()), Some("__Host-other=1")]
        .into_iter()
        .enumerate()
    {
        let f = form(
            &assertion(&k[client], &format!("cookie-{i}"), T0),
            resource,
            scope,
        );
        let extra: Vec<(&str, &str)> = cookie.map(|c| vec![("cookie", c)]).unwrap_or_default();
        let a = post_token(&h.router, &f, &extra).await;
        // Control: janiform answered, not the app, so the comparison below
        // is between janiform's answers.
        prop_assert_eq!(a.header("cache-control"), Some("no-store"));
        let mut body = a.json();
        if let Some(token) = body["access_token"].as_str().map(str::to_string) {
            let (token_header, mut token_claims) = parts(&token);
            let jti = token_claims
                .as_object_mut()
                .and_then(|claims| claims.remove("jti"));
            prop_assert!(jti.is_some(), "the token has a jti: {}", token_claims);
            body["access_token"] = json!({ "header": token_header, "claims": token_claims });
        }
        seen.push((a.status, body));
    }
    prop_assert!(seen.windows(2).all(|w| w[0] == w[1]), "{:?}", seen);
    for path in [JWKS_PATH, METADATA_PATH] {
        let plain = call(&h.router, "GET", path).await;
        let with = send(
            &h.router,
            Request::get(path)
                .header("cookie", live.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        prop_assert_eq!(plain.status, with.status);
        prop_assert_eq!(plain.body, with.body);
    }
    Ok(seen[0].0)
}

/// Invariant 27: the token endpoint, the key set and the metadata never
/// read a cookie. A fixed request that gets a token, then random requests,
/// each answered alike with and without a cookie ([`sends_alike`]): the
/// issued tokens' claims are compared, not only the status and error.
#[test]
fn the_routes_answer_alike_with_and_without_a_session_cookie() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // The fixed case: `indexer` for the MCP resource with its default
    // scope, so a token is always among the answers compared.
    assert_eq!(
        rt.block_on(sends_alike(0, 0, None)).unwrap(),
        StatusCode::OK
    );
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 24,
        ..ProptestConfig::default()
    });
    let case = (
        0usize..4,
        0usize..3,
        prop::option::of(prop::sample::select(vec![
            "notes:read",
            "admin",
            "undeclared",
        ])),
    );
    runner
        .run(&case, |(client, target, scope)| {
            rt.block_on(sends_alike(client, target, scope)).map(|_| ())
        })
        .unwrap();
}

// ----- Metadata and key set -----

/// The metadata lists the endpoints that are built, and no other: the
/// authorization endpoint (increment 3), the token endpoint, the
/// revocation endpoint (increment 5) and the key set. There is no
/// registration endpoint.
#[tokio::test]
async fn the_metadata_lists_the_token_endpoint_and_the_key_set() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let got = call(&h.router, "GET", METADATA_PATH).await;
    assert_eq!(got.status, StatusCode::OK);
    assert!(got
        .header("content-type")
        .is_some_and(|c| c.starts_with("application/json")));
    let doc = got.json();
    assert_eq!(doc["issuer"], json!(ISSUER));
    assert_eq!(doc["token_endpoint"], json!(format!("{ISSUER}/token")));
    assert_eq!(doc["jwks_uri"], json!(format!("{ISSUER}/jwks")));
    assert_eq!(
        doc["authorization_endpoint"],
        json!(format!("{ISSUER}/authorize"))
    );
    assert_eq!(doc["response_types_supported"], json!(["code"]));
    assert_eq!(doc["response_modes_supported"], json!(["query"]));
    assert_eq!(
        doc["grant_types_supported"],
        json!(["authorization_code", "client_credentials", "refresh_token"])
    );
    assert_eq!(
        doc["token_endpoint_auth_methods_supported"],
        json!(["private_key_jwt", "none"])
    );
    assert_eq!(
        doc["token_endpoint_auth_signing_alg_values_supported"],
        json!(["EdDSA"])
    );
    assert_eq!(
        doc["revocation_endpoint"],
        json!(format!("{ISSUER}/revoke"))
    );
    assert_eq!(
        doc["revocation_endpoint_auth_methods_supported"],
        json!(["private_key_jwt", "none"])
    );
    assert_eq!(
        doc["revocation_endpoint_auth_signing_alg_values_supported"],
        json!(["EdDSA"])
    );
    assert_eq!(
        doc["scopes_supported"],
        json!(["admin", "calendar:read", "notes:read", "notes:write"])
    );
    for absent in [
        "registration_endpoint",
        "introspection_endpoint",
        "client_id_metadata_document_supported",
    ] {
        assert!(doc.get(absent).is_none(), "{absent}");
    }
}

/// The key set is empty until the first issuance, then holds the public
/// half of the key that signed, and never a private member.
#[tokio::test]
async fn the_key_set_is_served_public_only() {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let before = call(&h.router, "GET", JWKS_PATH).await;
    assert_eq!(before.status, StatusCode::OK);
    assert_eq!(before.json(), json!({ "keys": [] }));
    let got = post_token(
        &h.router,
        &form(&assertion(&k[0], "k1", T0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(got.status, StatusCode::OK);
    let set = call(&h.router, "GET", JWKS_PATH).await.json();
    let keys = set["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    let kid = common::token::current_kid(&h.keys).await;
    assert_eq!(keys[0]["kid"], json!(kid));
    for jwk in keys {
        let mut members: Vec<&str> = jwk
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(members, ["alg", "kid", "kty", "pub", "use"]);
    }
}

/// A key store error is an error, not an answer (ADR-0012), but the key set
/// does not read the store per request (#45): a refresh that fails leaves
/// the last set served, until it is as old as the own key ring's hard
/// deadline (D28, 300 s by default). From then on the key set is a 500
/// with an empty body, not an empty key set, that no cache may keep, with
/// CORS for any origin without credentials, as the handler's other
/// answers have. Failed refreshes are spaced by the interval too, so a
/// store that comes back is read again only once the interval since the
/// last attempt has passed. Control: the same router served the key set
/// while the store worked.
#[tokio::test]
async fn a_failing_key_store_serves_the_last_key_set_until_the_deadline_then_a_500() {
    let k = known();
    let keys = Arc::new(FailingKeyStore::default());
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let router = router_on_clock(&k, keys.clone(), clock.clone()).await;
    let before = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(before.status, StatusCode::OK);
    assert_eq!(before.json(), json!({ "keys": [] }));
    keys.fail_from_now();
    // Refreshes are attempted at 60 s and 299 s, and fail; the set loaded
    // at 0 s is served, and, an interval old, is not to be cached.
    for at in [60, 299] {
        clock.advance(Duration::from_secs(at) - since(&clock));
        let stale = call(&router, "GET", JWKS_PATH).await;
        assert_eq!(stale.status, StatusCode::OK, "at {at} s");
        assert_eq!(stale.json(), json!({ "keys": [] }), "at {at} s");
        assert_eq!(
            stale.header("cache-control"),
            Some("public, max-age=0"),
            "at {at} s"
        );
    }
    // At the deadline, no set is served.
    clock.advance(Duration::from_secs(1));
    let got = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(got.body.is_empty(), "{}", got.text());
    assert_eq!(got.header("cache-control"), Some("no-store"));
    assert_eq!(got.header("access-control-allow-origin"), Some("*"));
    assert_eq!(got.header("access-control-allow-credentials"), None);
    // The store comes back at 300 s; the last attempt was at 299 s, so the
    // next is at 359 s.
    keys.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    clock.advance(Duration::from_secs(58));
    let held = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(held.status, StatusCode::INTERNAL_SERVER_ERROR, "at 358 s");
    clock.advance(Duration::from_secs(1));
    let back = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(back.status, StatusCode::OK, "at 359 s");
    assert_eq!(back.json(), json!({ "keys": [] }));
}

/// The time `clock` has moved since [`common::token::t0`].
fn since(clock: &ManualClock) -> Duration {
    use janiform::Clock as _;
    clock.now().duration_since(common::token::t0()).unwrap()
}

/// A key store that fails before the key set was ever loaded gives a 500
/// at once, never an empty key set (ADR-0012).
#[tokio::test]
async fn a_key_store_failing_before_the_first_load_is_a_500_at_the_key_set() {
    let k = known();
    let keys = Arc::new(FailingKeyStore::default());
    keys.fail_from_now();
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let router = router_on_clock(&k, keys, clock).await;
    let got = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(got.body.is_empty(), "{}", got.text());
    assert_eq!(got.header("cache-control"), Some("no-store"));
}

/// The key set reads the key store at most once per refresh interval
/// (`jwks_refetch_interval`, 60 s by default) per instance, however many
/// requests it answers (#45): an anonymous flood of `GET /jwks` cannot
/// spend a metered store's reads. Every request in this test is answered
/// with the set.
#[tokio::test]
async fn the_key_set_reads_the_key_store_at_most_once_per_interval() {
    let k = known();
    let keys = Arc::new(CountingKeyStore::default());
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let router = router_on_clock(&k, keys.clone(), clock.clone()).await;
    // The resource server loads its own copy when it is made.
    let base = keys.loads();
    let burst = |n: usize| {
        let router = router.clone();
        async move {
            for _ in 0..n {
                let a = call(&router, "GET", JWKS_PATH).await;
                assert_eq!(a.status, StatusCode::OK);
                assert_eq!(a.json(), json!({ "keys": [] }));
            }
        }
    };
    burst(50).await;
    assert_eq!(
        keys.loads() - base,
        1,
        "the first request loads, the rest are served"
    );
    clock.advance(DEFAULT_JWKS_REFETCH_INTERVAL - Duration::from_secs(1));
    burst(50).await;
    assert_eq!(keys.loads() - base, 1, "within the interval");
    clock.advance(Duration::from_secs(1));
    burst(50).await;
    assert_eq!(keys.loads() - base, 2, "one refresh an interval later");
}

/// The key set is cached by a client for less than the refresh period,
/// counted from before this instance's load (#45): `age + max-age` stays
/// below the lesser of the refresh interval and the publish lead, so a
/// client that honours it holds no set older than the instance would
/// serve. At the defaults (60 s and 1 hour) the interval is the bound;
/// `a_publish_lead_shorter_than_the_interval_bounds_the_key_set` covers
/// the lead.
#[tokio::test]
async fn the_key_set_is_cached_for_less_than_the_interval_and_the_publish_lead() {
    assert!(DEFAULT_JWKS_REFETCH_INTERVAL < DEFAULT_KEY_PUBLISH_LEAD);
    let k = known();
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let router = router_on_clock(
        &k,
        Arc::new(MemorySigningKeyStore::default()),
        clock.clone(),
    )
    .await;
    let fresh = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(fresh.header("cache-control"), Some("public, max-age=59"));
    assert_eq!(fresh.header("content-type"), Some("application/json"));
    clock.advance(Duration::from_millis(10_500));
    let older = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(older.header("cache-control"), Some("public, max-age=49"));
}

/// With a publish lead (30 s) shorter than the refresh interval (60 s),
/// the lead reaches the route (#45): the answer's `max-age` is 14, the
/// largest whole number of seconds below the refresh period, half the
/// lead, and the store is read again at 15 s, not 60 s. What the clamp
/// gives the set itself (none served as old as the lead; a key published
/// a lead ahead served before it signs, under a clock that does not move
/// during the signer's read and write) is checked in
/// `src/published_keys.rs`'s tests, not here, where the store stays empty.
#[tokio::test]
async fn a_publish_lead_shorter_than_the_interval_bounds_the_key_set() {
    let k = known();
    let keys = Arc::new(CountingKeyStore::default());
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let router = router_with_lead(&k, keys.clone(), clock.clone(), Duration::from_secs(30)).await;
    let base = keys.loads();
    let fresh = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(fresh.status, StatusCode::OK);
    assert_eq!(fresh.header("cache-control"), Some("public, max-age=14"));
    assert_eq!(keys.loads() - base, 1);
    clock.advance(Duration::from_secs(14));
    let within = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(within.header("cache-control"), Some("public, max-age=0"));
    assert_eq!(keys.loads() - base, 1, "at 14 s");
    clock.advance(Duration::from_secs(1));
    let refreshed = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(
        refreshed.header("cache-control"),
        Some("public, max-age=14")
    );
    assert_eq!(
        keys.loads() - base,
        2,
        "refreshed at half the lead, not the interval"
    );
}

// ----- Client registration (ADR-0016) -----

fn key_set(jwk: serde_json::Value) -> String {
    json!({ "keys": [jwk] }).to_string()
}

/// A JWK `x` encoding `y` as RFC 8032, section 5.1.2 does, little-endian
/// with the sign bit of `x` clear: `y` = 1 is the identity point, of order
/// 1, and `y` = 2 is on no point of the curve, since (y² − 1) / (d·y² + 1)
/// is then not a square mod 2^255 − 19.
fn point_x(y: u8) -> String {
    let mut b = [0u8; 32];
    b[0] = y;
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b)
}

#[test]
fn a_client_with_a_bad_key_set_or_id_is_refused() {
    let good = ClientKey::new(1, Some("k"));
    let x = good.x();
    let ok = Clients::new([Client::private_key_jwt("svc", jwks(&[&good]))]);
    assert!(ok.is_ok());
    // Two keys, each with its own key id, are a usable set.
    let two = Clients::new([Client::private_key_jwt(
        "svc",
        jwks(&[&good, &ClientKey::new(2, Some("k2"))]),
    )]);
    assert!(two.is_ok(), "{two:?}");
    for (jwks_text, what) in [
        ("not json".to_string(), "not JSON"),
        (json!({}).to_string(), "no keys member"),
        (json!({ "keys": [] }).to_string(), "no key"),
        (
            key_set(json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "d": x })),
            "a private member",
        ),
        (
            key_set(json!({ "kty": "RSA", "n": "AQAB", "e": "AQAB" })),
            "an RSA key",
        ),
        (
            key_set(json!({ "kty": "OKP", "crv": "X25519", "x": x })),
            "an X25519 key",
        ),
        (
            key_set(json!({ "kty": "OKP", "crv": "Ed25519", "x": "AAAA" })),
            "a short x",
        ),
        (key_set(json!({ "kty": "OKP", "crv": "Ed25519" })), "no x"),
        (
            key_set(json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "use": "enc" })),
            "use enc",
        ),
        (
            key_set(json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "alg": "ES256" })),
            "alg ES256",
        ),
        (
            json!({ "keys": [
                { "kty": "OKP", "crv": "Ed25519", "x": x, "kid": "same" },
                { "kty": "OKP", "crv": "Ed25519", "x": ClientKey::new(2, None).x(), "kid": "same" },
            ] })
            .to_string(),
            "a key id twice",
        ),
        (
            json!({ "keys": [
                { "kty": "OKP", "crv": "Ed25519", "x": x },
                { "kty": "OKP", "crv": "Ed25519", "x": ClientKey::new(2, None).x() },
            ] })
            .to_string(),
            "two keys with no key id",
        ),
        (
            json!({ "keys": [
                { "kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k" },
                { "kty": "OKP", "crv": "Ed25519", "x": ClientKey::new(2, None).x() },
            ] })
            .to_string(),
            "a key with no key id beside another",
        ),
        (
            key_set(json!({ "kty": "OKP", "crv": "Ed25519", "x": point_x(1) })),
            "the identity point, of small order",
        ),
        (
            key_set(json!({ "kty": "OKP", "crv": "Ed25519", "x": point_x(2) })),
            "a y with no point on the curve",
        ),
    ] {
        let got = Clients::new([Client::private_key_jwt("svc", jwks_text)]);
        assert!(
            matches!(&got, Err(ClientError::InvalidKeys { id, .. }) if id == "svc"),
            "{what}: {got:?}"
        );
    }
    assert_eq!(
        Clients::new([Client::private_key_jwt("", jwks(&[&good]))]).err(),
        Some(ClientError::EmptyId)
    );
    assert_eq!(
        Clients::new([
            Client::private_key_jwt("svc", jwks(&[&good])),
            Client::private_key_jwt("svc", jwks(&[&good])),
        ])
        .err(),
        Some(ClientError::DuplicateId { id: "svc".into() })
    );
}

/// A client with two keys, each with its own `kid`, authenticates with
/// either by naming it: an assertion signed with the second key and naming
/// its `kid` is answered with a token. With no `kid` there is no single key
/// to choose, so an assertion without one is `invalid_client`, 401, even
/// signed with the first key, the one a choice of "the first key that
/// fits" would take; and so is one naming the first key's `kid` but
/// signed with the second.
#[tokio::test]
async fn a_client_with_two_keys_is_verified_with_the_key_its_kid_names() {
    let first = ClientKey::new(5, Some("w1"));
    let second = ClientKey::new(6, Some("w2"));
    let router = router_with_clients(
        Clients::new([
            Client::private_key_jwt("rotating", jwks(&[&first, &second]))
                .scopes(["notes:read"])
                .resources([MCP])
                .client_credentials(),
        ])
        .unwrap(),
    )
    .await;
    let named = sign(&header(&second), &claims("rotating", "two-1", T0), &second);
    let got = post_token(&router, &form(&named, MCP, None), &[]).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.text());
    let mut no_kid = header(&first);
    no_kid.as_object_mut().unwrap().remove("kid");
    let unnamed = sign(&no_kid, &claims("rotating", "two-2", T0), &first);
    let got = post_token(&router, &form(&unnamed, MCP, None), &[]).await;
    assert_eq!(got.status, StatusCode::UNAUTHORIZED);
    assert_eq!(got.json(), json!({ "error": "invalid_client" }));
    let misnamed = sign(&header(&first), &claims("rotating", "two-3", T0), &second);
    let got = post_token(&router, &form(&misnamed, MCP, None), &[]).await;
    assert_eq!(got.status, StatusCode::UNAUTHORIZED);
    assert_eq!(got.json(), json!({ "error": "invalid_client" }));
}

/// A client's `Debug` output names what it may do, never its keys.
#[test]
fn a_clients_debug_output_shows_no_key() {
    let key = ClientKey::new(1, Some("kid-1"));
    let c = Client::private_key_jwt("svc", jwks(&[&key])).scopes(["notes:read"]);
    let shown = format!("{c:?}");
    assert!(shown.contains("svc"));
    assert!(!shown.contains(&key.x()), "{shown}");
    assert!(!shown.contains("kid-1"), "{shown}");
}

fn janiform() -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", REDIRECT),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
}

fn with_clients(issuer: &str, clients: Clients) -> Result<Janiform, ConfigError> {
    janiform().with_authorization_server(
        AuthorizationServerConfig::new(issuer, [MCP, FILES]),
        scopes(),
        clients,
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    )
}

/// A client may be allowed only declared scopes and configured resources.
#[test]
fn a_clients_scopes_and_resources_are_checked_against_the_server() {
    let key = ClientKey::new(1, None);
    let client = || Client::private_key_jwt("svc", jwks(&[&key]));
    assert!(with_clients(
        ISSUER,
        Clients::new([client().scopes(["admin"]).resources([MCP])]).unwrap()
    )
    .is_ok());
    assert_eq!(
        with_clients(
            ISSUER,
            Clients::new([client().scopes(["notes:read", "nope"])]).unwrap()
        )
        .err(),
        Some(ConfigError::ClientScope {
            client: "svc".into(),
            scope: "nope".into()
        })
    );
    assert_eq!(
        with_clients(
            ISSUER,
            Clients::new([client().resources([MCP, "https://app.test/elsewhere"])]).unwrap()
        )
        .err(),
        Some(ConfigError::ClientResource {
            client: "svc".into(),
            resource: "https://app.test/elsewhere".into()
        })
    );
}

// ----- compose: D19a and D19b -----

/// The app a host composes, with routes that collide with janiform's: each
/// answers `app`, so a test sees when the app was reached.
fn colliding_app() -> Router {
    Router::new()
        .route(
            "/oauth/token",
            get(|| async { "app" }).post(|| async { "app" }),
        )
        .route("/oauth/jwks", any(|| async { "app" }))
        .route("/oauth/other", get(|| async { "app" }))
        .route("/oauth", get(|| async { "app" }))
        .route("/oauthx", get(|| async { "app" }))
        .route(METADATA_PATH, get(|| async { "app" }))
        .route("/mine", post(|| async { "app" }))
        .fallback(|| async { (StatusCode::IM_A_TEAPOT, "app fallback") })
}

async fn composed() -> Router {
    let k = known();
    let jf = with_clients(ISSUER, common::token::clients(&k)).unwrap();
    jf.compose(colliding_app()).unwrap()
}

/// A request on a janiform endpoint never reaches the app, with any
/// method, and any other path under the issuer's prefix is janiform's 404.
#[tokio::test]
async fn the_issuer_prefix_is_janiforms_whatever_the_app_routes() {
    let r = composed().await;
    for (method, path) in [
        ("GET", "/oauth/token"),
        ("PATCH", "/oauth/token"),
        ("POST", "/oauth/jwks"),
        ("DELETE", "/oauth/jwks"),
        ("GET", "/oauth/other"),
        ("POST", "/oauth/other"),
        ("GET", "/oauth/a/b/c"),
        ("GET", "/oauth/"),
        ("GET", "/oauth"),
        ("POST", METADATA_PATH),
    ] {
        let got = call(&r, method, path).await;
        assert_ne!(got.text(), "app", "{method} {path}");
        assert_ne!(got.status, StatusCode::IM_A_TEAPOT, "{method} {path}");
    }
    assert_eq!(
        call(&r, "GET", "/oauth/other").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&r, "GET", "/oauth/a/b/c").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&r, "GET", "/oauth/token").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        call(&r, "GET", METADATA_PATH).await.json()["issuer"],
        json!(ISSUER)
    );
    // The token endpoint is janiform's: a request with no form is refused
    // by janiform, not answered by the app.
    let post = send(
        &r,
        Request::post("/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(encode(&[(
                "grant_type".into(),
                "client_credentials".into(),
            )])))
            .unwrap(),
    )
    .await;
    assert_eq!(post.status, StatusCode::UNAUTHORIZED);
    assert_eq!(post.error().as_deref(), Some("invalid_client"));
}

/// Outside the prefix the app answers: its own routes, a path that only
/// begins with the prefix's letters, and its fallback.
#[tokio::test]
async fn outside_the_prefix_the_app_answers() {
    let r = composed().await;
    assert_eq!(call(&r, "GET", "/oauthx").await.text(), "app");
    assert_eq!(call(&r, "POST", "/mine").await.text(), "app");
    let fallback = call(&r, "GET", "/anything/else").await;
    assert_eq!(fallback.status, StatusCode::IM_A_TEAPOT);
    // Another well-known path is the app's.
    assert_eq!(
        call(&r, "GET", "/.well-known/oauth-authorization-server/other")
            .await
            .status,
        StatusCode::IM_A_TEAPOT
    );
}

/// D19b: an issuer with no path is refused by `compose` with a named error,
/// before axum would panic; a trailing slash or a route-syntax segment in
/// the path is refused too; and a handle with no authorization server
/// cannot compose.
#[test]
fn compose_refuses_an_issuer_it_cannot_route() {
    let k = known();
    for root in ["https://app.test", "https://app.test/"] {
        let jf = with_clients(root, common::token::clients(&k)).unwrap();
        assert_eq!(
            jf.compose(Router::new()).err(),
            Some(ConfigError::RootIssuer),
            "{root}"
        );
    }
    for path in [
        "https://app.test/oauth/",
        "https://app.test/:oauth",
        "https://app.test/a/*b",
    ] {
        let jf = with_clients(path, common::token::clients(&k)).unwrap();
        assert!(
            matches!(
                jf.compose(Router::new()),
                Err(ConfigError::IssuerPath { .. })
            ),
            "{path}"
        );
    }
    assert_eq!(
        janiform().compose(Router::new()).err(),
        Some(ConfigError::NoAuthorizationServer)
    );
}

/// A handle whose sign-in redirect URL is `redirect`, with an authorization
/// server at `issuer` issuing for `resources`, and no clients.
fn server_on(redirect: &str, issuer: &str, resources: &[&str]) -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", redirect),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_authorization_server(
        AuthorizationServerConfig::new(issuer, resources.iter().copied()),
        scopes(),
        Clients::new([]).unwrap(),
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    )
    .unwrap()
}

/// An app with one route, `GET path`, answering `app`.
fn app_at(path: &str) -> Router {
    Router::new().route(path, get(|| async { "app" }))
}

/// `compose` refuses an issuer path that would take the app's own sign-in
/// callback or a same-origin resource from it, naming both paths. Without
/// the check, with the issuer `…/auth` and the redirect URL
/// `…/auth/callback`, `compose` was `Ok` and `GET /auth/callback` was
/// janiform's empty 404. Paths are matched on whole segments, so `/auth`
/// covers `/auth` and `/auth/callback`, not `/authx/callback` or
/// `/authmcp`; a resource on another origin is not the app's path.
#[tokio::test]
async fn compose_refuses_an_issuer_path_over_the_apps_own() {
    let shadows = |issuer_path: &str, what: &'static str, path: &str| {
        Some(ConfigError::IssuerPathShadows {
            issuer_path: issuer_path.into(),
            what,
            path: path.into(),
        })
    };
    // The probe, now refused.
    let got = server_on(REDIRECT, "https://app.test/auth", &[MCP])
        .compose(app_at("/auth/callback"))
        .err();
    assert_eq!(got, shadows("/auth", "redirect URL", "/auth/callback"));
    let message = got.unwrap().to_string();
    assert!(
        message.contains("\"/auth\"") && message.contains("\"/auth/callback\""),
        "{message}"
    );
    // The redirect URL's own path as the issuer's.
    assert_eq!(
        server_on(REDIRECT, "https://app.test/auth/callback", &[MCP])
            .compose(Router::new())
            .err(),
        shadows("/auth/callback", "redirect URL", "/auth/callback")
    );
    // A resource on the issuer's origin, below or at the issuer's path.
    for (resource, path) in [
        ("https://app.test/oauth/mcp", "/oauth/mcp"),
        ("https://app.test/oauth", "/oauth"),
    ] {
        assert_eq!(
            server_on(REDIRECT, ISSUER, &[MCP, resource])
                .compose(Router::new())
                .err(),
            shadows("/oauth", "resource", path),
            "{resource}"
        );
    }

    // Control: an issuer beside sign-in composes, the app still answers
    // its callback, and the issuer's routes are janiform's.
    let r = server_on(REDIRECT, ISSUER, &[MCP])
        .compose(app_at("/auth/callback"))
        .unwrap();
    let callback = call(&r, "GET", "/auth/callback").await;
    assert_eq!(callback.status, StatusCode::OK);
    assert_eq!(callback.text(), "app");
    assert_eq!(call(&r, "GET", JWKS_PATH).await.status, StatusCode::OK);
    // Control: whole segments. The issuer `/auth` beside the redirect URL
    // `/authx/callback` and the resource `/authmcp` composes, and each
    // side answers its own path.
    let r = server_on(
        "https://app.test/authx/callback",
        "https://app.test/auth",
        &["https://app.test/authmcp"],
    )
    .compose(app_at("/authx/callback"))
    .unwrap();
    assert_eq!(call(&r, "GET", "/authx/callback").await.text(), "app");
    assert_eq!(call(&r, "GET", "/auth/jwks").await.status, StatusCode::OK);
    // Control: a resource under the issuer's path on another origin.
    assert!(
        server_on(REDIRECT, ISSUER, &["https://other.test/oauth/mcp"])
            .compose(Router::new())
            .is_ok()
    );
}

/// The assertion type a client sends is the RFC 7523 one; checked here so
/// the constant in the harness is not taken on trust.
#[test]
fn the_assertion_type_is_rfc_7523s() {
    assert_eq!(
        ASSERTION_TYPE,
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
}
