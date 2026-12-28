//! Certificate-bound access tokens (ADR-0026, RFC 8705 §§3.1, 4).
//! Test the request boundary, not the TLS handshake. The host vouches
//! for possession of one DER leaf; a header is never that evidence.
//! A and A′ have the same key. Their expected thumbprints and B's were
//! computed outside janiform with openssl dgst -sha256 -binary and
//! unpadded base64url.
//!
//! Mutations checked individually:
//! - Accept any proven leaf: the external issuer's wrong-leaf request succeeded.
//! - Accept absent or invalid confirmation: required mode accepted an
//!   unbound token, or the malformed-confirmation test got a 200.
//! - Issue without proof: the forged header no longer got invalid_request.
//! - Always bind: the incidental-certificate control got a cnf.
//! - Omit the leaf at code exchange or refresh (separately): the renewal
//!   test lost the expected A or A′ thumbprint.

mod common;

use std::sync::Arc;

use axum::{body::Body, routing::get, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use common::authorize::{
    code_for, confidential_key, host, redeem_form, verifier, AsHost, Opts, Req, Upstream, ALICE,
    CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT,
};
use common::bearer::{rs, rs_scoped, USER};
use common::fake_idp::By;
use common::refresh::{
    post_revoke, refresh_form, refused, revoke_form, revoked_answer, setup, tokens, with_assertion,
};
use common::token::{
    assertion, call, clients, encode, form, jwks, known, parts, router_with_clients, send, Answer,
    Known, ISSUER, MCP, METADATA_PATH, T0, TOKEN_PATH,
};
use http::{header, Request, StatusCode};
use janiform::{
    Client, Clients, MemorySigningKeyStore, PeerLeaf, ProtectedResource, VerifiedPrincipal,
};
use proptest::prelude::*;
use serde_json::json;

const A: &[u8] = include_bytes!("common/tls/a.der");
const RENEWED: &[u8] = include_bytes!("common/tls/renewed.der");
const B: &[u8] = include_bytes!("common/tls/b.der");
const A_HASH: &str = "m0vwE7QLnsfadxhCknqvTClpAJP-_EVZwC0cswcEPP4";
const RENEWED_HASH: &str = "ehgEw5vHZTzCduU7qFErooYSFJHzR_DGbPozUAhrBW0";
const B_HASH: &str = "vDoKObfgnjDaVIXxxYW9Ch93sXGNdvr4bbinz9R_3z0";
const DISCOVERY: &str = "tls_client_certificate_bound_access_tokens";

async fn over(router: &Router, mut req: Request<Body>, leaf: Option<&[u8]>) -> Answer {
    let peer = leaf.map(|bytes| PeerLeaf::from_possession(bytes).unwrap());
    PeerLeaf::install(&mut req, peer.as_ref());
    send(router, req).await
}

async fn issue(router: &Router, pairs: &[(String, String)], leaf: Option<&[u8]>) -> Answer {
    let req = Request::post(TOKEN_PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(encode(pairs)))
        .unwrap();
    over(router, req, leaf).await
}

async fn present(router: &Router, path: &str, token: &str, leaf: Option<&[u8]>) -> Answer {
    let request = Request::get(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    over(router, request, leaf).await
}

fn invalid_token(answer: &Answer) {
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert!(answer
        .header("www-authenticate")
        .unwrap()
        .contains(r#"error="invalid_token""#));
}

#[tokio::test]
async fn a_bound_token_needs_its_leaf_even_without_resource_opt_in() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let bound = rs.with(|_, c| c["cnf"] = json!({"x5t#S256": A_HASH}));
    assert_eq!(rs.bearer(&bound).await, Err(StatusCode::UNAUTHORIZED));
    for path in ["/whoami", "/mcp"] {
        let good = present(&rs.router, path, &bound, Some(A)).await;
        assert_eq!(good.status, StatusCode::OK);
        for other in [B, RENEWED] {
            invalid_token(&present(&rs.router, path, &bound, Some(other)).await);
        }
        let forged = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {bound}"))
            .header(
                "client-cert",
                format!(":{}:", base64::engine::general_purpose::STANDARD.encode(A)),
            )
            .body(Body::empty())
            .unwrap();
        invalid_token(&send(&rs.router, forged).await);
    }
    // Only the accepted request reached the nested service, stripped of the token.
    assert_eq!(*rs.mcp_saw_authorization.lock().unwrap(), [false]);
    assert_eq!(
        present(&rs.router, "/observe", &bound, Some(B))
            .await
            .status,
        200
    );
    assert_eq!(*rs.observed.lock().unwrap(), [(None, false)]);
}

#[tokio::test]
async fn external_issuer_requires_confirmation_on_both_guards() {
    let rs = common::bearer::rs_bound().await;
    let unbound = rs.good();
    let bound = rs.with(|_, c| c["cnf"] = json!({"x5t#S256": A_HASH}));
    for path in ["/whoami", "/mcp"] {
        for peer in [None, Some(A)] {
            invalid_token(&present(&rs.router, path, &unbound, peer).await);
        }
        invalid_token(&present(&rs.router, path, &bound, Some(B)).await);
        assert_eq!(present(&rs.router, path, &bound, Some(A)).await.status, 200);
    }
    assert_eq!(*rs.mcp_saw_authorization.lock().unwrap(), [false]);
}

#[tokio::test]
async fn binding_is_checked_before_scope() {
    let rs = rs_scoped().await;
    let bound = rs.with(|_, c| c["cnf"] = json!({"x5t#S256": A_HASH}));
    invalid_token(&present(&rs.router, "/whoami", &bound, Some(B)).await);
    let scoped = present(&rs.router, "/whoami", &bound, Some(A)).await;
    assert_eq!(scoped.status, StatusCode::FORBIDDEN);
    assert!(scoped
        .header("www-authenticate")
        .unwrap()
        .contains(r#"error="insufficient_scope""#));
    let valid = rs.with(|_, c| {
        c["cnf"] = json!({"x5t#S256": A_HASH});
        c["scope"] = json!(common::bearer::SCOPE);
    });
    assert_eq!(
        present(&rs.router, "/whoami", &valid, Some(A)).await.status,
        200
    );
}

#[tokio::test]
async fn malformed_confirmation_is_not_an_unbound_token_or_a_match() {
    let rs = rs().await;
    let valid = rs.with(|_, c| c["cnf"] = json!({"x5t#S256": A_HASH}));
    assert_eq!(
        present(&rs.router, "/mcp", &valid, Some(A)).await.status,
        200
    );
    for value in [
        json!(null),
        json!({}),
        json!([]),
        json!({"jkt":A_HASH}),
        json!({"x5t#S256":A_HASH,"extra":true}),
        json!({"x5t#S256":null}),
        json!({"x5t#S256":format!("{A_HASH}=")}),
        // '5' instead of '4' preserves the 256 data bits but sets a trailing bit.
        json!({"x5t#S256":format!("{}5", &A_HASH[..42])}),
        json!({"x5t#S256":URL_SAFE_NO_PAD.encode([0;31])}),
    ] {
        let token = rs.with(|_, c| c["cnf"] = value);
        invalid_token(&present(&rs.router, "/mcp", &token, Some(A)).await);
    }
    // Sign raw bytes: a map conversion can erase duplicates or turn
    // serde_json's private raw-value object into the string it wraps.
    let cnf = format!(r#"{{"x5t#S256":"{A_HASH}"}}"#);
    for fields in [
        format!(r#""cnf":{{"x5t#S256":{{"$serde_json::private::RawValue":"\"{A_HASH}\""}}}}"#),
        format!(r#""cnf":{cnf},"c\u006ef":{cnf}"#),
        format!(r#""cnf":{{"x5t#S256":"{A_HASH}","x5t\u0023S256":"{A_HASH}"}}"#),
    ] {
        let payload = format!("{{{fields},{}", &rs.claims().to_string()[1..]);
        serde_json::from_str::<serde::de::IgnoredAny>(&payload).unwrap();
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(rs.header().to_string()),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let token = rs.idp.sign_input(&input, By::Signer);
        invalid_token(&present(&rs.router, "/mcp", &token, Some(A)).await);
    }
}

fn service(k: &Known) -> Client {
    Client::private_key_jwt(k.id, jwks(&[&k.key]))
        .resources([MCP])
        .scopes(k.scopes.iter().copied())
        .client_credentials()
}

#[test]
fn public_clients_cannot_opt_in_without_durable_refresh_binding() {
    let public = || {
        Client::public("reader", ["https://client.test/cb"])
            .resources([MCP])
            .scopes(["notes:read"])
    };
    assert!(Clients::new([public()]).is_ok());
    assert!(Clients::new([public().with_certificate_binding()]).is_err());
}

#[tokio::test]
async fn an_incidental_certificate_does_not_bind_an_ordinary_client() {
    let k = known();
    let router = router_with_clients(clients(&k)).await;
    let metadata = call(&router, "GET", METADATA_PATH).await;
    assert_eq!(metadata.status, 200);
    assert!(metadata.json().get(DISCOVERY).is_none());
    let reply = issue(
        &router,
        &form(&assertion(&k[0], "normal", T0), MCP, None),
        Some(A),
    )
    .await;
    assert_eq!(reply.status, 200);
    let body = reply.json();
    let token = body["access_token"].as_str().unwrap();
    assert!(parts(token).1.get("cnf").is_none());
    assert_eq!(
        present(&router, "/mcp/whoami", token, Some(B)).await.status,
        200
    );
}

#[tokio::test]
async fn neither_assertion_nor_leaf_is_a_fallback_for_the_other() {
    let k = known();
    let grants = Arc::new(common::token::CountingGrantStore::default());
    let s = setup(Opts {
        clients: Some(
            Clients::new([service(&k[0]).with_certificate_binding(), service(&k[1])]).unwrap(),
        ),
        start: Some(common::token::t0()),
        grants: Some(grants.clone()),
        ..Opts::default()
    })
    .await;
    let router = s.h.router;
    let metadata = call(&router, "GET", METADATA_PATH).await.json();
    assert_eq!(metadata[DISCOVERY], true);
    assert!(metadata.get("mtls_endpoint_aliases").is_none());
    let grant = |jti| form(&assertion(&k[0], jti, T0), MCP, None);
    let mut bare = grant("unused");
    bare.retain(|(key, _)| !key.starts_with("client_assertion"));
    bare.push(("client_id".into(), k[0].id.into()));
    refused(&issue(&router, &bare, Some(A)).await, 401, "invalid_client");
    assert!(grants.calls().is_empty());
    let spent = grant("spent");
    let forged = Request::post(TOKEN_PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            "client-cert",
            format!(":{}:", base64::engine::general_purpose::STANDARD.encode(A)),
        )
        .body(Body::from(encode(&spent)))
        .unwrap();
    refused(&send(&router, forged).await, 400, "invalid_request");
    refused(
        &issue(&router, &spent, Some(A)).await,
        401,
        "invalid_client",
    );
    assert_eq!(
        grants.calls(),
        ["charge indexer", "use spent", "charge indexer", "use spent"]
    );
    // Service grants check scope before proof.
    let bad = form(&assertion(&k[0], "bad-scope", T0), MCP, Some("unavailable"));
    refused(&issue(&router, &bad, None).await, 400, "invalid_scope");
    let answer = issue(&router, &grant("fresh"), Some(A)).await;
    assert_eq!(answer.status, 200);
    let body = answer.json();
    let token = body["access_token"].as_str().unwrap();
    assert_eq!(parts(token).1["cnf"], json!({"x5t#S256":A_HASH}));
    let accepted = present(&router, "/mcp/whoami", token, Some(A)).await;
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.text(), format!("indexer\n{ISSUER}"));
    for peer in [None, Some(B), Some(RENEWED)] {
        invalid_token(&present(&router, "/mcp/whoami", token, peer).await);
    }
    // Opt-in is per client even when the issuer advertises it.
    let other = issue(
        &router,
        &form(&assertion(&k[1], "other", T0), MCP, None),
        Some(A),
    )
    .await;
    assert_eq!(other.status, 200);
    assert!(parts(other.json()["access_token"].as_str().unwrap())
        .1
        .get("cnf")
        .is_none());
}

async fn resource_router(h: &AsHost, required: bool) -> Router {
    let mut resource = ProtectedResource::new(MCP);
    if required {
        resource = resource.require_certificate_binding();
    }
    let rs = h.jf.resource_server(&resource).await.unwrap();
    Router::new()
        .route(
            "/read",
            get(|_: VerifiedPrincipal| async { StatusCode::OK }),
        )
        .layer(rs.layer())
}

// RFC 8705 §3.1, ADR-0026 D108–109. Vary the opting client, the leaf
// that obtained its token, the resource policy, and a sequence of leaves
// that present it. The oracle compares fixture identities, not hashes.
async fn exercise_policy(opt_in: bool, issuing: usize, required: bool, requests: &[usize]) {
    let k = known();
    let client = service(&k[0]);
    let registered = if opt_in {
        client.with_certificate_binding()
    } else {
        client
    };
    let s = setup(Opts {
        clients: Some(Clients::new([registered]).unwrap()),
        start: Some(common::token::t0()),
        ..Opts::default()
    })
    .await;
    let router = resource_router(&s.h, required).await;
    let leaves = [Some(A), Some(RENEWED), Some(B), None];
    let answer = issue(
        &s.h.router,
        &form(&assertion(&k[0], "new", T0), MCP, None),
        leaves[issuing],
    )
    .await;
    assert_eq!(answer.status, 200);
    let reply = answer.json();
    let token = reply["access_token"].as_str().unwrap();
    let hash = [A_HASH, RENEWED_HASH, B_HASH][issuing];
    let expected = opt_in.then(|| json!({"x5t#S256":hash}));
    assert_eq!(parts(token).1.get("cnf"), expected.as_ref());
    for presenting in requests.iter().copied().chain([issuing, 3]) {
        let response = present(&router, "/read", token, leaves[presenting]).await;
        let allowed = if opt_in {
            issuing == presenting
        } else {
            !required
        };
        if allowed {
            assert_eq!(response.status, 200);
        } else {
            invalid_token(&response);
        }
    }
}

#[tokio::test]
async fn requiring_binding_is_not_just_requiring_a_certificate() {
    exercise_policy(false, 0, true, &[0, 1, 2]).await;
    exercise_policy(true, 0, true, &[0, 1, 2]).await;
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn a_token_is_bound_to_its_issuing_leaf_not_to_its_last_use(
        opt_in in any::<bool>(), issuing in 0..3usize, required in any::<bool>(),
        requests in proptest::collection::vec(0..4usize, 1..8)
    ) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise_policy(opt_in, issuing, required, &requests));
    }
}

/// D112: missing proof spends the assertion, not the code or refresh
/// token. Confidential refresh binds today's token, not yesterday's.
#[tokio::test]
async fn a_renewal_rebinds_only_the_new_access_token() {
    renewal(End::Revocation).await;
}

#[tokio::test]
async fn replay_with_a_different_proven_leaf_revokes_the_grant() {
    renewal(End::ReplayCode).await;
}

#[tokio::test]
async fn a_spent_refresh_is_detected_even_without_the_binding_leaf() {
    renewal(End::ReplayRefresh).await;
}

/// ADR-0026 D112: expiry precedes proof on an unused refresh. The live
/// missing-proof control in `renewal` answers `invalid_request` instead.
#[tokio::test]
async fn an_expired_unused_refresh_is_refused_before_binding_proof() {
    renewal(End::ExpiredWithoutProof).await;
}

enum End {
    Revocation,
    ReplayCode,
    ReplayRefresh,
    OptOut,
    ExpiredWithoutProof,
}

#[tokio::test]
async fn opting_out_changes_future_issuance_not_an_existing_confirmation() {
    renewal(End::OptOut).await;
}

async fn renewal(end: End) {
    let keys = Arc::new(MemorySigningKeyStore::default());
    let client = || {
        Client::private_key_jwt(CONFIDENTIAL_ID, jwks(&[&confidential_key()]))
            .redirect_uris([CONFIDENTIAL_REDIRECT])
            .scopes(["notes:read"])
            .resources([MCP])
            .refresh_token()
    };
    let mut s = setup(Opts {
        clients: Some(Clients::new([client().with_certificate_binding()]).unwrap()),
        keys: Some(keys.clone()),
        start: Some(common::token::t0()),
        ..Opts::default()
    })
    .await;
    let v = verifier(1);
    let req = Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &v).scope("notes:read");
    let code = code_for(&s.h, &mut s.b, &req).await;
    let redeem = |id| {
        with_assertion(
            redeem_form(
                CONFIDENTIAL_ID,
                &code,
                Some(CONFIDENTIAL_REDIRECT),
                Some(&v),
                None,
            ),
            id,
            T0,
        )
    };
    let router = &s.h.router;
    let without_proof = redeem("no-peer");
    refused(
        &issue(router, &without_proof, None).await,
        400,
        "invalid_request",
    );
    refused(
        &issue(router, &without_proof, Some(A)).await,
        401,
        "invalid_client",
    );
    let first = tokens(&issue(router, &redeem("code"), Some(A)).await);
    assert_eq!(parts(&first.access).1["cnf"], json!({"x5t#S256":A_HASH}));
    // Even a spent code does not reach replay handling without the proof.
    refused(
        &issue(router, &redeem("spent-no-peer"), None).await,
        400,
        "invalid_request",
    );
    let rotate = |id| {
        with_assertion(
            refresh_form(CONFIDENTIAL_ID, &first.refresh, None, None),
            id,
            T0,
        )
    };
    let without_proof = rotate("missing");
    refused(
        &issue(router, &without_proof, None).await,
        400,
        "invalid_request",
    );
    refused(
        &issue(router, &without_proof, Some(RENEWED)).await,
        401,
        "invalid_client",
    );
    // Live refresh checks proof before narrowing scope.
    let bad = refresh_form(CONFIDENTIAL_ID, &first.refresh, Some("unavailable"), None);
    refused(
        &issue(router, &with_assertion(bad.clone(), "bad-both", T0), None).await,
        400,
        "invalid_request",
    );
    refused(
        &issue(router, &with_assertion(bad, "bad-scope", T0), Some(A)).await,
        400,
        "invalid_scope",
    );
    let next = tokens(&issue(router, &rotate("rotate"), Some(RENEWED)).await);
    assert_eq!(
        parts(&next.access).1["cnf"],
        json!({"x5t#S256":RENEWED_HASH})
    );
    for (token, right, wrong) in [(&first.access, A, RENEWED), (&next.access, RENEWED, A)] {
        let accepted = present(router, "/mcp/whoami", token, Some(right)).await;
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.text(), format!("{ALICE}\n{}", s.h.upstream));
        invalid_token(&present(router, "/mcp/whoami", token, Some(wrong)).await);
    }
    match end {
        End::ExpiredWithoutProof => {
            let elapsed = common::refresh::REFRESH_TTL + 1;
            common::refresh::advance(&s.h, elapsed);
            let request = with_assertion(
                refresh_form(CONFIDENTIAL_ID, &next.refresh, None, None),
                "expired-unused-without-peer",
                T0 + elapsed,
            );
            refused(&issue(router, &request, None).await, 400, "invalid_grant");
            return;
        }
        End::OptOut => {
            // Rebuild with the same issuer, stores, clock, client and grant.
            // Only the confidential client's opt-in changes.
            let h = host(
                Upstream::Fake(&s.idp),
                Opts {
                    clients: Some(Clients::new([client()]).unwrap()),
                    keys: Some(keys),
                    grants: Some(s.h.grants.clone()),
                    clock: Some(s.h.clock.clone()),
                    sessions: Some(s.h.sessions.clone()),
                    ..Opts::default()
                },
            )
            .await;
            let request = with_assertion(
                refresh_form(CONFIDENTIAL_ID, &next.refresh, None, None),
                "opted-out",
                T0,
            );
            let plain = tokens(&issue(&h.router, &request, None).await);
            assert!(parts(&plain.access).1.get("cnf").is_none());
            for required in [false, true] {
                let router = resource_router(&h, required).await;
                invalid_token(&present(&router, "/read", &next.access, None).await);
                assert_eq!(
                    present(&router, "/read", &next.access, Some(RENEWED))
                        .await
                        .status,
                    200
                );
                let answer = present(&router, "/read", &plain.access, Some(RENEWED)).await;
                if required {
                    invalid_token(&answer);
                } else {
                    assert_eq!(answer.status, 200);
                }
            }
            return;
        }
        End::ReplayCode => {
            refused(
                &issue(router, &redeem("replay"), Some(B)).await,
                400,
                "invalid_grant",
            );
        }
        End::ReplayRefresh => {
            // Unlike a code, the refresh can be looked up without spending it.
            refused(
                &issue(router, &rotate("reuse"), None).await,
                400,
                "invalid_grant",
            );
        }
        End::Revocation => {
            // A 200 alone does not prove that the revoker recognized
            // the bound access token. Only that token must stop working.
            let access = with_assertion(
                revoke_form(CONFIDENTIAL_ID, &first.access, Some("access_token")),
                "revoke-access",
                T0,
            );
            revoked_answer(&post_revoke(router, &access, &[]).await);
            invalid_token(&present(router, "/mcp/whoami", &first.access, Some(A)).await);
            assert_eq!(
                present(router, "/mcp/whoami", &next.access, Some(RENEWED))
                    .await
                    .status,
                200
            );
            // Losing a leaf must not prevent an authenticated revocation.
            let revoke = with_assertion(
                revoke_form(CONFIDENTIAL_ID, &next.refresh, None),
                "revoke",
                T0,
            );
            revoked_answer(&post_revoke(router, &revoke, &[]).await);
        }
    }
    invalid_token(&present(router, "/mcp/whoami", &next.access, Some(RENEWED)).await);
    let after = with_assertion(
        refresh_form(CONFIDENTIAL_ID, &next.refresh, None, None),
        "after",
        T0,
    );
    refused(
        &issue(router, &after, Some(RENEWED)).await,
        400,
        "invalid_grant",
    );
}
