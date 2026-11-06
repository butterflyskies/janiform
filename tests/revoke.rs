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

mod common;

use common::audit::{required, Decide, Sink};
use common::authorize::{whoami_with, Opts, CONFIDENTIAL_ID};
use common::refresh::{
    post_revoke, refresh, refused, revoke, revoke_form, revoked_answer, setup, tokens, web_grant,
    DESKTOP, WEB,
};
use http::StatusCode;
use janiform::{AuditOutcome, AuditPoint, OnFail};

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
