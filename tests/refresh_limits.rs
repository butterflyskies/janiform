//! The issuance charge of a refresh (#25 increment 5; D75, proposed;
//! invariant 48): a public client's refresh is charged nothing until
//! steps 2, 4 and 5 have passed, then once to its share; over the limit
//! it answers 503 with `Retry-After`, the token unspent; a reuse is never
//! charged; a confidential client is charged at client authentication, as
//! every request is (D35); and a public client's revocation of an access
//! token over its share answers 503 and revokes nothing (D12a).
//!
//! The limits are written out: a rate of 10 a second and a capacity of
//! 10, with a share of one tenth, so a client holds one charge and
//! regains it in one second.

mod common;

use std::sync::Arc;

use common::authorize::{
    code_for, redeem_form, verifier, whoami_with, Issuance, Opts, Req, CONFIDENTIAL_ID,
    CONFIDENTIAL_REDIRECT,
};
use common::refresh::{
    advance, refresh, refresh_form, refused, revoke, revoked_answer, setup, tokens, web_grant,
    with_assertion, Setup, DESKTOP, REFRESH_TTL, WEB,
};
use common::token::{post_token, CountingGrantStore};
use janiform::{Clock, IssuanceCharge};

/// A host whose grant store counts its charges.
async fn counted(issuance: Option<Issuance>) -> (Setup, Arc<CountingGrantStore>) {
    let store = Arc::new(CountingGrantStore::default());
    let s = setup(Opts {
        grants: Some(store.clone()),
        issuance,
        ..Opts::default()
    })
    .await;
    (s, store)
}

/// The charges of `share` so far.
fn charges(store: &CountingGrantStore, share: &str) -> usize {
    store.charged().iter().filter(|(s, _)| s == share).count()
}

/// One charge a client, regained in one second.
fn one_a_second() -> Option<Issuance> {
    Some(Issuance {
        rate: 10,
        capacity: 10,
        share: (1, 10),
    })
}

/// Unknown, another client's, wider, and expired: none is charged, and
/// only the refresh that passes steps 2, 4 and 5 is, once, to the
/// client's own share.
#[tokio::test]
async fn a_public_refresh_is_charged_only_after_steps_2_4_and_5() {
    // Invariant 48 (D75).
    let (mut s, store) = counted(None).await;
    let first = web_grant(&mut s, 1).await;
    let after_redemption = charges(&store, WEB);
    refused(
        &refresh(&s.h.router, WEB, "unknown").await,
        400,
        "invalid_grant",
    );
    refused(
        &refresh(&s.h.router, DESKTOP, &first.refresh).await,
        400,
        "invalid_grant",
    );
    let wider = post_token(
        &s.h.router,
        &refresh_form(WEB, &first.refresh, Some("calendar:read"), None),
        &[],
    )
    .await;
    refused(&wider, 400, "invalid_scope");
    assert_eq!(
        charges(&store, WEB),
        after_redemption,
        "nothing charged yet"
    );
    assert_eq!(charges(&store, DESKTOP), 0);
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    assert_eq!(charges(&store, WEB), after_redemption + 1, "charged once");
    advance(&s.h, REFRESH_TTL);
    refused(
        &refresh(&s.h.router, WEB, &second.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(
        charges(&store, WEB),
        after_redemption + 1,
        "an expired token is not charged"
    );
}

/// A reuse revokes its grant and is charged nothing.
#[tokio::test]
async fn a_reuse_is_never_charged() {
    // Invariant 48 (D75).
    let (mut s, store) = counted(None).await;
    let first = web_grant(&mut s, 1).await;
    tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    let before = charges(&store, WEB);
    refused(
        &refresh(&s.h.router, WEB, &first.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(charges(&store, WEB), before);
}

/// Over its share, a public client's refresh answers 503 with
/// `Retry-After` and no body, and its token is unspent: the same request
/// succeeds once the share has a charge again.
#[tokio::test]
async fn a_public_refresh_over_its_share_answers_503_and_leaves_the_token_unspent() {
    // Invariant 48 (D75).
    let (mut s, store) = counted(one_a_second()).await;
    let first = web_grant(&mut s, 1).await;
    let a = refresh(&s.h.router, WEB, &first.refresh).await;
    assert_eq!(a.status, 503, "{}", a.text());
    assert_eq!(a.header("retry-after"), Some("1"));
    assert!(a.body.is_empty());
    assert!(store
        .charged()
        .iter()
        .any(|(share, got)| share == WEB && matches!(got, IssuanceCharge::Exhausted { .. })));
    advance(&s.h, 1);
    tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
}

/// A confidential client is charged at client authentication, before
/// its refresh token is read: a refresh with an unknown token is charged
/// once to its share all the same (D35).
#[tokio::test]
async fn a_confidential_refresh_is_charged_at_authentication() {
    // Invariant 48; D35.
    let (mut s, store) = counted(None).await;
    let v = verifier(1);
    let code = code_for(
        &s.h,
        &mut s.b,
        &Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &v).scope("notes:read"),
    )
    .await;
    let now =
        s.h.clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
    let redeemed = post_token(
        &s.h.router,
        &with_assertion(
            redeem_form(
                CONFIDENTIAL_ID,
                &code,
                Some(CONFIDENTIAL_REDIRECT),
                Some(&v),
                None,
            ),
            "c1",
            now,
        ),
        &[],
    )
    .await;
    let first = tokens(&redeemed);
    let before = charges(&store, CONFIDENTIAL_ID);
    let unknown = post_token(
        &s.h.router,
        &with_assertion(
            refresh_form(CONFIDENTIAL_ID, "unknown", None, None),
            "c2",
            now,
        ),
        &[],
    )
    .await;
    refused(&unknown, 400, "invalid_grant");
    assert_eq!(charges(&store, CONFIDENTIAL_ID), before + 1);
    let ok = post_token(
        &s.h.router,
        &with_assertion(
            refresh_form(CONFIDENTIAL_ID, &first.refresh, None, None),
            "c3",
            now,
        ),
        &[],
    )
    .await;
    tokens(&ok);
    assert_eq!(charges(&store, CONFIDENTIAL_ID), before + 2);
}

/// Over its share, a public client's revocation of an access token
/// answers 503 with `Retry-After` and has revoked nothing; once the share
/// holds a charge again it revokes (D12a; RFC 7009, section 2.2.1).
#[tokio::test]
async fn a_public_revocation_over_its_share_answers_503_and_revokes_nothing() {
    // Invariant 48 (D75; D12a).
    let (mut s, _store) = counted(one_a_second()).await;
    let first = web_grant(&mut s, 1).await;
    let a = revoke(&s.h.router, WEB, &first.access).await;
    assert_eq!(a.status, 503, "{}", a.text());
    assert_eq!(a.header("retry-after"), Some("1"));
    assert!(
        whoami_with(&s.h, &first.access).await.is_ok(),
        "not revoked"
    );
    advance(&s.h, 1);
    revoked_answer(&revoke(&s.h.router, WEB, &first.access).await);
    assert_eq!(whoami_with(&s.h, &first.access).await, Err(401));
}
