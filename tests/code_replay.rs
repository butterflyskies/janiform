//! A code is redeemed at most once, under any concurrency, and a second
//! redemption revokes the grant the first reserved (#25 increment 3;
//! design invariant 11; ADR-0012, Consequences: "A permanent test pauses
//! the winning redemption after `take_code`, completes a replay that
//! revokes the grant, then resumes the winner").
//!
//! The race is made deterministic by the recording store of
//! `common::authorize`, which holds the winning redemption after
//! `take_code` returns `Fresh` until the test releases it. Whether the
//! endpoint revoked a grant is read from the calls that store recorded: a
//! probe with `activate_grant` could not fail for an `Active` grant, which
//! it answers `Revoked` as it does a revoked one.
//!
//! Mutants this file is to fail under (ADR-0003, tier 1: code redemption is
//! a concurrency and atomicity guarantee), applied and seen to fail at
//! `68f6198`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `11-*`):
//! - `Redeemed { grant }` answered `invalid_grant` without `revoke_grant`;
//! - `activate_grant`'s `Revoked` ignored, the token issued anyway;
//! - the grant activated before the checks that follow the take (one
//!   step instead of reserve, then activate).

mod common;

use std::sync::Arc;

use common::audit::Gate;
use common::authorize::{
    code_for, host, redeem_form, session, verifier, AsHost, Browser, Call, Opts, Recording, Req,
    Upstream, ALICE, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::post_token;
use janiform::{CodeTake, GrantActivation, GrantId, MemoryGrantStore};

const WEB_CB: &str = "https://client.test/cb";

async fn setup() -> (FakeIdp, AsHost, Browser, Arc<Recording>) {
    let idp = FakeIdp::start().await;
    let store = Recording::new(MemoryGrantStore::default());
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            grants: Some(store.clone()),
            ..Opts::default()
        },
    )
    .await;
    let s = session(&h, ALICE, None).await;
    (idp, h, Browser::with_session(&s), store)
}

/// The grant the first `Fresh` take reserved.
fn reserved(store: &Recording) -> GrantId {
    store
        .calls()
        .into_iter()
        .find_map(|c| match c {
            Call::TakeCode(_, g, CodeTake::Fresh { .. }) => Some(g),
            _ => None,
        })
        .expect("a take won the code")
}

/// Whether the endpoint revoked `grant`: the store was asked to, as the
/// recording store saw it. A probe with `activate_grant` cannot tell an
/// `Active` grant from a revoked one (it answers `Revoked` for any grant
/// that is not `Pending`), and would activate a `Pending` one; what
/// `revoke_grant` does to a grant is pinned in `tests/grant_store_codes.rs`.
fn revoked(store: &Recording, grant: &GrantId) -> bool {
    store
        .calls()
        .iter()
        .any(|c| matches!(c, Call::Revoke(g) if g == grant))
}

#[tokio::test]
async fn a_replay_while_the_winner_is_paused_leaves_no_token_and_no_live_grant() {
    let (_idp, h, mut b, store) = setup().await;
    let v = verifier(1);
    let code = code_for(
        &h,
        &mut b,
        &Req::new(WEB.id, WEB_CB, &v).scope("notes:read"),
    )
    .await;
    let form = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None);
    let gate = Arc::new(Gate::default());
    store.hold_next_fresh_take(gate.clone());
    let winner = {
        let router = h.router.clone();
        let form = form.clone();
        tokio::spawn(async move { post_token(&router, &form, &[]).await })
    };
    gate.entered().await;
    let grant = reserved(&store);
    // The replay runs to completion while the winner sits between the
    // take and its activation.
    let replay = post_token(&h.router, &form, &[]).await;
    assert_eq!(replay.status, 400);
    assert_eq!(replay.error().as_deref(), Some("invalid_grant"));
    assert!(store
        .calls()
        .iter()
        .any(|c| matches!(c, Call::Revoke(g) if *g == grant)));
    gate.release();
    let winner = winner.await.unwrap();
    assert_eq!(winner.status, 400, "{}", winner.text());
    assert_eq!(winner.error().as_deref(), Some("invalid_grant"));
    assert!(
        winner.json().get("access_token").is_none(),
        "no token is sent"
    );
    assert!(store
        .calls()
        .iter()
        .any(|c| matches!(c, Call::Activate(g, GrantActivation::Revoked) if *g == grant)));
    assert!(revoked(&store, &grant), "no live grant remains");
}

#[tokio::test]
async fn a_replay_after_the_winner_has_its_token_revokes_the_grant() {
    let (_idp, h, mut b, store) = setup().await;
    let v = verifier(2);
    let code = code_for(
        &h,
        &mut b,
        &Req::new(WEB.id, WEB_CB, &v).scope("notes:read"),
    )
    .await;
    let form = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None);
    let first = post_token(&h.router, &form, &[]).await;
    assert_eq!(first.status, 200, "{}", first.text());
    let grant = reserved(&store);
    let replay = post_token(&h.router, &form, &[]).await;
    assert_eq!(replay.error().as_deref(), Some("invalid_grant"));
    assert!(replay.json().get("access_token").is_none());
    assert!(revoked(&store, &grant), "RFC 6749, section 4.1.2");
}

#[tokio::test]
async fn of_many_concurrent_redemptions_at_most_one_gets_a_token() {
    let (_idp, h, mut b, store) = setup().await;
    let v = verifier(3);
    let code = code_for(
        &h,
        &mut b,
        &Req::new(WEB.id, WEB_CB, &v).scope("notes:read"),
    )
    .await;
    let form = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None);
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let router = h.router.clone();
            let form = form.clone();
            tokio::spawn(async move { post_token(&router, &form, &[]).await })
        })
        .collect();
    let mut tokens = 0;
    for t in tasks {
        let a = t.await.unwrap();
        match a.status.as_u16() {
            200 => tokens += 1,
            400 => assert_eq!(a.error().as_deref(), Some("invalid_grant")),
            other => panic!("a redemption answered {other}: {}", a.text()),
        }
    }
    assert!(tokens <= 1, "{tokens} tokens from one code");
    let fresh = store
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::TakeCode(_, _, CodeTake::Fresh { .. })))
        .count();
    assert_eq!(fresh, 1, "exactly one take won");
    // Every other redemption found the code redeemed and revoked its grant.
    assert!(revoked(&store, &reserved(&store)));
}
