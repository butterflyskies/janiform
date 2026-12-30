//! `POST {issuer}/token` with `grant_type=refresh_token` (#25 increment
//! 5; design page, "Refresh with rotation"): every refresh rotates (D11),
//! a refresh token is used at most once and a used one revokes its grant,
//! even after it has expired (invariant 20), a revoked or expired grant
//! never yields a token again (21), and the steps run in their order, each
//! position shown beside a refresh that succeeds (44).
//!
//! The model test drives one grant family through random refreshes with
//! the current or an older token, revocations of either token kind, and
//! clock steps, against a model written from the design page's steps, not
//! from the code.
//!
//! Mutants to record once the grant is built (ADR-0003, tier 1): step 3
//! moved after step 4, so an expired used token is answered as merely
//! expired (`a_used_token_presented_after_its_own_expiry_still_revokes_its_grant`,
//! invariant 44); `rotate_refresh`'s used-token arm answering `Unknown`
//! without revoking (`a_used_token_presented_again_revokes_its_grant`,
//! invariant 20); the store's rotation not single-use
//! (`n_refreshes_of_one_token_race_and_exactly_one_succeeds`, invariant 20);
//! step 3 without its bound at the grant's end, so a used token past it
//! is answered as a reuse (`a_used_token_past_its_grants_end_is_not_a_reuse`,
//! invariant 44); the reuse arm of the rotation not holding the entry
//! it answers, or the store answering none
//! (`a_reuse_met_at_the_rotation_is_refused_here_at_once`, invariant 47).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use common::audit::{required, Decide, Sink};
use common::authorize::{whoami_with, Opts, ALICE};
use common::refresh::{
    advance, refresh, refresh_form, refused, revoke, setup, tokens, web_grant, Setup, Tokens, DAY,
    GRANT_TTL, REFRESH_TTL, WEB,
};
use common::token::{members_once, post_token, FILES, MCP};
use common::trace::{assert_events_name_whom_the_records_do, install, Collect};
use janiform::{
    AuditOutcome, AuditPoint, BoxFut, GrantStore, GrantStoreError, MemoryGrantStore, OnFail,
    RefreshIssue, RefreshRotation, TokenDigest,
};
use proptest::prelude::*;

/// A host whose audit records go to an acking sink, so a test can read
/// the reason tags.
async fn audited() -> (Setup, Arc<Sink>) {
    let sink = Sink::acking();
    let s = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        ..Opts::default()
    })
    .await;
    (s, sink)
}

/// The reason tags of the rejected `Token` records, in order.
fn rejected_tags(sink: &Sink) -> Vec<&'static str> {
    sink.summary()
        .into_iter()
        .filter(|(p, o, _)| *p == AuditPoint::Token && *o == AuditOutcome::Rejected)
        .filter_map(|(_, _, r)| r)
        .collect()
}

// ----- Rotation (invariants 20, 44) -----

/// A refresh answers a new access token and a new refresh token, and the
/// one presented is spent: the new one refreshes again (D11).
#[tokio::test]
async fn a_refresh_rotates_and_the_new_token_refreshes_again() {
    // Invariants 20 and 44.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    assert_ne!(second.refresh, first.refresh, "every refresh rotates");
    assert_ne!(second.access, first.access);
    assert_eq!(second.scope, "notes:read");
    assert_eq!(
        whoami_with(&s.h, &second.access).await.map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
    let third = tokens(&refresh(&s.h.router, WEB, &second.refresh).await);
    assert_ne!(third.refresh, second.refresh);
}

/// The token a refresh spent, presented again, revokes the grant: it is
/// refused, and so is the token that replaced it, and the access token
/// that replaced it stops opening the resource (invariants 20, 21).
#[tokio::test]
async fn a_used_token_presented_again_revokes_its_grant() {
    // Invariants 20 and 21.
    let (mut s, sink) = audited().await;
    let first = web_grant(&mut s, 1).await;
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    refused(
        &refresh(&s.h.router, WEB, &first.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(rejected_tags(&sink), ["refresh_reused"]);
    refused(
        &refresh(&s.h.router, WEB, &second.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(whoami_with(&s.h, &second.access).await, Err(401));
}

/// A reuse is the sign of a stolen token, so its event says whose grant it
/// was, as its record does, and so do the events of the code, the refresh
/// and a revocation. Under `AuditMode::DiagnosticOnly` the events are the
/// only trail.
#[tokio::test]
async fn the_events_of_a_grant_name_its_person_as_the_records_do() {
    // Invariant 22.
    let collect = Collect::default();
    let _guard = install(&collect);
    let (mut s, sink) = audited().await;
    let first = web_grant(&mut s, 1).await;
    refresh(&s.h.router, WEB, &first.refresh).await;
    refresh(&s.h.router, WEB, &first.refresh).await;
    let other = web_grant(&mut s, 2).await;
    revoke(&s.h.router, WEB, &other.refresh).await;

    let events: Vec<_> = collect
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e["point"].as_str(), "token" | "revoke"))
        .map(|e| {
            (
                e["point"].clone(),
                e["outcome"].clone(),
                e.get("subject").cloned(),
            )
        })
        .collect();
    let alice = |point: &str, outcome: &str| {
        (
            point.to_string(),
            outcome.to_string(),
            Some(ALICE.to_string()),
        )
    };
    assert_eq!(
        events,
        [
            alice("token", "ok"),
            alice("token", "ok"),
            alice("token", "rejected"),
            alice("token", "ok"),
            alice("revoke", "ok"),
        ]
    );
    assert_events_name_whom_the_records_do(&collect, &sink.records());
}

/// A used token presented after its own expiry still revokes its grant:
/// the reuse check runs before the expiry check (design page, step 3), so
/// a stolen descendant is cut off when the ancestor turns up late.
#[tokio::test]
async fn a_used_token_presented_after_its_own_expiry_still_revokes_its_grant() {
    // Invariants 20 and 44, the boundary case of the model.
    let (mut s, sink) = audited().await;
    let first = web_grant(&mut s, 1).await;
    // Rotated after six days, the descendant lives seven days from then.
    advance(&s.h, 6 * DAY);
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    // Past the first token's own expiry, short of the second's.
    advance(&s.h, DAY + 1);
    refused(
        &refresh(&s.h.router, WEB, &first.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(
        rejected_tags(&sink),
        ["refresh_reused"],
        "answered as a reuse, not as merely expired"
    );
    refused(
        &refresh(&s.h.router, WEB, &second.refresh).await,
        400,
        "invalid_grant",
    );
}

/// An unused token past its own expiry is refused as `invalid_grant` with
/// the plain tag: expiry is not reuse (design page, step 4). A token
/// refreshed one second before its expiry still rotates.
#[tokio::test]
async fn a_refresh_token_is_dead_at_its_own_expiry() {
    // Invariant 44, step 4.
    let (mut s, sink) = audited().await;
    let first = web_grant(&mut s, 1).await;
    advance(&s.h, REFRESH_TTL - 1);
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    advance(&s.h, REFRESH_TTL);
    refused(
        &refresh(&s.h.router, WEB, &second.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(rejected_tags(&sink), ["invalid_grant"]);
}

/// A grant ends at its absolute lifetime, however often it is refreshed:
/// a token refreshed every six days stops at thirty (D6).
#[tokio::test]
async fn a_grant_ends_at_its_absolute_lifetime_however_often_it_is_refreshed() {
    // Invariants 21 and 44.
    let mut s = setup(Opts::default()).await;
    let mut current = web_grant(&mut s, 1).await;
    let mut elapsed = 0;
    while elapsed + 6 * DAY < GRANT_TTL {
        advance(&s.h, 6 * DAY);
        elapsed += 6 * DAY;
        current = tokens(&refresh(&s.h.router, WEB, &current.refresh).await);
    }
    advance(&s.h, GRANT_TTL - elapsed);
    refused(
        &refresh(&s.h.router, WEB, &current.refresh).await,
        400,
        "invalid_grant",
    );
}

/// Past the grant's absolute end a used token is merely dead: it is
/// `invalid_grant` with the plain tag, not a reuse, and revokes nothing,
/// since every token of the grant is dead (D6; design page, step 3). The
/// control, one second before the end: a used token of another grant
/// made at the same time is answered as a reuse and revokes its grant.
#[tokio::test]
async fn a_used_token_past_its_grants_end_is_not_a_reuse() {
    // Invariants 20 and 44 (D6).
    let (mut s, sink) = audited().await;
    let control = web_grant(&mut s, 1).await;
    let ended = web_grant(&mut s, 2).await;
    tokens(&refresh(&s.h.router, WEB, &control.refresh).await);
    tokens(&refresh(&s.h.router, WEB, &ended.refresh).await);
    advance(&s.h, GRANT_TTL - 1);
    refused(
        &refresh(&s.h.router, WEB, &control.refresh).await,
        400,
        "invalid_grant",
    );
    advance(&s.h, 1);
    refused(
        &refresh(&s.h.router, WEB, &ended.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(
        rejected_tags(&sink),
        ["refresh_reused", "invalid_grant"],
        "a second before the end a reuse; at the end merely dead"
    );
    let control_view =
        s.h.grants
            .refresh(&TokenDigest::of(&control.refresh))
            .await
            .unwrap();
    assert!(
        control_view.as_ref().is_none_or(|v| v.revoked),
        "control: the reuse revoked its grant: {control_view:?}"
    );
    let ended_view =
        s.h.grants
            .refresh(&TokenDigest::of(&ended.refresh))
            .await
            .unwrap();
    assert!(
        ended_view.as_ref().is_none_or(|v| !v.revoked),
        "past its end nothing was revoked: {ended_view:?}"
    );
}

/// A grant store whose `refresh` read, while `stale` is set, reports the
/// token unused: the read a request made before another request rotated
/// the token, so the rotation itself is the step that meets the reuse.
#[derive(Default)]
struct StaleRead {
    inner: MemoryGrantStore,
    stale: AtomicBool,
}

impl GrantStore for StaleRead {
    fn use_assertion<'a>(
        &'a self,
        client: &'a janiform::ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<janiform::AssertionUse, GrantStoreError>> {
        self.inner.use_assertion(client, jti, exp, now)
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a janiform::IssuanceShare,
        limit: &'a janiform::IssuanceLimit,
        instance: &'a janiform::InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<janiform::IssuanceCharge, GrantStoreError>> {
        self.inner.charge_issuance(share, limit, instance, now)
    }

    crate::delegate_code_ops!(inner);

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        Box::pin(async move {
            let view = self.inner.refresh(digest).await?;
            let stale = self.stale.load(Ordering::SeqCst);
            Ok(view.map(|v| janiform::RefreshView {
                used: v.used && !stale,
                ..v
            }))
        })
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        self.inner.rotate_refresh(presented, next, now, live_until)
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        self.inner.issue_service(issuer, subject, live_until)
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<janiform::SubjectRevocation, GrantStoreError>> {
        self.inner.revoke_subject(issuer, subject, now)
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a janiform::ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<janiform::Revocation>, GrantStoreError>> {
        self.inner.revoke_client(client, now)
    }

    fn revoke_token<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner.revoke_token(issuer, jti, until, now)
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<janiform::RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<janiform::RevocationPage, GrantStoreError>> {
        self.inner.revocations_since(cursor, now)
    }
}

/// A reuse met by the rotation, not by the read (another request rotated
/// in between), revokes the grant, and the instance that met it refuses
/// the grant's access tokens from the next request on: the entry comes
/// back with the rotation's answer and is held at once (invariant 47).
/// Nothing polls in this test, so a grant entry held only in the store
/// would leave the access token open here until its `exp`.
#[tokio::test]
async fn a_reuse_met_at_the_rotation_is_refused_here_at_once() {
    // Invariants 20 and 47.
    let store = Arc::new(StaleRead::default());
    let sink = Sink::acking();
    let mut s = setup(Opts {
        grants: Some(store.clone()),
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        ..Opts::default()
    })
    .await;
    let first = web_grant(&mut s, 1).await;
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    assert!(whoami_with(&s.h, &second.access).await.is_ok(), "control");
    store.stale.store(true, Ordering::SeqCst);
    refused(
        &refresh(&s.h.router, WEB, &first.refresh).await,
        400,
        "invalid_grant",
    );
    assert_eq!(rejected_tags(&sink), ["refresh_reused"]);
    assert_eq!(whoami_with(&s.h, &second.access).await, Err(401));
}

// ----- The steps' positions (invariant 44) -----

/// Step 1 before step 2: a refresh whose client authentication fails is
/// `invalid_client`, and the token it carried is not spent.
#[tokio::test]
async fn a_failed_client_authentication_leaves_the_token_unspent() {
    // Invariant 44, step 1.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    let a = post_token(
        &s.h.router,
        &refresh_form(WEB, &first.refresh, None, None),
        &[("authorization", "Basic d2ViOg==")],
    )
    .await;
    refused(&a, 401, "invalid_client");
    // RFC 6749, section 5.2: the scheme the client used.
    assert_eq!(
        a.header("www-authenticate"),
        Some(r#"Basic realm="janiform""#)
    );
    tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
}

/// Step 2: another client's token is `invalid_grant`, and neither spends
/// nor revokes it: its own client still refreshes it.
#[tokio::test]
async fn another_clients_token_is_invalid_grant_and_left_as_it_was() {
    // Invariants 20 and 44, step 2.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    refused(
        &refresh(&s.h.router, common::refresh::DESKTOP, &first.refresh).await,
        400,
        "invalid_grant",
    );
    tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
}

/// Step 2: an unknown token, and one of a revoked grant, are
/// `invalid_grant`.
#[tokio::test]
async fn an_unknown_token_and_one_of_a_revoked_grant_are_invalid_grant() {
    // Invariants 21 and 44, step 2.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    refused(
        &refresh(&s.h.router, WEB, "not-a-token-janiform-issued").await,
        400,
        "invalid_grant",
    );
    let second = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    common::refresh::revoked_answer(&revoke(&s.h.router, WEB, &second.refresh).await);
    refused(
        &refresh(&s.h.router, WEB, &second.refresh).await,
        400,
        "invalid_grant",
    );
}

/// Step 4 before step 5: an expired token asking a wider scope is
/// `invalid_grant`, not `invalid_scope`.
#[tokio::test]
async fn an_expired_token_is_refused_before_its_scope_is_read() {
    // Invariant 44, steps 4 and 5.
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    advance(&s.h, REFRESH_TTL);
    let a = post_token(
        &s.h.router,
        &refresh_form(WEB, &first.refresh, Some("calendar:read"), None),
        &[],
    )
    .await;
    refused(&a, 400, "invalid_grant");
}

/// Step 5: a refresh never widens a grant. A scope beyond the grant's is
/// `invalid_scope`, another resource `invalid_target`, and neither spends
/// the token; a narrower scope is granted.
#[tokio::test]
async fn a_refresh_never_widens_its_grant_and_a_refusal_leaves_the_token_unspent() {
    // Invariants 6 and 44, step 5.
    let mut s = setup(Opts::default()).await;
    let first = common::refresh::grant_of(
        &mut s,
        common::refresh::DESKTOP,
        common::refresh::DESKTOP_CB,
        1,
        "notes:read calendar:read",
    )
    .await;
    let desktop = common::refresh::DESKTOP;
    let wider = post_token(
        &s.h.router,
        &refresh_form(desktop, &first.refresh, Some("notes:read admin"), None),
        &[],
    )
    .await;
    refused(&wider, 400, "invalid_scope");
    let elsewhere = post_token(
        &s.h.router,
        &refresh_form(desktop, &first.refresh, None, Some(FILES)),
        &[],
    )
    .await;
    refused(&elsewhere, 400, "invalid_target");
    let narrower = post_token(
        &s.h.router,
        &refresh_form(desktop, &first.refresh, Some("notes:read"), Some(MCP)),
        &[],
    )
    .await;
    assert_eq!(tokens(&narrower).scope, "notes:read");
}

/// A refresh that asks for less narrows its own access token, not the
/// grant: the refresh token it answers has the scope of the one presented
/// (RFC 6749, section 6), so the next refresh, with no `scope`, gets the
/// grant's whole scope back.
#[tokio::test]
async fn a_refresh_token_from_a_narrower_refresh_keeps_the_grants_scope() {
    // Invariants 6 and 44, step 5.
    let mut s = setup(Opts::default()).await;
    let desktop = common::refresh::DESKTOP;
    let first = common::refresh::grant_of(
        &mut s,
        desktop,
        common::refresh::DESKTOP_CB,
        1,
        "notes:read calendar:read",
    )
    .await;
    let narrower = tokens(
        &post_token(
            &s.h.router,
            &refresh_form(desktop, &first.refresh, Some("notes:read"), None),
            &[],
        )
        .await,
    );
    assert_eq!(narrower.scope, "notes:read");
    let next = tokens(&refresh(&s.h.router, desktop, &narrower.refresh).await);
    assert_eq!(next.scope, "notes:read calendar:read");
}

// ----- The request and the answer -----

/// `refresh_token` is REQUIRED (RFC 6749, section 6): a refresh that
/// leaves it out, or sends it empty, is `invalid_request`. The same form
/// with the token refreshes.
#[tokio::test]
async fn a_refresh_without_its_refresh_token_is_invalid_request() {
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    let mut without = refresh_form(WEB, &first.refresh, None, None);
    without.retain(|(name, _)| name != "refresh_token");
    refused(
        &post_token(&s.h.router, &without, &[]).await,
        400,
        "invalid_request",
    );
    refused(&refresh(&s.h.router, WEB, "").await, 400, "invalid_request");
    tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
}

/// A refresh's answer names each member once (RFC 6749, section 3.2), the
/// refresh token among them.
#[tokio::test]
async fn a_refresh_answer_names_each_member_once() {
    let mut s = setup(Opts::default()).await;
    let first = web_grant(&mut s, 1).await;
    let a = refresh(&s.h.router, WEB, &first.refresh).await;
    assert_eq!(a.status, 200, "{}", a.text());
    assert_eq!(
        members_once(&a.body).unwrap(),
        [
            "access_token",
            "expires_in",
            "refresh_token",
            "scope",
            "token_type"
        ]
    );
}

// ----- Concurrency (invariant 20) -----

/// N refreshes of one token race from parallel threads: exactly one gets
/// tokens, and the grant is then revoked, so the winner's new token is
/// refused too (design page, increment 5: "N refreshes of one token race
/// and exactly one succeeds and the grant is then revoked").
#[test]
fn n_refreshes_of_one_token_race_and_exactly_one_succeeds() {
    // Invariant 20 (tier 1).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut s = rt.block_on(setup(Opts::default()));
    let first = rt.block_on(web_grant(&mut s, 1));
    let n = 8;
    let barrier = Arc::new(std::sync::Barrier::new(n));
    let threads: Vec<_> = (0..n)
        .map(|_| {
            let router = s.h.router.clone();
            let token = first.refresh.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                barrier.wait();
                rt.block_on(refresh(&router, WEB, &token))
            })
        })
        .collect();
    let answers: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let won: Vec<Tokens> = answers
        .iter()
        .filter(|a| a.status == 200)
        .map(tokens)
        .collect();
    assert_eq!(won.len(), 1, "exactly one refresh rotates");
    for a in answers.iter().filter(|a| a.status != 200) {
        refused(a, 400, "invalid_grant");
    }
    let after = rt.block_on(refresh(&s.h.router, WEB, &won[0].refresh));
    refused(&after, 400, "invalid_grant");
    assert_eq!(rt.block_on(whoami_with(&s.h, &won[0].access)), Err(401));
}

// ----- The grant-family model (invariants 20, 21, 44) -----

/// One step of a client and its host.
#[derive(Debug, Clone)]
enum Op {
    /// Refresh with the token at this index of those issued, modulo
    /// their number: the current one or an older, used one.
    Refresh(usize),
    /// Revoke the current refresh token at `/revoke`.
    RevokeRefresh,
    /// Revoke the latest access token at `/revoke`.
    RevokeAccess,
    /// Present the latest access token at the resource.
    Use,
    /// Move the host clock forward this many seconds.
    Advance(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0usize..8).prop_map(Op::Refresh),
        1 => Just(Op::RevokeRefresh),
        1 => Just(Op::RevokeAccess),
        2 => Just(Op::Use),
        2 => prop::sample::select(vec![1, 299, 300, 3_600, 6 * DAY, REFRESH_TTL])
            .prop_map(Op::Advance),
    ]
}

/// The design page's rules for one grant, written from "Refresh with
/// rotation" and "Revocation", not from the code.
struct Model {
    /// The time since the grant was activated.
    now: u64,
    /// Each refresh token issued: its expiry, and whether it was used.
    refresh: Vec<(u64, bool)>,
    /// The latest access token's expiry, and whether it was revoked.
    access: (u64, bool),
    /// The grant is revoked (reuse, or `/revoke` with a refresh token).
    revoked: bool,
}

const ACCESS_TTL: u64 = common::token::TTL;

impl Model {
    fn new() -> Self {
        Self {
            now: 0,
            refresh: vec![(REFRESH_TTL, false)],
            access: (ACCESS_TTL, false),
            revoked: false,
        }
    }

    /// Steps 2 to 6 for the token at `i`: whether it rotates.
    fn refresh(&mut self, i: usize) -> bool {
        let (expires, used) = self.refresh[i];
        // Step 2: a revoked grant's token is refused. Past the grant's
        // absolute end no token of it is live either (D6).
        if self.revoked || self.now >= GRANT_TTL {
            return false;
        }
        // Step 3, before the expiry: a used token revokes the grant.
        if used {
            self.revoked = true;
            return false;
        }
        // Step 4.
        if self.now >= expires {
            return false;
        }
        self.refresh[i].1 = true;
        self.refresh
            .push(((self.now + REFRESH_TTL).min(GRANT_TTL), false));
        self.access = (self.now + ACCESS_TTL, false);
        true
    }

    /// Whether the latest access token opens the resource: unexpired,
    /// not revoked by `jti`, its grant not revoked.
    fn usable(&self) -> bool {
        self.now < self.access.0 && !self.access.1 && !self.revoked
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, ..ProptestConfig::default() })]

    /// Every answer of a random sequence matches the model.
    #[test]
    fn a_grant_family_matches_the_model(ops in prop::collection::vec(op(), 1..24)) {
        // Invariants 20, 21 and 44 (tier 1).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut s = setup(Opts::default()).await;
            let first = web_grant(&mut s, 1).await;
            let mut issued = vec![first.refresh.clone()];
            let mut access = first.access.clone();
            let mut m = Model::new();
            for (n, op) in ops.iter().enumerate() {
                match op {
                    Op::Refresh(i) => {
                        let i = i % issued.len();
                        let a = refresh(&s.h.router, WEB, &issued[i]).await;
                        if m.refresh(i) {
                            let t = tokens(&a);
                            issued.push(t.refresh);
                            access = t.access;
                        } else {
                            refused(&a, 400, "invalid_grant");
                        }
                    }
                    Op::RevokeRefresh => {
                        let current = issued.last().unwrap().clone();
                        common::refresh::revoked_answer(
                            &revoke(&s.h.router, WEB, &current).await,
                        );
                        m.revoked = true;
                    }
                    Op::RevokeAccess => {
                        common::refresh::revoked_answer(
                            &revoke(&s.h.router, WEB, &access).await,
                        );
                        m.access.1 = true;
                    }
                    Op::Use => {
                        let got = whoami_with(&s.h, &access).await.is_ok();
                        assert_eq!(got, m.usable(), "step {n}: {op:?}");
                    }
                    Op::Advance(secs) => {
                        advance(&s.h, *secs);
                        m.now += secs;
                    }
                }
            }
        });
    }
}
