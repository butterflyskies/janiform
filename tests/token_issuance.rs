//! The token endpoint's issuance limit (D12a, D35, janiform#43): where a
//! token request is charged, what a charge over the limit answers, and
//! that the deployment's bucket and each client's share both hold,
//! through the real endpoint and `MemoryGrantStore`.
//!
//! It holds these properties, each in the test of its name:
//!
//! - a request is charged once it authenticates as a client: after the
//!   assertion's signature, `aud`, `exp` and `nbf` checks, so a forged,
//!   expired or not yet valid assertion is never charged, and before
//!   `use_assertion`, so a replayed one is charged, and then refused;
//! - a request is charged once, whatever it then asks for;
//! - one client cannot spend more than its share, while others still can;
//!   the deployment's bucket caps every client together;
//! - the buckets refill on the host clock, and a refused charge takes
//!   nothing, from either bucket, and records no `jti`;
//! - over the limit, `/token` answers 503 with `Retry-After` in whole
//!   seconds, rounded up, and no body, and writes one `Rejected` record
//!   tagged `issuance_limit`;
//! - a host that configures nothing gets the default limit: 100 requests
//!   at once per client, 1,000 for the deployment.
//!
//! The limit used below unless a test says otherwise: rate 1 a second,
//! capacity 4, and a share of one half, so each client holds 2 and
//! regains one every 2 s, and the deployment holds 4 and regains one a
//! second. Every expected value is worked out from those numbers here,
//! never read back from janiform.
//!
//! Mutants this file is to fail under (ADR-0003), in brackets their names
//! in `scripts/mutants-token.sh`, the one list:
//! - D35, the limit ignored (`d35-no-limit`): `Err(Failure::Limited(retry_after))` became `Ok(())` in `charge`, `src/token.rs`, so an exhausted charge passes;
//! - D35, the charge before the `jti` checks (`d35-charge-before-jti`): the `charge(..)` line moved above `let jti = ..` in `src/token.rs`, so a request with no `jti`, or one over 256 bytes, is charged;
//! - D35, no dispute, never giving way, giving way without emptying (`d35-dispute-off`, `d35-never-give-way`, `d35-full-at-kept`, with `tests/grant_store.rs`): one instance with its clock an hour ahead holds the others off until real time catches up;
//! - D35, the share ignored (`d35-no-share`): the client's bucket fitted against `&limit.deployment` instead of `&limit.client` in `src/grants.rs` (also in `tests/grant_store.rs`);
//! - D35, a refusal takes from the deployment (`d35-refusal-takes`): the `Exhausted` arm in `src/grants.rs` writes the deployment's `full_at` when the deployment fit (also in `tests/grant_store.rs`);
//! - D35, a failed charge passes (`d35-charge-error-open`): the grant store error arm of `charge` became `Ok(())` in `src/token.rs`, so a store whose buckets are down issues tokens without limit;
//! - D35, `Retry-After` rounded down (`d35-retry-floor`): `+ u64::from(retry_after.subsec_nanos() > 0)` removed in `src/token.rs` (also the unit test `a_retry_after_is_whole_seconds_rounded_up_and_at_least_1`).
//!
//! Where the charge sits is pinned by tests:
//! `a_forged_expired_or_premature_assertion_is_never_charged` fails if it
//! moves before the signature, claim or `jti` checks (the last of these
//! moves is the mutant above), and
//! `a_verified_request_is_charged_once_before_its_jti_is_used` if it moves
//! after `use_assertion` or out of `authenticate`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, GrantStore, IssuanceCharge, ManualClock, MemoryGrantStore,
    OnFail,
};
use serde_json::json;

use common::audit::{required, Decide, Sink};
use common::token::{
    assertion, claims, form, header, host, known, post_token, router_with_limit, sign,
    stranger_key, t0, Answer, CountingGrantStore, FailingGrantStore, Known, Limit, MCP, T0,
};

/// Rate 1 a second, capacity 4, a share of one half: each client holds 2
/// and regains one every 2 s; the deployment holds 4 and regains one a
/// second.
const LIMIT: Limit = Limit {
    rate: 1,
    capacity: 4,
    share: (1, 2),
};

/// A router at [`t0`] with [`LIMIT`], on `grants`, and its clock.
async fn limited(k: &[Known], grants: Arc<dyn GrantStore>) -> (axum::Router, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(t0()));
    let router =
        router_with_limit(k, AuditMode::DiagnosticOnly, clock.clone(), grants, LIMIT).await;
    (router, clock)
}

/// A token request of client `c` with a fresh assertion `jti`, made at
/// [`T0`] and good for 60 s.
async fn ask(router: &axum::Router, c: &Known, jti: &str) -> Answer {
    let resource = c.resources[0];
    post_token(router, &form(&assertion(c, jti, T0), resource, None), &[]).await
}

/// The answer over the limit: 503, `Retry-After` of `secs`, no body, and
/// the token endpoint's no-store headers.
fn assert_limited(got: &Answer, secs: &str, what: &str) {
    assert_eq!(
        got.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{what}: {}",
        got.text()
    );
    assert_eq!(got.header("retry-after"), Some(secs), "{what}");
    assert!(got.body.is_empty(), "{what}: no body, {}", got.text());
    assert_eq!(got.header("cache-control"), Some("no-store"), "{what}");
    assert_eq!(got.header("pragma"), Some("no-cache"), "{what}");
}

fn assert_ok(got: &Answer, what: &str) {
    assert_eq!(got.status, StatusCode::OK, "{what}: {}", got.text());
}

/// Assertions that fail the checks before the charge, each 401
/// `invalid_client`, charge nothing and reach no `use_assertion`: a
/// signature by another key, a wrong `aud`, an `exp` at the host clock,
/// an `nbf` after it, an unknown client, and a `jti` missing or over 256
/// bytes (checked before the charge, so a request no store could record
/// spends nothing). The control, a correct
/// assertion, is charged once.
#[tokio::test]
async fn a_forged_expired_or_premature_assertion_is_never_charged() {
    let k = known();
    let c = &k[0];
    let store = Arc::new(CountingGrantStore::default());
    let (router, _clock) = limited(&k, store.clone()).await;

    let forged = sign(
        &header(&c.key),
        &claims(c.id, "forged", T0),
        &stranger_key(),
    );
    let mut aud = claims(c.id, "aud", T0);
    aud["aud"] = json!("https://other.test/oauth");
    let mut expired = claims(c.id, "expired", T0);
    expired["exp"] = json!(T0);
    let mut premature = claims(c.id, "premature", T0);
    premature["nbf"] = json!(T0 + 1);
    let unknown = claims("nobody", "unknown", T0);
    let mut no_jti = claims(c.id, "unused", T0);
    no_jti.as_object_mut().unwrap().remove("jti");
    let long_jti = claims(c.id, &"j".repeat(257), T0);
    let bad = [
        ("a signature by another key", forged),
        ("a wrong aud", sign(&header(&c.key), &aud, &c.key)),
        (
            "exp at the host clock",
            sign(&header(&c.key), &expired, &c.key),
        ),
        (
            "nbf after the host clock",
            sign(&header(&c.key), &premature, &c.key),
        ),
        ("an unknown client", sign(&header(&c.key), &unknown, &c.key)),
        ("no jti", sign(&header(&c.key), &no_jti, &c.key)),
        (
            "a jti of 257 bytes",
            sign(&header(&c.key), &long_jti, &c.key),
        ),
    ];
    // More refusals than any bucket holds: had any been charged, the
    // control below would find the client's share spent.
    for _ in 0..3 {
        for (what, a) in &bad {
            let got = post_token(&router, &form(a, MCP, None), &[]).await;
            assert_eq!(got.status, StatusCode::UNAUTHORIZED, "{what}");
            assert_eq!(got.error().as_deref(), Some("invalid_client"), "{what}");
        }
    }
    assert_eq!(
        store.calls(),
        Vec::<String>::new(),
        "nothing reached the store"
    );

    assert_ok(&ask(&router, c, "control").await, "the control");
    assert_eq!(
        store.charged(),
        vec![("indexer".to_string(), IssuanceCharge::Charged)]
    );
}

/// A request whose assertion verifies is charged exactly once, before its
/// `jti` is recorded, whether it is then issued a token or refused for
/// what it asks: here, a scope its client is not allowed.
#[tokio::test]
async fn a_verified_request_is_charged_once_before_its_jti_is_used() {
    let k = known();
    let c = &k[0];
    let store = Arc::new(CountingGrantStore::default());
    let (router, _clock) = limited(&k, store.clone()).await;
    assert_ok(&ask(&router, c, "j1").await, "a token");
    let not_allowed = form(&assertion(c, "j2", T0), MCP, Some("admin"));
    let got = post_token(&router, &not_allowed, &[]).await;
    assert_eq!(got.error().as_deref(), Some("invalid_scope"));
    assert_eq!(
        store.calls(),
        ["charge indexer", "use j1", "charge indexer", "use j2"]
    );
}

/// A replayed assertion passes every check before the charge, so each
/// replay is charged to its client's share, and then refused by
/// `use_assertion`. Replays spend that client's share and no other's:
/// once it is spent, the replay, and the client's own fresh assertions,
/// get 503 until it refills, while another client is still issued tokens.
#[tokio::test]
async fn a_replay_is_charged_then_refused_and_spends_only_its_clients_share() {
    let k = known();
    let (victim, other) = (&k[0], &k[1]);
    let store = Arc::new(CountingGrantStore::default());
    let (router, clock) = limited(&k, store.clone()).await;
    let captured = form(&assertion(victim, "captured", T0), MCP, None);

    assert_ok(&post_token(&router, &captured, &[]).await, "the first use");
    let replay = post_token(&router, &captured, &[]).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED, "{}", replay.text());
    assert_eq!(replay.error().as_deref(), Some("invalid_client"));
    assert_eq!(
        store.calls(),
        [
            "charge indexer",
            "use captured",
            "charge indexer",
            "use captured"
        ],
        "the replay is charged, then refused by use_assertion"
    );
    // The share of 2 is spent: the next replay, and the client's own new
    // assertion, wait 2 s for it; the store is not asked about either jti.
    assert_limited(
        &post_token(&router, &captured, &[]).await,
        "2",
        "a third replay",
    );
    assert_limited(&ask(&router, victim, "own").await, "2", "the victim's own");
    assert_eq!(store.asked(), ["captured", "captured"]);
    // Another client is not held back.
    assert_ok(&ask(&router, other, "r1").await, "another client");
    // Once the share refills, the victim's own assertion is accepted; it
    // was refused before its jti was recorded, so it is not a replay.
    clock.set(t0() + Duration::from_secs(2));
    assert_ok(&ask(&router, victim, "own").await, "after the refill");
}

/// One client spends its share of 2; its third request is refused, 503,
/// `Retry-After: 2`; a second client is still issued tokens from the
/// deployment's bucket.
#[tokio::test]
async fn one_client_cannot_spend_more_than_its_share_while_others_still_can() {
    let k = known();
    let (a, b) = (&k[0], &k[1]);
    let (router, _clock) = limited(&k, Arc::new(MemoryGrantStore::default())).await;
    assert_ok(&ask(&router, a, "a1").await, "a1");
    assert_ok(&ask(&router, a, "a2").await, "a2");
    assert_limited(&ask(&router, a, "a3").await, "2", "a3, over a's share");
    assert_ok(&ask(&router, b, "b1").await, "b1");
    assert_ok(&ask(&router, b, "b2").await, "b2");
}

/// Three clients with whole shares: the deployment's 4 go to the first
/// two, and the third, which has spent nothing, waits 1 s for the
/// deployment.
#[tokio::test]
async fn the_deployment_bucket_caps_all_clients_together() {
    let k = known();
    let (a, b, c) = (&k[0], &k[1], &k[3]);
    let (router, _clock) = limited(&k, Arc::new(MemoryGrantStore::default())).await;
    for (who, jti) in [(a, "a1"), (a, "a2"), (b, "b1"), (b, "b2")] {
        assert_ok(&ask(&router, who, jti).await, jti);
    }
    assert_limited(&ask(&router, c, "c1").await, "1", "the deployment is spent");
}

/// The buckets refill on the host clock, never the system's: a client
/// that spent its share at `T0` regains one 2 s later on the host clock,
/// not one nanosecond earlier; `Retry-After` rounds what is left up to
/// whole seconds: 1.5 s is 2, and one nanosecond is 1.
#[tokio::test]
async fn the_buckets_refill_on_the_host_clock() {
    let k = known();
    let a = &k[0];
    let (router, clock) = limited(&k, Arc::new(MemoryGrantStore::default())).await;
    assert_ok(&ask(&router, a, "a1").await, "a1");
    assert_ok(&ask(&router, a, "a2").await, "a2");
    clock.set(t0() + Duration::from_millis(500));
    assert_limited(&ask(&router, a, "a3").await, "2", "0.5 s on, 1.5 s left");
    clock.set(t0() + Duration::from_secs(1));
    assert_limited(&ask(&router, a, "a3").await, "1", "1 s on, 1 s left");
    clock.set(t0() + Duration::from_secs(2) - Duration::from_nanos(1));
    assert_limited(&ask(&router, a, "a3").await, "1", "1 ns short");
    clock.set(t0() + Duration::from_secs(2));
    assert_ok(&ask(&router, a, "a3").await, "2 s on");
    // Spent again: one more 2 s on.
    assert_limited(&ask(&router, a, "a4").await, "2", "spent again");
}

/// Refused charges take nothing. The first client spends its share, then
/// is refused ten times; the second still gets the deployment's other 2,
/// which it would not had a refusal taken from the deployment; then the
/// deployment is exactly spent, and a third client is refused.
#[tokio::test]
async fn a_refused_charge_takes_nothing() {
    let k = known();
    let (a, b, c) = (&k[0], &k[1], &k[3]);
    let store = Arc::new(CountingGrantStore::default());
    let (router, _clock) = limited(&k, store.clone()).await;
    assert_ok(&ask(&router, a, "a1").await, "a1");
    assert_ok(&ask(&router, a, "a2").await, "a2");
    for i in 0..10 {
        assert_limited(&ask(&router, a, &format!("x{i}")).await, "2", "a, refused");
    }
    assert_ok(&ask(&router, b, "b1").await, "b1");
    assert_ok(&ask(&router, b, "b2").await, "b2");
    assert_limited(&ask(&router, c, "c1").await, "1", "the deployment is spent");
    // No refused request recorded its jti.
    assert_eq!(store.asked(), ["a1", "a2", "b1", "b2"]);
}

/// A host that configures nothing gets the default limit, written out
/// here: each client holds 100 requests and regains one every 100 ms, so
/// its 101st at one instant is refused with `Retry-After: 1` (100 ms,
/// rounded up), while another client, with the deployment's 1,000, is
/// still issued tokens.
#[tokio::test]
async fn the_default_limit_applies_when_nothing_is_configured() {
    let k = known();
    let (a, b) = (&k[0], &k[1]);
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    for i in 0..100 {
        assert_ok(&ask(&h.router, a, &format!("d{i}")).await, &format!("d{i}"));
    }
    assert_limited(&ask(&h.router, a, "d100").await, "1", "the 101st");
    assert_ok(&ask(&h.router, b, "b1").await, "another client");
    h.clock.set(t0() + Duration::from_millis(100));
    assert_ok(&ask(&h.router, a, "d100").await, "100 ms on");
}

/// A refusal over the limit writes one `Rejected` record tagged
/// `issuance_limit`, with no client, as every refusal before
/// `use_assertion` has finished authentication; and a host `Reject` of a
/// failed write replaces the 503 with its own status.
#[tokio::test]
async fn a_refusal_over_the_limit_is_audited_as_issuance_limit() {
    let k = known();
    let a = &k[0];
    let sink = Sink::acking();
    let router = router_with_limit(
        &k,
        required(&sink, &Decide::new(OnFail::Proceed)),
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemoryGrantStore::default()),
        LIMIT,
    )
    .await;
    assert_ok(&ask(&router, a, "a1").await, "a1");
    assert_ok(&ask(&router, a, "a2").await, "a2");
    assert_limited(&ask(&router, a, "a3").await, "2", "a3");
    let records = sink.records();
    assert_eq!(records.len(), 3, "{records:?}");
    let r = &records[2];
    assert_eq!(r.point, AuditPoint::Token);
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("issuance_limit"))
    );
    assert_eq!(r.client_id, None);
    assert_eq!(r.grant_type, Some("client_credentials"));

    let reject = router_with_limit(
        &k,
        required(
            &Sink::failing(),
            &Decide::new(OnFail::Reject(StatusCode::FORBIDDEN)),
        ),
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemoryGrantStore::default()),
        Limit {
            rate: 1,
            capacity: 1,
            share: (1, 1),
        },
    )
    .await;
    // The first request's Ok record fails too and is rejected: no token.
    assert_eq!(ask(&reject, a, "r1").await.status, StatusCode::FORBIDDEN);
    let got = ask(&reject, a, "r2").await;
    assert_eq!(got.status, StatusCode::FORBIDDEN, "the host's status");
    assert_eq!(got.header("retry-after"), None);
}

/// A charge the grant store cannot make fails the request closed: 500
/// with no body, one `Error` record tagged `grant_store`, never a token
/// and never a 503. The store's `use_assertion` works here, so a request
/// that went on past the failed charge would be issued a token: the
/// assertion's `jti` is never asked about.
#[tokio::test]
async fn a_failing_charge_is_a_500_not_a_refusal_and_never_a_token() {
    let k = known();
    let sink = Sink::acking();
    let store = Arc::new(FailingGrantStore::charge_fails());
    let router = router_with_limit(
        &k,
        required(&sink, &Decide::new(OnFail::Proceed)),
        Arc::new(ManualClock::new(t0())),
        store.clone(),
        LIMIT,
    )
    .await;
    let got = ask(&router, &k[0], "f1").await;
    assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(got.body.is_empty(), "{}", got.text());
    assert_eq!(
        sink.summary(),
        vec![(AuditPoint::Token, AuditOutcome::Error, Some("grant_store"))]
    );
    assert_eq!(
        store.uses.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "use_assertion is never reached"
    );
}

/// A token request of client `c` with a fresh assertion `jti`, made at
/// `secs` after the epoch.
async fn ask_at(router: &axum::Router, c: &Known, jti: &str, secs: u64) -> Answer {
    post_token(
        router,
        &form(&assertion(c, jti, secs), c.resources[0], None),
        &[],
    )
    .await
}

/// Two instances on one store, one with its clock an hour ahead. Its
/// charges are served on its clock and move the store's clock an hour
/// on; the instance with the correct clock is then disputed, 503 with
/// `Retry-After` counting down the 60 s dispute, while the far one keeps
/// charging. 60 s into a dispute begun after the far one's last charge,
/// the store gives way,
/// and the correct instance is served after one interval: not refused
/// until real time reaches the far clock's hour, and nothing restarted.
#[tokio::test]
async fn an_instance_with_its_clock_far_ahead_holds_the_others_off_only_while_it_charges() {
    let k = known();
    let (a, b, c) = (&k[0], &k[1], &k[3]);
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let far_clock = Arc::new(ManualClock::new(t0() + Duration::from_secs(3600)));
    let far = router_with_limit(
        &k,
        AuditMode::DiagnosticOnly,
        far_clock.clone(),
        grants.clone(),
        LIMIT,
    )
    .await;
    let clock = Arc::new(ManualClock::new(t0()));
    let near = router_with_limit(&k, AuditMode::DiagnosticOnly, clock.clone(), grants, LIMIT).await;
    let far_at = T0 + 3600;
    for (who, jti) in [(a, "f1"), (a, "f2"), (b, "f3"), (b, "f4")] {
        assert_ok(&ask_at(&far, who, jti, far_at).await, jti);
    }
    assert_limited(&ask_at(&near, c, "n1", T0).await, "60", "disputed");
    clock.set(t0() + Duration::from_secs(30));
    assert_limited(&ask_at(&near, c, "n2", T0 + 30).await, "30", "30 s left");
    // The far instance charges again, 40 s on its clock: the dispute
    // starts over.
    far_clock.set(t0() + Duration::from_secs(3640));
    assert_ok(
        &ask_at(&far, a, "f5", far_at + 40).await,
        "the far one, again",
    );
    clock.set(t0() + Duration::from_secs(60));
    assert_limited(&ask_at(&near, c, "n3", T0 + 60).await, "60", "started over");
    // 60 s with no charge from the far one: the store gives way. The
    // deployment is empty at 120 s, so 1 s more, then served.
    clock.set(t0() + Duration::from_secs(120));
    assert_limited(&ask_at(&near, c, "n4", T0 + 120).await, "1", "given way");
    clock.set(t0() + Duration::from_secs(121));
    assert_ok(&ask_at(&near, c, "n5", T0 + 121).await, "served");
}
