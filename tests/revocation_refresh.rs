//! The revocation list's refresher (#71, Decision 1): two handles over one
//! grant store and one key store stand for two instances; a revocation
//! made through one reaches the other's validators at the other's next
//! tick when its refresher runs, and is accepted there until the token's
//! `exp` when it has refreshed once and stopped (invariant 47). A handle
//! never refreshed refuses every valid token 503, in either choice of
//! `StaleRevocations`. The handle gives one refresher at a time, and
//! `revocations_ready` resolves once its refresher has read the store.
//!
//! The hosts of `common::token` are refreshed once at construction,
//! unless built by `host_stale` or `host_on_unrefreshed`.
//!
//! Each test runs on tokio's paused clock, with the hosts' `ManualClock`
//! moved beside it.
//!
//! Mutants: `run` that never polls
//! (`a_revocation_on_one_handle_reaches_the_other_through_its_refresher`);
//! a list never polled that falls back to `exp`
//! (`a_fall_back_list_that_has_never_refreshed_refuses`, and
//! `without_its_refresher_a_handle_never_sees_another_handles_revocation`);
//! missed ticks that burst, or skip to the schedule
//! (`a_slow_poll_delays_the_next_rather_than_bunching_them`); a list
//! built with the default maximum age, not the configured one
//! (`the_refreshers_interval_follows_the_configured_maximum_age`).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use common::token::{
    assertion, form, host_on, host_on_unrefreshed, host_stale, known, post_token, refresh_once,
    send, Host, ISSUER, MCP, T0,
};
use http::{Request, StatusCode};
use janiform::{
    AuditMode, BoxFut, GrantStore, GrantStoreError, IssuerId, ManualClock, MemoryGrantStore,
    MemorySigningKeyStore, RevocationsError, StaleRevocations, SubjectId,
};
use tokio::time::Instant;

/// Two hosts on one clock, one key store and one grant store: the first
/// refreshed once, the second never, so only its own refresher makes it
/// ready.
async fn two_hosts() -> (Host, Host) {
    let k = known();
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let keys = Arc::new(MemorySigningKeyStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let one = host_on(
        &k,
        AuditMode::DiagnosticOnly,
        clock.clone(),
        keys.clone(),
        grants.clone(),
    )
    .await;
    let two = host_on_unrefreshed(&k, AuditMode::DiagnosticOnly, clock, keys, grants).await;
    (one, two)
}

/// A service account token of `indexer`, issued by `h`.
async fn service_token(h: &Host, jti: &str) -> String {
    let k = known();
    let a = post_token(&h.router, &form(&assertion(&k[0], jti, T0), MCP, None), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    a.json()["access_token"].as_str().unwrap().to_string()
}

/// The status of `GET /mcp/whoami` at `h` with `token`.
async fn whoami(h: &Host, token: &str) -> StatusCode {
    send(
        &h.router,
        Request::get("/mcp/whoami")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .status
}

/// Revokes `indexer`, the service account, through `h`.
async fn revoke_indexer(h: &Host) {
    h.jf.revoke_subject(
        &janiform::Actor::Host("deprovisioning-job"),
        &IssuerId::new(ISSUER),
        &SubjectId::new(known()[0].id),
    )
    .await
    .unwrap();
}

/// Lets the spawned refresher run what is due on tokio's paused clock.
async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// Moves the hosts' clock and tokio's paused clock forward together.
async fn advance(clock: &ManualClock, by: Duration) {
    clock.advance(by);
    tokio::time::advance(by).await;
    settle().await;
}

/// The second handle, never refreshed, refuses a valid token 503 until its
/// refresher's first tick, and serves it from then on. With the
/// refresher running, a revocation made through the first is accepted at
/// the second until the refresher's next tick, and refused from it on;
/// the first refuses it at once.
#[tokio::test(start_paused = true)]
async fn a_revocation_on_one_handle_reaches_the_other_through_its_refresher() {
    // Invariant 47.
    let (one, two) = two_hosts().await;
    let token = service_token(&one, "t1").await;
    assert_eq!(
        whoami(&two, &token).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "never refreshed"
    );
    let refresher = two.jf.revocation_refresher().unwrap();
    let every = refresher.interval();
    let task = tokio::spawn(refresher.run());
    tokio::time::timeout(every, two.jf.revocations_ready())
        .await
        .expect("ready from the refresher's first tick")
        .unwrap();
    assert_eq!(whoami(&two, &token).await, StatusCode::OK);
    revoke_indexer(&one).await;
    assert_eq!(whoami(&one, &token).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        whoami(&two, &token).await,
        StatusCode::OK,
        "not yet polled at the second"
    );
    advance(&one.clock, every).await;
    assert_eq!(
        whoami(&two, &token).await,
        StatusCode::UNAUTHORIZED,
        "refused at the second from its next tick"
    );
    task.abort();
}

/// The control: the second handle, never refreshed, refuses the token
/// 503; refreshed once, with its refresher stopped before the first
/// handle revokes, the revocation never reaches it, and it accepts the
/// revoked token, falling back to `exp`, however long it waits short of
/// that.
#[tokio::test(start_paused = true)]
async fn without_its_refresher_a_handle_never_sees_another_handles_revocation() {
    // Invariant 47.
    let k = known();
    let clock = Arc::new(ManualClock::new(common::token::t0()));
    let keys = Arc::new(MemorySigningKeyStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let one = host_on(
        &k,
        AuditMode::DiagnosticOnly,
        clock.clone(),
        keys.clone(),
        grants.clone(),
    )
    .await;
    let two = host_on_unrefreshed(&k, AuditMode::DiagnosticOnly, clock, keys, grants).await;
    let token = service_token(&one, "t1").await;
    assert_eq!(
        whoami(&two, &token).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "never refreshed"
    );
    refresh_once(&two.jf).await;
    assert_eq!(whoami(&two, &token).await, StatusCode::OK);
    revoke_indexer(&one).await;
    assert_eq!(whoami(&one, &token).await, StatusCode::UNAUTHORIZED);
    for _ in 0..6 {
        advance(&one.clock, Duration::from_secs(10)).await;
        assert_eq!(whoami(&two, &token).await, StatusCode::OK);
    }
}

/// A fail-closed handle answers a valid token 503 from start-up until its
/// refresher first reads the store, then opens the resource; once the
/// refresher stops, it answers 503 again when the list is older than the
/// maximum trusted age, 30 s, and not before.
#[tokio::test(start_paused = true)]
async fn a_fail_closed_handle_opens_from_its_first_refresh_and_closes_once_it_stops() {
    // Invariant 47.
    let h = host_stale(&known(), StaleRevocations::FailClosed).await;
    let token = service_token(&h, "t1").await;
    assert_eq!(
        whoami(&h, &token).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "never refreshed"
    );
    let refresher = h.jf.revocation_refresher().unwrap();
    let every = refresher.interval();
    let task = tokio::spawn(refresher.run());
    tokio::time::timeout(every, h.jf.revocations_ready())
        .await
        .expect("ready from the refresher's first tick")
        .unwrap();
    assert_eq!(whoami(&h, &token).await, StatusCode::OK);
    advance(&h.clock, every).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    // The last refresh was at `every`; the list is stale at `every` + 30 s.
    advance(&h.clock, Duration::from_secs(30) - Duration::from_millis(1)).await;
    assert_eq!(whoami(&h, &token).await, StatusCode::OK, "still fresh");
    advance(&h.clock, Duration::from_millis(1)).await;
    assert_eq!(
        whoami(&h, &token).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "stale once the refresher stopped"
    );
}

/// A fall-back handle whose list has never refreshed refuses a valid
/// token 503, as fail-closed does, however long it waits: falling back to
/// `exp` starts only from the first successful refresh. From one, it
/// accepts the token.
#[tokio::test(start_paused = true)]
async fn a_fall_back_list_that_has_never_refreshed_refuses() {
    // Invariant 47; #71, Decision 1.
    let h = host_stale(&known(), StaleRevocations::FallBackToExp).await;
    let token = service_token(&h, "t1").await;
    assert_eq!(
        whoami(&h, &token).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "never refreshed"
    );
    advance(&h.clock, Duration::from_secs(31)).await;
    assert_eq!(
        whoami(&h, &token).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "still never refreshed, past the maximum trusted age"
    );
    refresh_once(&h.jf).await;
    assert_eq!(whoami(&h, &token).await, StatusCode::OK, "refreshed once");
}

/// A handle gives one refresher at a time: a second take while the first
/// is alive is `RefresherTaken`, and aborting the task that runs it, then
/// awaiting it, frees the handle to give another.
#[tokio::test(start_paused = true)]
async fn a_handle_gives_one_refresher_at_a_time() {
    let (one, _two) = two_hosts().await;
    let task = tokio::spawn(one.jf.revocation_refresher().unwrap().run());
    assert_eq!(
        one.jf.revocation_refresher().err(),
        Some(RevocationsError::RefresherTaken)
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(one.jf.revocation_refresher().is_ok());
}

/// A memory grant store whose first `revocations_since` takes `slow` on
/// tokio's clock, the others none, and which records when each call
/// started and ended.
struct Slow {
    inner: MemoryGrantStore,
    slow: Duration,
    calls: Mutex<Vec<(Instant, Instant)>>,
    first: AtomicBool,
}

impl Slow {
    fn new(slow: Duration) -> Self {
        Self {
            inner: MemoryGrantStore::default(),
            slow,
            calls: Mutex::new(Vec::new()),
            first: AtomicBool::new(true),
        }
    }

    /// The start and end of each call that has ended, in order.
    fn calls(&self) -> Vec<(Instant, Instant)> {
        self.calls.lock().unwrap().clone()
    }
}

impl GrantStore for Slow {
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
        digest: &'a janiform::TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        self.inner.refresh(digest)
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a janiform::TokenDigest,
        next: janiform::RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<janiform::RefreshRotation, GrantStoreError>> {
        self.inner.rotate_refresh(presented, next, now, live_until)
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        self.inner.issue_service(issuer, subject, live_until)
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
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
        issuer: &'a IssuerId,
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
        Box::pin(async move {
            let start = Instant::now();
            if self.first.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(self.slow).await;
            }
            let page = self.inner.revocations_since(cursor, now).await;
            self.calls.lock().unwrap().push((start, Instant::now()));
            page
        })
    }
}

/// A poll slower than the interval is followed by one poll at once, for
/// the tick it missed, and the next one interval after that: the ticks it
/// missed are not polled back to back. With a first poll of 3.5
/// intervals, the second starts as the first ends, the third one interval
/// after the second, and the interval from the end of the first holds the
/// second poll alone. Run to 6 intervals from the start, four polls have
/// ended.
#[tokio::test(start_paused = true)]
async fn a_slow_poll_delays_the_next_rather_than_bunching_them() {
    // #71, Decision 1.
    // A third of the default maximum age, 30 s.
    let every = Duration::from_secs(10);
    let store = Arc::new(Slow::new(every * 7 / 2));
    let h = host_on_unrefreshed(
        &known(),
        AuditMode::DiagnosticOnly,
        Arc::new(ManualClock::new(common::token::t0())),
        Arc::new(MemorySigningKeyStore::default()),
        store.clone(),
    )
    .await;
    assert!(store.calls().is_empty(), "no poll before the refresher's");
    let refresher = h.jf.revocation_refresher().unwrap();
    assert_eq!(refresher.interval(), every);
    let start = Instant::now();
    let task = tokio::spawn(refresher.run());
    // The paused clock runs on to each timer due before this one.
    tokio::time::sleep(every * 6).await;
    task.abort();
    let calls = store.calls();
    let at: Vec<(Duration, Duration)> = calls
        .iter()
        .map(|(s, e)| (*s - start, *e - start))
        .collect();
    assert_eq!(at.len(), 4, "four polls ended by 6 intervals: {at:?}");
    assert_eq!(
        at[0],
        (Duration::ZERO, every * 7 / 2),
        "the slow first poll"
    );
    assert_eq!(
        at[1].0, at[0].1,
        "one poll at once for the missed tick: {at:?}"
    );
    assert_eq!(
        at[2].0 - at[1].0,
        every,
        "the next one interval after it: {at:?}"
    );
    let end = at[0].1;
    let soon = at
        .iter()
        .filter(|(s, _)| *s >= end && *s < end + every)
        .count();
    assert_eq!(
        soon, 1,
        "one poll in the interval after the slow one, not its missed ticks back to back: {at:?}"
    );
}

/// The refresher's interval is a third of the maximum trusted age the
/// host configured: 2 s for 6 s, not the default's 10 s.
#[tokio::test]
async fn the_refreshers_interval_follows_the_configured_maximum_age() {
    // #71, Decision 1.
    let jf = janiform::Janiform::new(
        janiform::Config {
            provider: janiform::ProviderConfig::new(
                common::token::UPSTREAM,
                "app",
                common::token::REDIRECT,
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(janiform::MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(Arc::new(ManualClock::new(common::token::t0())))
    .with_authorization_server(
        janiform::AuthorizationServerConfig::new(ISSUER, common::token::RESOURCES)
            .with_revocation_max_age(Duration::from_secs(6)),
        common::token::scopes(),
        common::token::clients(&known()),
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    )
    .unwrap();
    assert_eq!(
        jf.revocation_refresher().unwrap().interval(),
        Duration::from_secs(2)
    );
}

/// Without an authorization server a handle holds no list: it gives no
/// refresher, and has no list to wait for.
#[tokio::test]
async fn a_handle_without_an_authorization_server_gives_no_refresher() {
    let jf = janiform::Janiform::new(
        janiform::Config {
            provider: janiform::ProviderConfig::new(
                "https://idp.test",
                "app",
                "https://app.test/cb",
            ),
            session_ttl: Duration::from_secs(60),
        },
        Arc::new(janiform::MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap();
    assert_eq!(
        jf.revocation_refresher().err(),
        Some(RevocationsError::NotConfigured)
    );
    assert_eq!(
        jf.revocations_ready().await,
        Err(RevocationsError::NotConfigured)
    );
}
