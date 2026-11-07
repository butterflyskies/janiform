//! The revocation list's refresher (#71, Decision 1): two handles over one
//! grant store and one key store stand for two instances; a revocation
//! made through one reaches the other's validators at the other's next
//! tick when its refresher runs, and is accepted there until the token's
//! `exp` when it does not (invariant 47). The handle gives one refresher
//! at a time, and `revocations_ready` resolves once its refresher has
//! read the store.
//!
//! Each test runs on tokio's paused clock, with the hosts' `ManualClock`
//! moved beside it.
//!
//! Mutant: `run` that never polls
//! (`a_revocation_on_one_handle_reaches_the_other_through_its_refresher`).

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use common::token::{
    assertion, form, host_on, host_stale, known, post_token, send, Host, ISSUER, MCP, T0,
};
use http::{Request, StatusCode};
use janiform::{
    AuditMode, GrantStore, IssuerId, ManualClock, MemoryGrantStore, MemorySigningKeyStore,
    RevocationsError, StaleRevocations, SubjectId,
};

/// Two hosts on one clock, one key store and one grant store.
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
    let two = host_on(&k, AuditMode::DiagnosticOnly, clock, keys, grants).await;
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
    h.jf.revoke_subject(&IssuerId::new(ISSUER), &SubjectId::new(known()[0].id))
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

/// With the second handle's refresher running, a revocation made through
/// the first is accepted at the second until the refresher's next tick,
/// and refused from it on; the first refuses it at once.
#[tokio::test(start_paused = true)]
async fn a_revocation_on_one_handle_reaches_the_other_through_its_refresher() {
    // Invariant 47.
    let (one, two) = two_hosts().await;
    let refresher = two.jf.revocation_refresher().unwrap();
    let every = refresher.interval();
    let task = tokio::spawn(refresher.run());
    tokio::time::timeout(every, two.jf.revocations_ready())
        .await
        .expect("ready from the refresher's first tick")
        .unwrap();
    let token = service_token(&one, "t1").await;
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

/// The control: with no refresher running at the second handle, the
/// revocation never reaches it, and it accepts the revoked token,
/// falling back to `exp`, however long it waits short of that.
#[tokio::test(start_paused = true)]
async fn without_its_refresher_a_handle_never_sees_another_handles_revocation() {
    // Invariant 47.
    let (one, two) = two_hosts().await;
    let token = service_token(&one, "t1").await;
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

/// A handle gives one refresher at a time: a second take while the first
/// is alive is `RefresherTaken`, and aborting the task that runs it frees
/// the handle to give another.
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
