//! Pending-store failures and cross-handle OIDC use the real route boundary.
mod common;

use axum::{body::Body, Router};
use common::{
    audit::{self, Decide, Sink},
    fake_idp::FakeIdp,
    trace::{install_all, CollectAll},
    Store,
};
use http::{header, Request, StatusCode};
use janiform::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

struct Pending {
    memory: MemoryPendingStore,
    put_failure: AtomicUsize,
    take_failure: AtomicUsize,
    remove_gate: Mutex<Option<Arc<audit::Gate>>>,
    keys: Mutex<Vec<PendingKey>>,
}

impl Pending {
    fn new(clock: Arc<ManualClock>, cap: usize) -> Arc<Self> {
        Arc::new(Self {
            memory: MemoryPendingStore::new(clock).with_caps(cap, cap),
            put_failure: AtomicUsize::new(0),
            take_failure: AtomicUsize::new(0),
            remove_gate: Mutex::default(),
            keys: Mutex::default(),
        })
    }
}

fn authorization() -> PendingAuthorization {
    PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new("client"),
            redirect_uri: "https://client.test/cb".into(),
            client_state: None,
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        server_issuer: "https://app.test/oauth".into(),
        created: SystemTime::now(),
        principal: None,
        stale: false,
        document: None,
    }
}

fn failed() -> PendingStoreError {
    PendingStoreError::Backend(Box::new(std::io::Error::other("injected pending failure")))
}

impl PendingStore for Pending {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        Box::pin(async move {
            self.keys.lock().unwrap().push(key);
            let mode = self.put_failure.load(Ordering::SeqCst);
            if mode == 1 {
                return Err(failed());
            }
            let answer = self.memory.put(key, row, lifetime).await?;
            match mode {
                2 => Err(failed()),
                3 => Ok(PendingPut::Exists),
                _ => Ok(answer),
            }
        })
    }
    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        Box::pin(async move {
            let mode = self.take_failure.load(Ordering::SeqCst);
            if mode == 1 {
                return Err(failed());
            }
            let answer = self.memory.take(key).await?;
            match mode {
                2 => Err(failed()),
                3 => Ok(PendingTake::Taken(PendingRow::Authorization(
                    authorization(),
                ))),
                _ => Ok(answer),
            }
        })
    }
    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        self.memory.bind(key, who)
    }
    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        self.memory.mark_stale(key)
    }
    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        self.memory.unmark_stale(key)
    }
    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            let gate = self.remove_gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.enter_and_wait().await;
            }
            self.memory.remove(key).await
        })
    }
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(SystemTime::now()))
}

async fn routes(
    idp: &FakeIdp,
    pending: Arc<dyn PendingStore>,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    audit: AuditMode,
) -> Router {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(
                &idp.issuer,
                common::fake_idp::CLIENT_ID,
                common::fake_idp::REDIRECT_URL,
            ),
            session_ttl: Duration::from_secs(3600),
        },
        store,
        audit,
    )
    .unwrap()
    .with_clock(clock)
    .with_pending_store(pending)
    .routes()
    .await
    .unwrap()
}

async fn get(router: &Router, path: &str, cookie: Option<&str>) -> http::Response<Body> {
    let mut req = Request::get(path);
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    router
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn started(idp: &FakeIdp, router: &Router) -> (String, String) {
    let response = get(router, "/login", None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let callback = idp
        .sign_in(response.headers()[header::LOCATION].to_str().unwrap())
        .await;
    (callback.strip_prefix("/auth").unwrap().to_string(), cookie)
}

#[tokio::test]
async fn a_failed_put_never_sends_a_browser_on_and_records_one_error() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    pending.put_failure.store(1, Ordering::SeqCst);
    let sink = Sink::acking();
    let router = routes(
        &idp,
        pending,
        clock,
        Arc::new(Store::default()),
        audit::required(&sink, &Decide::new(OnFail::Proceed)),
    )
    .await;
    let response = get(&router, "/login", None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert!(!response.headers().contains_key(header::LOCATION));
    assert_eq!(
        sink.summary(),
        vec![(
            AuditPoint::Login,
            AuditOutcome::Error,
            Some("pending_store")
        )]
    );
}

/// Every way the pending store can fail a sign-in logs one `warn` that names
/// it, and never the store's own text (#354).
#[tokio::test]
async fn a_failed_pending_store_is_logged_at_login_and_callback() {
    let put = "pending store failed holding a pending login";
    let held = "a fresh pending login id is already held";
    let take = "callback: pending store failed";
    let wrong = "callback: the pending store answered an authorization";
    for (put_mode, take_mode, message, operation) in [
        (1, 0, put, Some("put")),
        // The put committed, and its answer was lost.
        (2, 0, put, Some("put")),
        (3, 0, held, None),
        (0, 1, take, Some("take")),
        // The take committed, and its answer was lost.
        (0, 2, take, Some("take")),
        (0, 3, wrong, None),
    ] {
        let idp = FakeIdp::start().await;
        let clock = clock();
        let pending = Pending::new(clock.clone(), 1);
        let events = CollectAll::default();
        let _guard = install_all(&events);
        let router = routes(
            &idp,
            pending.clone(),
            clock,
            Arc::new(Store::default()),
            AuditMode::DiagnosticOnly,
        )
        .await;
        let response = if take_mode == 0 {
            pending.put_failure.store(put_mode, Ordering::SeqCst);
            get(&router, "/login", None).await
        } else {
            let (callback, cookie) = started(&idp, &router).await;
            pending.take_failure.store(take_mode, Ordering::SeqCst);
            get(&router, &callback, Some(&cookie)).await
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let events = events.0.lock().unwrap();
        let logged: Vec<_> = events
            .iter()
            .filter(|e| e["target"] == "janiform::oidc" && e["level"] == "WARN")
            .map(|e| {
                (
                    e["message"].as_str(),
                    e.get("operation").map(String::as_str),
                )
            })
            .collect();
        assert_eq!(logged, [(message, operation)]);
        assert!(
            !format!("{events:?}").contains("injected"),
            "the store's text was logged: {events:?}"
        );
    }
}

/// A host that rejects a failed audit write decides the status, after the
/// warning is logged, so the warning names none.
#[tokio::test]
async fn a_failed_put_answers_the_hosts_status_when_its_audit_fails_too() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    pending.put_failure.store(1, Ordering::SeqCst);
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let router = routes(
        &idp,
        pending,
        clock,
        Arc::new(Store::default()),
        audit::required(
            &Sink::failing_at(&[AuditPoint::Login]),
            &Decide::new(OnFail::Reject(StatusCode::TOO_MANY_REQUESTS)),
        ),
    )
    .await;
    let response = get(&router, "/login", None).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let logged = events.with_message("pending store failed holding a pending login");
    assert_eq!(logged.len(), 1);
}

#[tokio::test]
async fn an_uncertain_put_is_refused_and_its_orphan_expires() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    pending.put_failure.store(2, Ordering::SeqCst);
    let router = routes(
        &idp,
        pending.clone(),
        clock.clone(),
        Arc::new(Store::default()),
        AuditMode::DiagnosticOnly,
    )
    .await;
    let response = get(&router, "/login", None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert!(!response.headers().contains_key(header::LOCATION));
    let key = pending.keys.lock().unwrap()[0];
    clock.advance(Duration::from_secs(600));
    assert_eq!(
        pending.memory.take(key).await.unwrap(),
        PendingTake::Expired
    );
    assert_eq!(
        pending.memory.take(key).await.unwrap(),
        PendingTake::Unknown
    );
}

#[tokio::test]
async fn a_shared_store_finishes_on_another_handle_and_only_one_callback_exchanges() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 2);
    let store = Arc::new(Store::default());
    let a = routes(
        &idp,
        pending.clone(),
        clock.clone(),
        store.clone(),
        AuditMode::DiagnosticOnly,
    )
    .await;
    let b = routes(
        &idp,
        pending,
        clock,
        store.clone(),
        AuditMode::DiagnosticOnly,
    )
    .await;
    let (callback, cookie) = started(&idp, &a).await;
    let response = get(&b, &callback, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.saves(), 1);
    assert_eq!(idp.token_requests(), 1);
    let (callback, cookie) = started(&idp, &a).await;
    let (first, second) = tokio::join!(
        get(&a, &callback, Some(&cookie)),
        get(&b, &callback, Some(&cookie))
    );
    let mut statuses = [first.status(), second.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST]);
    assert_eq!(store.saves(), 2);
    assert_eq!(
        idp.token_requests(),
        2,
        "the loser must not reach the provider at all"
    );
}

#[tokio::test]
async fn dex_finishes_a_shared_store_login_on_another_handle() {
    let dex = common::dex::Dex::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let store = Arc::new(Store::default());
    let mut routers = Vec::new();
    for _ in 0..2 {
        let jf = Janiform::new(
            Config {
                provider: ProviderConfig::new(
                    &dex.issuer,
                    common::dex::CLIENT_ID,
                    common::dex::REDIRECT_URL,
                )
                .with_secret(common::dex::APP_SECRET),
                session_ttl: Duration::from_secs(3600),
            },
            store.clone(),
            AuditMode::DiagnosticOnly,
        )
        .unwrap()
        .with_pending_store(pending.clone())
        .with_clock(clock.clone());
        routers.push(jf.routes().await.unwrap());
    }
    let response = get(&routers[0], "/login", None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let callback = dex
        .sign_in(
            response.headers()[header::LOCATION].to_str().unwrap(),
            common::dex::USERS[0],
        )
        .await;
    let response = get(
        &routers[1],
        callback.strip_prefix("/auth").unwrap(),
        Some(cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(store.saves(), 1);
    let session = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|h| h.to_str().unwrap())
        .find(|s| s.starts_with("__Host-janiform_session="))
        .unwrap();
    let id = SessionId::new(
        session
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1,
    );
    let record = store.load(SessionDigest::of(&id)).await.unwrap().unwrap();
    assert_eq!(record.issuer.as_str(), dex.issuer);
    assert_eq!(
        record.subject.as_str(),
        common::dex::subject(common::dex::USERS[0])
    );
}

#[tokio::test]
async fn a_full_store_preserves_the_first_login_and_audits_capacity() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let sink = Sink::acking();
    let store = Arc::new(Store::default());
    let router = routes(
        &idp,
        pending,
        clock,
        store.clone(),
        audit::required(&sink, &Decide::new(OnFail::Proceed)),
    )
    .await;
    let (callback, cookie) = started(&idp, &router).await;
    let response = get(&router, "/login", None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(header::LOCATION));
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert_eq!(
        sink.summary()[1],
        (
            AuditPoint::Login,
            AuditOutcome::Error,
            Some("too_many_pending")
        )
    );
    assert_eq!(
        get(&router, &callback, Some(&cookie)).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(store.saves(), 1);
}

#[tokio::test]
async fn a_failed_take_keeps_the_cookie_and_only_an_uncommitted_take_can_retry() {
    for mode in [1, 2] {
        let idp = FakeIdp::start().await;
        let clock = clock();
        let pending = Pending::new(clock.clone(), 1);
        let sink = Sink::acking();
        let store = Arc::new(Store::default());
        let router = routes(
            &idp,
            pending.clone(),
            clock,
            store.clone(),
            audit::required(&sink, &Decide::new(OnFail::Proceed)),
        )
        .await;
        let (callback, cookie) = started(&idp, &router).await;
        pending.take_failure.store(mode, Ordering::SeqCst);
        let response = get(&router, &callback, Some(&cookie)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(
            sink.summary()[1],
            (
                AuditPoint::Callback,
                AuditOutcome::Error,
                Some("pending_store")
            )
        );
        assert_eq!(idp.token_requests(), 0);
        assert_eq!(store.saves(), 0);
        pending.take_failure.store(0, Ordering::SeqCst);
        assert_eq!(
            get(&router, &callback, Some(&cookie)).await.status(),
            if mode == 1 {
                StatusCode::SEE_OTHER
            } else {
                StatusCode::BAD_REQUEST
            }
        );
        assert_eq!(store.saves(), usize::from(mode == 1));
    }
}

/// A callback refused before the take spends no login. With two tabs, the
/// first one's callback carries the second's cookie, and the second login
/// must still finish (ADR-0005, "One login cookie per tab").
#[tokio::test]
async fn a_callback_for_another_login_leaves_the_newer_one_usable() {
    for decision in [OnFail::Proceed, OnFail::Reject(StatusCode::IM_A_TEAPOT)] {
        let idp = FakeIdp::start().await;
        let clock = clock();
        let store = Arc::new(Store::default());
        let failing = matches!(decision, OnFail::Reject(_));
        let sink = if failing {
            Sink::failing_at(&[AuditPoint::Callback])
        } else {
            Sink::acking()
        };
        let router = routes(
            &idp,
            Pending::new(clock.clone(), 2),
            clock,
            store.clone(),
            audit::required(&sink, &Decide::new(decision)),
        )
        .await;
        let (first, _) = started(&idp, &router).await;
        let (second, cookie) = started(&idp, &router).await;
        for early in [first.as_str(), "/callback?code=x"] {
            let refused = get(&router, early, Some(&cookie)).await;
            let want = if failing {
                StatusCode::IM_A_TEAPOT
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(refused.status(), want, "{early}");
            assert!(
                !refused.headers().contains_key(header::SET_COOKIE),
                "{early}"
            );
        }
        if !failing {
            let done = get(&router, &second, Some(&cookie)).await;
            assert_eq!(done.status(), StatusCode::SEE_OTHER);
            assert_eq!(store.saves(), 1);
        }
    }
}

#[tokio::test]
async fn an_unspent_take_failure_keeps_the_cookie_even_when_audit_rejects() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let sink = Sink::failing_at(&[AuditPoint::Callback]);
    let router = routes(
        &idp,
        pending.clone(),
        clock,
        Arc::new(Store::default()),
        audit::required(
            &sink,
            &Decide::new(OnFail::Reject(StatusCode::TOO_MANY_REQUESTS)),
        ),
    )
    .await;
    let (callback, cookie) = started(&idp, &router).await;
    pending.take_failure.store(1, Ordering::SeqCst);
    let response = get(&router, &callback, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert_eq!(idp.token_requests(), 0);
}

#[tokio::test]
async fn canceled_logins_hold_capacity_only_until_the_store_lifetime() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let gate = Arc::new(audit::Gate::default());
    let sink = Sink::gated_failing_at(AuditPoint::Login, gate.clone());
    let router = routes(
        &idp,
        pending.clone(),
        clock.clone(),
        Arc::new(Store::default()),
        audit::required(&sink, &Decide::new(OnFail::Proceed)),
    )
    .await;
    let task = tokio::spawn({
        let router = router.clone();
        async move { get(&router, "/login", None).await }
    });
    gate.entered().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let second = tokio::spawn({
        let router = router.clone();
        async move { get(&router, "/login", None).await }
    });
    gate.entered().await;
    gate.release();
    assert_eq!(
        second.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    clock.advance(Duration::from_secs(600));
    let third = tokio::spawn(async move { get(&router, "/login", None).await });
    gate.entered().await;
    gate.release();
    assert_eq!(third.await.unwrap().status(), StatusCode::SEE_OTHER);
    assert_eq!(pending.keys.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_host_rejection_removes_the_pending_row() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let sink = Sink::failing_at(&[AuditPoint::Login]);
    let router = routes(
        &idp,
        pending.clone(),
        clock,
        Arc::new(Store::default()),
        audit::required(
            &sink,
            &Decide::new(OnFail::Reject(StatusCode::TOO_MANY_REQUESTS)),
        ),
    )
    .await;
    let response = get(&router, "/login", None).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let key = pending.keys.lock().unwrap()[0];
    assert_eq!(
        pending.memory.take(key).await.unwrap(),
        PendingTake::Unknown
    );
}

#[tokio::test]
async fn a_rejected_login_waits_for_lazy_store_cleanup_before_answering() {
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let gate = Arc::new(audit::Gate::default());
    *pending.remove_gate.lock().unwrap() = Some(gate.clone());
    let sink = Sink::failing_at(&[AuditPoint::Login]);
    let router = routes(
        &idp,
        pending.clone(),
        clock,
        Arc::new(Store::default()),
        audit::required(
            &sink,
            &Decide::new(OnFail::Reject(StatusCode::TOO_MANY_REQUESTS)),
        ),
    )
    .await;
    let mut task = tokio::spawn(async move { get(&router, "/login", None).await });
    tokio::select! {
        result = &mut task => panic!("response returned without awaiting lazy cleanup: {}", result.unwrap().status()),
        () = gate.entered() => {},
    }
    assert!(
        !task.is_finished(),
        "the response waits while cleanup is held"
    );
    gate.release();
    let response = task.await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert!(!response.headers().contains_key(header::LOCATION));
    let key = pending.keys.lock().unwrap()[0];
    assert_eq!(
        pending.memory.take(key).await.unwrap(),
        PendingTake::Unknown
    );
}

/// A login `/authorize` started whose take fails keeps its login cookie,
/// and its retry continues to the consent route of the composition that
/// started it (ADR-0024 Q3; D3, D17), even through a composition the
/// handle made later: the pending login carries the pending
/// authorization's key, and the pending authorization its composition's
/// issuer, so nothing in the handle has to remember where it goes.
#[tokio::test]
async fn a_routed_take_failure_retains_its_original_continuation_for_retry() {
    use common::authorize::{location, verifier, Browser, Req};
    let idp = FakeIdp::start().await;
    let clock = clock();
    let pending = Pending::new(clock.clone(), 1);
    let store = Arc::new(Store::default());
    let mut jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(
                &idp.issuer,
                common::fake_idp::CLIENT_ID,
                "https://app.test/auth/callback",
            ),
            session_ttl: Duration::from_secs(3600),
        },
        store.clone(),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock)
    .with_pending_store(pending.clone());
    let auth = jf.routes().await.unwrap();
    let mut routers = Vec::new();
    for issuer in ["https://app.test/original", "https://app.test/replacement"] {
        jf = jf
            .with_authorization_server(
                AuthorizationServerConfig::new(issuer, [common::token::MCP]),
                common::token::scopes(),
                Clients::new([Client::public("web", ["https://client.test/cb"])
                    .scopes(["notes:read"])
                    .resources([common::token::MCP])])
                .unwrap(),
                Arc::new(MemoryGrantStore::default()),
                Arc::new(MemorySigningKeyStore::default()),
            )
            .unwrap();
        routers.push(
            jf.compose(Router::new().nest("/auth", auth.clone()))
                .unwrap(),
        );
    }
    let mut browser = Browser::default();
    let request = Req::new("web", "https://client.test/cb", &verifier(81)).scope("notes:read");
    let response = browser
        .get(
            &routers[0],
            &request.path().replacen("/oauth/", "/original/", 1),
        )
        .await;
    let callback = idp.sign_in(&location(&response).unwrap()).await;
    let login_cookie = browser.cookies.get(LOGIN_COOKIE).unwrap().clone();
    pending.take_failure.store(1, Ordering::SeqCst);
    let response = browser.get(&routers[0], &callback).await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers.contains_key(header::SET_COOKIE));
    assert_eq!(browser.cookies.get(LOGIN_COOKIE), Some(&login_cookie));
    assert_eq!(idp.token_requests(), 0);
    assert_eq!(store.saves(), 0);
    pending.take_failure.store(0, Ordering::SeqCst);
    // A later composition shares this handle's callback; the retry still
    // continues to the consent route of the composition that holds the
    // pending authorization, which the bound row names.
    let response = browser.get(&routers[1], &callback).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response).as_deref(),
        Some("https://app.test/original/consent")
    );
    assert_eq!(idp.token_requests(), 1);
    assert_eq!(store.saves(), 1);
}

#[tokio::test]
async fn the_default_store_uses_the_final_handle_clock_and_expiry_boundary() {
    let idp = FakeIdp::start().await;
    let clock = Arc::new(ManualClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1000),
    ));
    let sink = Sink::acking();
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(
                &idp.issuer,
                common::fake_idp::CLIENT_ID,
                common::fake_idp::REDIRECT_URL,
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(Store::default()),
        audit::required(&sink, &Decide::new(OnFail::Proceed)),
    )
    .unwrap()
    .with_clock(clock.clone());
    let router = jf.routes().await.unwrap();
    let response = get(&router, "/login", None).await;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let state = cookie.split_once('=').unwrap().1;
    clock.advance(Duration::from_secs(600));
    assert_eq!(
        get(
            &router,
            &format!("/callback?state={state}&error=access_denied"),
            Some(cookie)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        sink.summary()[1],
        (
            AuditPoint::Callback,
            AuditOutcome::Rejected,
            Some("login_expired")
        )
    );
}

#[tokio::test]
async fn the_host_clock_does_not_expire_a_plain_login_on_a_custom_store_clock() {
    let idp = FakeIdp::start().await;
    let host_clock = clock();
    let pending = Pending::new(clock(), 1);
    let sink = Sink::acking();
    let router = routes(
        &idp,
        pending,
        host_clock.clone(),
        Arc::new(Store::default()),
        audit::required(&sink, &Decide::new(OnFail::Proceed)),
    )
    .await;
    let response = get(&router, "/login", None).await;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let state = cookie.split_once('=').unwrap().1;
    host_clock.advance(Duration::from_secs(600));
    get(
        &router,
        &format!("/callback?state={state}&error=access_denied"),
        Some(cookie),
    )
    .await;
    assert_eq!(
        sink.summary()[1],
        (
            AuditPoint::Callback,
            AuditOutcome::Rejected,
            Some("provider_error")
        )
    );
}

/// Two compositions of one handle share its pending store, and each
/// pending authorization stays with the composition that created it (D3;
/// ADR-0024 Q4): the callback continues to that composition's consent
/// route though the other was composed last, the other composition's
/// consent page and consent answer, handed the same id, find nothing and
/// leave the row held, and the owner's answer then issues the code from
/// its own grant store, with its own client, scope and resource.
#[tokio::test]
async fn compositions_keep_their_original_client_scope_resource_and_consent_custody() {
    use common::authorize::{location, verifier, Browser, Call, Recording, Req};
    let idp = FakeIdp::start().await;
    let clock = clock();
    let mut jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(
                &idp.issuer,
                common::fake_idp::CLIENT_ID,
                "https://app.test/auth/callback",
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(Store::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock);
    // Discover before configuring either composition: no captured
    // discovery-time authorization server may determine continuation.
    let auth = jf.routes().await.unwrap();
    let first_grants = Recording::new(MemoryGrantStore::default());
    let second_grants = Recording::new(MemoryGrantStore::default());
    let mut routers = Vec::new();
    for (issuer, client, resource, scope, grants) in [
        (
            "https://app.test/first",
            "first-client",
            "https://app.test/first-resource",
            "notes:read",
            first_grants.clone(),
        ),
        (
            "https://app.test/second",
            "second-client",
            "https://app.test/second-resource",
            "calendar:read",
            second_grants.clone(),
        ),
    ] {
        jf = jf
            .with_authorization_server(
                AuthorizationServerConfig::new(issuer, [resource]),
                common::token::scopes(),
                Clients::new([Client::public(client, ["https://client.test/cb"])
                    .scopes([scope])
                    .resources([resource])])
                .unwrap(),
                grants,
                Arc::new(MemorySigningKeyStore::default()),
            )
            .unwrap();
        routers.push(
            jf.compose(Router::new().nest("/auth", auth.clone()))
                .unwrap(),
        );
    }
    let mut browser = Browser::default();
    let mut request =
        Req::new("first-client", "https://client.test/cb", &verifier(71)).scope("notes:read");
    request.resources = vec!["https://app.test/first-resource".to_string()];
    let response = browser
        .get(
            &routers[0],
            &request.path().replacen("/oauth/", "/first/", 1),
        )
        .await;
    let provider = location(&response).unwrap();
    let callback = idp.sign_in(&provider).await;
    let response = browser.get(&routers[0], &callback).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response).as_deref(),
        Some("https://app.test/first/consent")
    );
    let token = browser.authorize_cookie().unwrap();
    // Another composition's consent page, handed the same id, finds no
    // pending authorization under its own key, and binds nothing.
    let foreign = browser.get(&routers[1], "/second/consent").await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST);
    let foreign = browser
        .send(
            &routers[1],
            "POST",
            "/second/consent",
            &[("origin", "https://app.test")],
            Some(&[("decision", "allow"), ("token", &token)]),
        )
        .await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST);
    // The foreign answer took nothing from the shared store: the owner's
    // row is held under the owner's key, and the foreign answer's key is
    // another one. The foreign response spends its browser cookie, so restore the
    // original known token to show that it did not consume the owner's row.
    browser
        .cookies
        .insert(AUTHORIZE_COOKIE.to_string(), token.clone());
    let owned = browser
        .send(
            &routers[0],
            "POST",
            "/first/consent",
            &[("origin", "https://app.test")],
            Some(&[("decision", "allow"), ("token", &token)]),
        )
        .await;
    assert_eq!(owned.status, StatusCode::SEE_OTHER);
    assert!(location(&owned)
        .unwrap()
        .starts_with("https://client.test/cb?code="));
    assert!(first_grants
        .calls()
        .iter()
        .any(|c| matches!(c, Call::PutCode(_, _))));
    assert!(!second_grants
        .calls()
        .iter()
        .any(|c| matches!(c, Call::PutCode(_, _))));
}
