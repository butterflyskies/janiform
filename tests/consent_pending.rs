//! Pending authorizations in the pending store (ADR-0024; janiform#156):
//! `/authorize` puts one, the callback binds it, the consent page binds it
//! and marks its stale refusal, and the consent answer takes it, each
//! through the handle's `PendingStore`, so a flow started on one handle
//! finishes on another that shares the store.
//!
//! The store here is the memory store behind a wrapper that can fail any
//! call, before or after it commits, and records the keys it was handed.
//! Each test runs two handles, `a` and `b`, over one pending store, one
//! session store, one grant store and one key store, as two instances of
//! one deployment would.
//!
//! What each test holds, and the answer it pins (ADR-0024 Q1, Q3):
//! - `/authorize` at the cap: 503 on the error page, no redirect, no
//!   cookie, one `Authorize` record tagged `too_many_pending`;
//! - `/authorize` with a failing store: 503, nobody sent on, one
//!   `Authorize` record tagged `pending_store` and no other; with its
//!   login refused at the login cap, its login's write failed, its
//!   login's audit write rejected by the host, or the provider's
//!   discovery failed, the pending authorization removed, or, when the
//!   removal fails, dead at `LOGIN_TTL`;
//! - a callback whose bind fails: 503, no session saved, no session
//!   cookie;
//! - one pending authorization shown, answered and finished across
//!   handles, and answered at most once across them;
//! - a stale refusal recorded once per pending authorization across
//!   handles, and again after a failed record write, unless clearing its
//!   mark fails too (D53);
//! - a failed bind or stale mark at the consent page: 503, recorded
//!   `pending_store`;
//! - a pending authorization bound to one person and shown to another,
//!   discarded (D44);
//! - a store that hands the consent page a row of another composition
//!   under this composition's key: 503 tagged `pending_store`, as for a
//!   failed bind; and the consent answer such a row, or a login: 503
//!   tagged `pending_store`, the cookie spent, no code (D3).

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::audit::{required, Decide, Sink};
use common::authorize::{
    code_of, host, is_consent_route, location, redeem_form, session, verifier, AsHost, Browser,
    Call, Opts, Recording, Req, Sessions, Upstream, ALICE, BOB, CONSENT_PATH, LOGIN_PATH, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::post_token;
use http::StatusCode;
use janiform::{
    AuditOutcome, AuditPoint, BoxFut, Clock, ManualClock, MemoryGrantStore, MemoryPendingStore,
    MemorySigningKeyStore, OnFail, PendingBind, PendingKey, PendingKind, PendingLogin, PendingMark,
    PendingPrincipal, PendingPut, PendingRow, PendingSecret, PendingStore, PendingStoreError,
    PendingTake, SigningKeyStore, AUTHORIZE_COOKIE, SESSION_COOKIE,
};

const WEB_CB: &str = "https://client.test/cb";
const MAX_AGE: u64 = 300;

/// How a wrapped call fails: not at all, before it reaches the store
/// (nothing changes), or after the store committed it (the answer is
/// lost).
const OK: usize = 0;
const BEFORE: usize = 1;
const AFTER: usize = 2;

/// What a wrapped bind or take of a pending authorization hands back: the
/// row as held, the row rewritten to name another composition, or (a take
/// only) a pending login in its place. A correct store never does either,
/// since the key names the composition; these stand for a faulty
/// host-written store.
const HONEST: usize = 0;
const FOREIGN: usize = 1;
const AS_LOGIN: usize = 2;

/// The issuer a forged row names: a composition neither handle made.
const OTHER_ISSUER: &str = "https://elsewhere.test/oauth";

/// The memory store, each call able to fail, and every key a put was
/// handed.
struct Faulty {
    memory: MemoryPendingStore,
    /// Puts of pending authorizations.
    put_authorization: AtomicUsize,
    /// Puts of pending logins.
    put_login: AtomicUsize,
    take: AtomicUsize,
    bind: AtomicUsize,
    mark: AtomicUsize,
    unmark: AtomicUsize,
    remove: AtomicUsize,
    /// How a bind or take of a pending authorization is forged.
    forge: AtomicUsize,
    puts: Mutex<Vec<PendingKey>>,
}

impl Faulty {
    fn new(clock: Arc<ManualClock>, logins: usize, authorizations: usize) -> Arc<Self> {
        Arc::new(Self {
            memory: MemoryPendingStore::new(clock).with_caps(logins, authorizations),
            put_authorization: AtomicUsize::new(OK),
            put_login: AtomicUsize::new(OK),
            take: AtomicUsize::new(OK),
            bind: AtomicUsize::new(OK),
            mark: AtomicUsize::new(OK),
            unmark: AtomicUsize::new(OK),
            remove: AtomicUsize::new(OK),
            forge: AtomicUsize::new(HONEST),
            puts: Mutex::default(),
        })
    }

    /// How many pending logins were put.
    fn logins(&self) -> usize {
        self.puts
            .lock()
            .unwrap()
            .iter()
            .filter(|k| k.kind() == PendingKind::Login)
            .count()
    }

    /// The keys of the pending authorizations put so far, in order.
    fn authorizations(&self) -> Vec<PendingKey> {
        self.puts
            .lock()
            .unwrap()
            .iter()
            .copied()
            .filter(|k| k.kind() == PendingKind::Authorization)
            .collect()
    }
}

fn failed() -> PendingStoreError {
    PendingStoreError::Backend(Box::new(std::io::Error::other("injected pending failure")))
}

/// Runs `call` under the failure mode in `mode`. The memory store does
/// its work when a method is called, not when its future is polled, so a
/// call that fails before the store is never made.
async fn under<'a, T>(
    mode: &AtomicUsize,
    call: impl FnOnce() -> BoxFut<'a, Result<T, PendingStoreError>>,
) -> Result<T, PendingStoreError> {
    match mode.load(Ordering::SeqCst) {
        BEFORE => Err(failed()),
        AFTER => {
            call().await?;
            Err(failed())
        }
        _ => call().await,
    }
}

impl PendingStore for Faulty {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        Box::pin(async move {
            self.puts.lock().unwrap().push(key);
            let call = || self.memory.put(key, row, lifetime);
            match key.kind() {
                PendingKind::Authorization => under(&self.put_authorization, call).await,
                PendingKind::Login => under(&self.put_login, call).await,
            }
        })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        Box::pin(async move {
            // A login's take always passes: these tests fail the
            // authorization's calls.
            let answer = match key.kind() {
                PendingKind::Authorization => under(&self.take, || self.memory.take(key)).await,
                PendingKind::Login => return self.memory.take(key).await,
            };
            Ok(match (answer?, self.forge.load(Ordering::SeqCst)) {
                (PendingTake::Taken(PendingRow::Authorization(mut p)), FOREIGN) => {
                    p.server_issuer = OTHER_ISSUER.to_string();
                    PendingTake::Taken(PendingRow::Authorization(p))
                }
                (PendingTake::Taken(PendingRow::Authorization(_)), AS_LOGIN) => {
                    PendingTake::Taken(PendingRow::Login(PendingLogin {
                        nonce: PendingSecret::new("forged-nonce"),
                        verifier: PendingSecret::new("forged-verifier"),
                        authorization: None,
                    }))
                }
                (answer, _) => answer,
            })
        })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        Box::pin(async move {
            let answer = under(&self.bind, || self.memory.bind(key, who)).await?;
            Ok(match (answer, self.forge.load(Ordering::SeqCst)) {
                (PendingBind::Bound(mut p), FOREIGN) => {
                    p.server_issuer = OTHER_ISSUER.to_string();
                    PendingBind::Bound(p)
                }
                (answer, _) => answer,
            })
        })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        Box::pin(async move { under(&self.mark, || self.memory.mark_stale(key)).await })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move { under(&self.unmark, || self.memory.unmark_stale(key)).await })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move { under(&self.remove, || self.memory.remove(key)).await })
    }
}

/// Two handles of one deployment: one provider, one pending store, one
/// session store, one grant store, one key store, one clock and one audit
/// sink.
struct Pair {
    idp: FakeIdp,
    a: AsHost,
    b: AsHost,
    pending: Arc<Faulty>,
    sink: Arc<Sink>,
    grants: Arc<Recording>,
}

struct PairOpts {
    sink: Arc<Sink>,
    /// The host's answer to a failed audit write.
    on_fail: OnFail,
    max_auth_age: Option<Duration>,
    /// The store's caps: live pending logins, live pending authorizations.
    caps: (usize, usize),
}

impl Default for PairOpts {
    fn default() -> Self {
        Self {
            sink: Sink::acking(),
            on_fail: OnFail::Proceed,
            max_auth_age: None,
            caps: (100, 100),
        }
    }
}

async fn pair(opts: PairOpts) -> Pair {
    let idp = FakeIdp::start().await;
    idp.set_subject(ALICE);
    let clock = Arc::new(ManualClock::new(SystemTime::now()));
    let pending = Faulty::new(clock.clone(), opts.caps.0, opts.caps.1);
    let sessions = Arc::new(Sessions::default());
    let grants = Recording::new(MemoryGrantStore::default());
    let keys: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
    let one = |pending: Arc<Faulty>| Opts {
        audit: required(&opts.sink, &Decide::new(opts.on_fail)),
        grants: Some(grants.clone()),
        max_auth_age: opts.max_auth_age,
        keys: Some(keys.clone()),
        pending: Some(pending),
        sessions: Some(sessions.clone()),
        clock: Some(clock.clone()),
        ..Opts::default()
    };
    let a = host(Upstream::Fake(&idp), one(pending.clone())).await;
    let b = host(Upstream::Fake(&idp), one(pending.clone())).await;
    Pair {
        idp,
        a,
        b,
        pending,
        sink: opts.sink,
        grants,
    }
}

fn req(seed: u64) -> Req {
    Req::new(WEB.id, WEB_CB, &verifier(seed)).scope("notes:read")
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn has_code(loc: &Option<String>) -> bool {
    loc.as_deref().is_some_and(|l| l.contains("code="))
}

/// The `Authorize` records' outcomes and tags, in order.
fn authorize_records(p: &Pair) -> Vec<(AuditOutcome, Option<&'static str>)> {
    p.sink
        .summary()
        .into_iter()
        .filter(|(point, _, _)| *point == AuditPoint::Authorize)
        .map(|(_, outcome, reason)| (outcome, reason))
        .collect()
}

/// How many `Authorize` records are `auth_stale` refusals.
fn stale_records(p: &Pair) -> usize {
    authorize_records(p)
        .iter()
        .filter(|(_, reason)| *reason == Some("auth_stale"))
        .count()
}

/// How many codes the deployment's grant store was asked to hold.
fn codes(p: &Pair) -> usize {
    p.grants
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::PutCode(..)))
        .count()
}

/// Whether `a` is janiform's own error page.
fn is_error_page(a: &common::token::Answer) -> bool {
    a.header("content-type")
        .is_some_and(|t| t.starts_with("text/html"))
        && a.text().contains("Request refused")
}

/// A browser signed in as `who`, with a session `auth_age` seconds old.
async fn signed_in(h: &AsHost, who: &str, auth_age: u64) -> Browser {
    let now = h.clock.now();
    let s = session(h, who, Some(now - Duration::from_secs(auth_age))).await;
    Browser::with_session(&s)
}

/// From a signed-out browser, `/authorize` on `start`, the provider's
/// sign-in with an `auth_time` of `auth_age` seconds before now, and the
/// callback on `back`; returns the callback's answer.
async fn signed_out_through(
    p: &Pair,
    b: &mut Browser,
    start: &AsHost,
    back: &AsHost,
    auth_age: u64,
) -> common::token::Answer {
    p.idp
        .set_auth_time(Some(unix(start.clock.now()) - auth_age as i64));
    let a = b.get(&start.router, &req(1).path()).await;
    assert!(
        a.status.is_redirection(),
        "/authorize answered {}",
        a.status
    );
    let mut to_provider = location(&a).unwrap();
    if to_provider.starts_with(LOGIN_PATH) {
        to_provider = location(&b.get(&start.router, &to_provider).await).unwrap();
    }
    let callback = p.idp.sign_in(&to_provider).await;
    b.get(&back.router, &callback).await
}

// ----- `/authorize`: the cap and a failed write (Q1, Q3) -----

#[tokio::test]
async fn authorize_at_the_cap_answers_503_on_the_error_page_and_records_too_many_pending() {
    let p = pair(PairOpts {
        caps: (100, 1),
        ..PairOpts::default()
    })
    .await;
    let mut first = signed_in(&p.a, ALICE, 0).await;
    let a = first.get(&p.a.router, &req(1).path()).await;
    assert!(
        location(&a).is_some_and(|l| is_consent_route(&l)),
        "control: one pending authorization fits"
    );
    // The cap is the deployment's: the second request reaches the other
    // handle.
    let mut second = signed_in(&p.b, ALICE, 0).await;
    let a = second.get(&p.b.router, &req(2).path()).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_error_page(&a), "the error page: {}", a.text());
    assert!(a.header("location").is_none(), "no redirect");
    assert!(a.header("set-cookie").is_none(), "no cookie");
    assert_eq!(
        authorize_records(&p),
        vec![(AuditOutcome::Error, Some("too_many_pending"))]
    );
    // The record names the client the request names, and nothing of the
    // signed-in browser or of what the request asked: any site can send a
    // signed-in browser to `/authorize`.
    let rec = p
        .sink
        .records()
        .into_iter()
        .find(|r| r.point == AuditPoint::Authorize)
        .unwrap();
    assert_eq!(rec.client_id.as_ref().map(|c| c.as_str()), Some(WEB.id));
    assert_eq!(rec.subject, None, "no subject");
    assert_eq!(rec.issuer, None, "no issuer");
    assert_eq!(rec.scope, None, "no scope");
    assert_eq!(rec.audience, None, "no audience");
    // The first is untouched: it is shown and answered.
    assert_eq!(first.get(&p.a.router, CONSENT_PATH).await.status, 200);
    assert!(has_code(&location(
        &first.consent(&p.a.router, "allow").await
    )));
}

#[tokio::test]
async fn authorize_with_a_failing_store_answers_503_and_sends_nobody_on() {
    for mode in [BEFORE, AFTER] {
        let p = pair(PairOpts::default()).await;
        p.pending.put_authorization.store(mode, Ordering::SeqCst);
        for signed in [true, false] {
            let mut b = if signed {
                signed_in(&p.a, ALICE, 0).await
            } else {
                Browser::default()
            };
            let a = b.get(&p.a.router, &req(1).path()).await;
            assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "mode {mode}");
            assert!(is_error_page(&a), "the error page: {}", a.text());
            assert!(a.header("location").is_none(), "nobody sent on");
            assert!(a.header("set-cookie").is_none(), "no cookie");
            assert!(b.authorize_cookie().is_none());
        }
        assert_eq!(p.pending.logins(), 0, "no login started");
        // Each failed write is in the sink, and nothing else is: no `Ok`
        // record, and, as at the cap, no principal.
        assert_eq!(
            authorize_records(&p),
            vec![(AuditOutcome::Error, Some("pending_store")); 2],
            "mode {mode}"
        );
        for rec in p.sink.records() {
            assert_eq!(rec.client_id.as_ref().map(|c| c.as_str()), Some(WEB.id));
            assert_eq!((rec.subject, rec.issuer), (None, None), "no principal");
        }
        // A write that committed leaves an orphan no browser holds, dead
        // at the lifetime (Q3).
        let keys = p.pending.authorizations();
        assert_eq!(keys.len(), 2, "both requests put a pending authorization");
        p.a.clock.advance(Duration::from_secs(600));
        let want = if mode == AFTER {
            PendingTake::Expired
        } else {
            PendingTake::Unknown
        };
        assert_eq!(p.pending.memory.take(keys[0]).await.unwrap(), want);
    }
}

#[tokio::test]
async fn a_login_refused_at_the_login_cap_removes_its_pending_authorization() {
    for remove in [OK, BEFORE] {
        let p = pair(PairOpts {
            caps: (1, 100),
            ..PairOpts::default()
        })
        .await;
        p.pending.remove.store(remove, Ordering::SeqCst);
        // The one login slot, held by a plain login.
        let mut other = Browser::default();
        let held = other.get(&p.a.router, LOGIN_PATH).await;
        assert!(held.status.is_redirection(), "control: a login fits");
        let mut b = Browser::default();
        let a = b.get(&p.b.router, &req(1).path()).await;
        assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(a.header("location").is_none(), "nobody sent on");
        assert!(a.header("set-cookie").is_none(), "no cookie");
        let keys = p.pending.authorizations();
        assert_eq!(keys.len(), 1, "the pending authorization was put");
        if remove == OK {
            assert_eq!(
                p.pending.memory.take(keys[0]).await.unwrap(),
                PendingTake::Unknown,
                "removed before the answer"
            );
        } else {
            // The removal failed: the row is left to die at LOGIN_TTL (Q3).
            p.a.clock.advance(Duration::from_secs(600));
            assert_eq!(
                p.pending.memory.take(keys[0]).await.unwrap(),
                PendingTake::Expired,
                "dead at LOGIN_TTL"
            );
        }
    }
}

/// Whether the pending authorization under `key` is gone from the store.
async fn removed(p: &Pair, key: PendingKey) -> bool {
    p.pending.memory.take(key).await.unwrap() == PendingTake::Unknown
}

#[tokio::test]
async fn a_login_whose_write_fails_removes_its_pending_authorization() {
    for mode in [BEFORE, AFTER] {
        let p = pair(PairOpts::default()).await;
        p.pending.put_login.store(mode, Ordering::SeqCst);
        let mut b = Browser::default();
        let a = b.get(&p.a.router, &req(1).path()).await;
        assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "mode {mode}");
        assert!(a.header("location").is_none(), "nobody sent on");
        assert!(a.header("set-cookie").is_none(), "no cookie");
        assert!(p.sink.summary().contains(&(
            AuditPoint::Login,
            AuditOutcome::Error,
            Some("pending_store")
        )));
        let keys = p.pending.authorizations();
        assert_eq!(keys.len(), 1, "the pending authorization was put");
        assert!(removed(&p, keys[0]).await, "removed before the answer");
    }
}

#[tokio::test]
async fn a_login_whose_audit_write_the_host_rejects_removes_its_pending_authorization() {
    let p = pair(PairOpts {
        sink: Sink::failing_at(&[AuditPoint::Login]),
        on_fail: OnFail::Reject(StatusCode::FORBIDDEN),
        ..PairOpts::default()
    })
    .await;
    let mut b = Browser::default();
    let a = b.get(&p.a.router, &req(1).path()).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN, "the host's status");
    assert!(a.header("location").is_none(), "nobody sent on");
    assert!(a.header("set-cookie").is_none(), "no cookie");
    let keys = p.pending.authorizations();
    assert_eq!(keys.len(), 1, "the pending authorization was put");
    assert!(removed(&p, keys[0]).await, "removed before the answer");
}

#[tokio::test]
async fn authorize_whose_provider_discovery_fails_removes_its_pending_authorization() {
    // A handle whose provider is discovered at its first use: no routes()
    // call has discovered it, and the provider's key set fails.
    let idp = FakeIdp::start().await;
    idp.fail_jwks(true);
    let clock = Arc::new(ManualClock::new(SystemTime::now()));
    let pending = Faulty::new(clock.clone(), 100, 100);
    let server = janiform::AuthorizationServerConfig::new(
        common::token::ISSUER,
        common::token::RESOURCES.iter().copied(),
    );
    let jf = janiform::Janiform::new(
        janiform::Config {
            provider: janiform::ProviderConfig::new(
                &idp.issuer,
                common::fake_idp::CLIENT_ID,
                common::authorize::REDIRECT_URL,
            )
            .with_secret(common::fake_idp::APP_SECRET),
            session_ttl: Duration::from_secs(86_400),
        },
        Arc::new(Sessions::default()),
        janiform::AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock)
    .with_authorization_server(
        server,
        common::token::scopes(),
        common::authorize::clients(),
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    )
    .unwrap()
    .with_pending_store(pending.clone());
    let router = jf.compose(axum::Router::new()).unwrap();
    let mut b = Browser::default();
    let a = b.get(&router, &req(1).path()).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(a.header("location").is_none(), "nobody sent on");
    assert!(a.header("set-cookie").is_none(), "no cookie");
    assert_eq!(pending.logins(), 0, "no login started");
    let keys = pending.authorizations();
    assert_eq!(keys.len(), 1, "the pending authorization was put");
    assert_eq!(
        pending.memory.take(keys[0]).await.unwrap(),
        PendingTake::Unknown,
        "removed before the answer"
    );
    // Control: once the provider's key set answers, the same request is
    // sent to the provider.
    idp.fail_jwks(false);
    let a = b.get(&router, &req(2).path()).await;
    assert_eq!(a.status, StatusCode::SEE_OTHER, "control");
}

// ----- The callback's bind (Q3) -----

#[tokio::test]
async fn a_callback_whose_bind_fails_answers_503_and_signs_nobody_in() {
    for mode in [BEFORE, AFTER] {
        let p = pair(PairOpts::default()).await;
        p.pending.bind.store(mode, Ordering::SeqCst);
        let mut b = Browser::default();
        let back = signed_out_through(&p, &mut b, &p.a, &p.a, 0).await;
        assert_eq!(back.status, StatusCode::SERVICE_UNAVAILABLE, "mode {mode}");
        assert!(
            p.a.sessions.saved().is_empty(),
            "the session store holds no new session"
        );
        assert!(
            !back
                .headers
                .get_all("set-cookie")
                .iter()
                .any(|c| c.to_str().unwrap().starts_with(SESSION_COOKIE)),
            "no session cookie"
        );
        assert!(!b.cookies.contains_key(SESSION_COOKIE));
        assert!(back.header("location").is_none(), "nobody sent on");
        assert!(p.sink.summary().contains(&(
            AuditPoint::Callback,
            AuditOutcome::Error,
            Some("pending_store")
        )));
        // Control: with the bind answering, the same flow signs in and
        // continues to the consent route.
        p.pending.bind.store(OK, Ordering::SeqCst);
        let mut b = Browser::default();
        let back = signed_out_through(&p, &mut b, &p.a, &p.a, 0).await;
        assert!(
            location(&back).is_some_and(|l| is_consent_route(&l)),
            "control: {}",
            back.status
        );
        assert_eq!(p.a.sessions.saved().len(), 1);
    }
}

// ----- Across handles -----

#[tokio::test]
async fn a_pending_authorization_started_on_one_handle_is_shown_answered_and_finished_on_another() {
    let p = pair(PairOpts::default()).await;
    // Signed in: /authorize on `a`, the page and the answer on `b`, the
    // code redeemed on `a`.
    let mut b = signed_in(&p.a, ALICE, 0).await;
    let a = b.get(&p.a.router, &req(1).path()).await;
    assert!(location(&a).is_some_and(|l| is_consent_route(&l)));
    let page = b.get(&p.b.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200, "shown on the other handle");
    let answer = b.consent(&p.b.router, "allow").await;
    let loc = location(&answer);
    assert!(has_code(&loc), "answered on the other handle: {loc:?}");
    let form = redeem_form(
        WEB.id,
        &code_of(&loc.unwrap()),
        Some(WEB_CB),
        Some(&verifier(1)),
        None,
    );
    let token = post_token(&p.a.router, &form, &[]).await;
    assert_eq!(token.status, 200, "finished: {}", token.text());
    // Signed out: /authorize on `a`, the callback on `b`, the page on `a`,
    // the answer on `b`.
    let mut b = Browser::default();
    let back = signed_out_through(&p, &mut b, &p.a, &p.b, 0).await;
    assert!(
        location(&back).is_some_and(|l| is_consent_route(&l)),
        "the callback on the other handle continues to consent: {}",
        back.status
    );
    assert_eq!(b.get(&p.a.router, CONSENT_PATH).await.status, 200);
    assert!(has_code(&location(&b.consent(&p.b.router, "allow").await)));
    assert_eq!(codes(&p), 2);
}

#[tokio::test]
async fn two_consent_answers_for_one_pending_authorization_on_two_handles_issue_at_most_one_code() {
    let p = pair(PairOpts::default()).await;
    // In turn: the first, on the other handle, issues; the second, on the
    // starting handle, finds nothing.
    let mut b = signed_in(&p.a, ALICE, 0).await;
    b.get(&p.a.router, &req(1).path()).await;
    let token = b.authorize_cookie().unwrap();
    let first = b.consent(&p.b.router, "allow").await;
    assert!(has_code(&location(&first)), "the first answer issues");
    b.cookies.insert(AUTHORIZE_COOKIE.to_string(), token);
    let second = b.consent(&p.a.router, "allow").await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST);
    assert!(!has_code(&location(&second)));
    assert_eq!(
        authorize_records(&p).last(),
        Some(&(AuditOutcome::Rejected, Some("pending_unknown")))
    );
    assert_eq!(codes(&p), 1);
    // At once: one of the two issues. Ten rounds stay under the grant
    // store's cap of live codes per person.
    for _ in 0..10 {
        let before = codes(&p);
        let mut b = signed_in(&p.a, ALICE, 0).await;
        b.get(&p.a.router, &req(1).path()).await;
        let mut c = b.clone();
        let (x, y) = tokio::join!(
            b.consent(&p.a.router, "allow"),
            c.consent(&p.b.router, "allow")
        );
        let issued = [&x, &y].iter().filter(|a| has_code(&location(a))).count();
        assert_eq!(issued, 1, "{} / {}", x.status, y.status);
        assert_eq!(codes(&p), before + 1, "one code held");
    }
}

#[tokio::test]
async fn a_stale_refusal_is_recorded_once_per_pending_authorization_across_handles() {
    let p = pair(PairOpts {
        max_auth_age: Some(Duration::from_secs(MAX_AGE)),
        ..PairOpts::default()
    })
    .await;
    let mut b = Browser::default();
    signed_out_through(&p, &mut b, &p.a, &p.a, MAX_AGE + 10).await;
    let page = b.get(&p.b.router, CONSENT_PATH).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert_eq!(stale_records(&p), 1, "the first page records it");
    let again = b.get(&p.a.router, CONSENT_PATH).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        stale_records(&p),
        1,
        "the other handle's refresh adds no record"
    );
    // A failed mark is 503 on the error page, and nothing is recorded.
    p.pending.mark.store(BEFORE, Ordering::SeqCst);
    let mut c = Browser::default();
    signed_out_through(&p, &mut c, &p.b, &p.b, MAX_AGE + 10).await;
    let page = c.get(&p.a.router, CONSENT_PATH).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_error_page(&page));
    assert_eq!(
        stale_records(&p),
        1,
        "no auth_stale record on a failed mark"
    );
    assert_eq!(
        authorize_records(&p).last(),
        Some(&(AuditOutcome::Error, Some("pending_store"))),
        "the failed mark is recorded"
    );
    p.pending.mark.store(OK, Ordering::SeqCst);
    assert_eq!(c.get(&p.a.router, CONSENT_PATH).await.status, 400);
    assert_eq!(stale_records(&p), 2, "the next page records it");
}

#[tokio::test]
async fn a_stale_refusal_whose_record_write_failed_is_recorded_again_on_another_handle() {
    let p = pair(PairOpts {
        sink: Sink::failing_at(&[AuditPoint::Authorize]),
        max_auth_age: Some(Duration::from_secs(MAX_AGE)),
        ..PairOpts::default()
    })
    .await;
    let mut b = Browser::default();
    signed_out_through(&p, &mut b, &p.a, &p.a, MAX_AGE + 10).await;
    assert_eq!(b.get(&p.a.router, CONSENT_PATH).await.status, 400);
    assert_eq!(stale_records(&p), 1, "the first write, failed");
    assert_eq!(b.get(&p.b.router, CONSENT_PATH).await.status, 400);
    assert_eq!(stale_records(&p), 2, "the other handle writes it again");
}

#[tokio::test]
async fn a_pending_authorization_bound_to_one_person_and_shown_to_another_is_discarded() {
    let p = pair(PairOpts::default()).await;
    let mut alice = signed_in(&p.a, ALICE, 0).await;
    alice.get(&p.a.router, &req(1).path()).await;
    let token = alice.authorize_cookie().unwrap();
    // Bob's browser carries alice's pending authorization to the other
    // handle (D44).
    let mut bob = signed_in(&p.b, BOB, 0).await;
    bob.cookies.insert(AUTHORIZE_COOKIE.to_string(), token);
    assert_eq!(bob.get(&p.b.router, CONSENT_PATH).await.status, 400);
    assert_eq!(
        alice.get(&p.a.router, CONSENT_PATH).await.status,
        400,
        "discarded: not shown to alice either"
    );
    assert!(!has_code(&location(
        &alice.consent(&p.a.router, "allow").await
    )));
    assert_eq!(codes(&p), 0);
    // Control: shown to its own person, it is shown.
    let mut alice = signed_in(&p.a, ALICE, 0).await;
    alice.get(&p.a.router, &req(2).path()).await;
    assert_eq!(alice.get(&p.b.router, CONSENT_PATH).await.status, 200);
}

// ----- The consent answer's take (Q3) -----

#[tokio::test]
async fn a_failed_take_at_the_consent_answer_answers_503_and_keeps_the_cookie() {
    for mode in [BEFORE, AFTER] {
        let p = pair(PairOpts::default()).await;
        let mut b = signed_in(&p.a, ALICE, 0).await;
        b.get(&p.a.router, &req(1).path()).await;
        let token = b.authorize_cookie().unwrap();
        p.pending.take.store(mode, Ordering::SeqCst);
        let a = b.consent(&p.b.router, "allow").await;
        assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "mode {mode}");
        assert!(a.header("set-cookie").is_none(), "the cookie is kept");
        assert_eq!(b.authorize_cookie(), Some(token));
        assert_eq!(
            authorize_records(&p).last(),
            Some(&(AuditOutcome::Error, Some("pending_store")))
        );
        p.pending.take.store(OK, Ordering::SeqCst);
        // A retry finishes only if the take did not commit.
        let retry = b.consent(&p.a.router, "allow").await;
        assert_eq!(has_code(&location(&retry)), mode == BEFORE, "mode {mode}");
        if mode == AFTER {
            assert_eq!(
                authorize_records(&p).last(),
                Some(&(AuditOutcome::Rejected, Some("pending_unknown")))
            );
        }
    }
}

#[tokio::test]
async fn a_failed_bind_at_the_consent_page_answers_503_on_the_error_page() {
    // Whether the bind failed before the store or after it committed, the
    // page answers 503 and records it; the next page binds again, to the
    // same person, and is shown.
    for mode in [BEFORE, AFTER] {
        let p = pair(PairOpts::default()).await;
        let mut b = signed_in(&p.a, ALICE, 0).await;
        b.get(&p.a.router, &req(1).path()).await;
        p.pending.bind.store(mode, Ordering::SeqCst);
        let page = b.get(&p.b.router, CONSENT_PATH).await;
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "mode {mode}");
        assert!(is_error_page(&page));
        assert_eq!(
            authorize_records(&p),
            vec![(AuditOutcome::Error, Some("pending_store"))],
            "mode {mode}"
        );
        let rec = p.sink.records().pop().unwrap();
        assert_eq!(
            rec.subject.as_ref().map(|s| s.as_str()),
            Some(ALICE),
            "the record names the page's person"
        );
        p.pending.bind.store(OK, Ordering::SeqCst);
        assert_eq!(b.get(&p.b.router, CONSENT_PATH).await.status, 200);
    }
}

#[tokio::test]
async fn a_stale_mark_whose_clear_fails_stays_set_and_the_refusal_stays_unrecorded() {
    let p = pair(PairOpts {
        sink: Sink::failing_at(&[AuditPoint::Authorize]),
        max_auth_age: Some(Duration::from_secs(MAX_AGE)),
        ..PairOpts::default()
    })
    .await;
    p.pending.unmark.store(BEFORE, Ordering::SeqCst);
    let mut b = Browser::default();
    signed_out_through(&p, &mut b, &p.a, &p.a, MAX_AGE + 10).await;
    assert_eq!(b.get(&p.a.router, CONSENT_PATH).await.status, 400);
    assert_eq!(stale_records(&p), 1, "the first write, failed");
    // The mark could not be cleared, so no page writes the refusal again
    // (D53; ADR-0024 Q3): it stays unrecorded, and the page still answers
    // 400.
    assert_eq!(b.get(&p.b.router, CONSENT_PATH).await.status, 400);
    assert_eq!(stale_records(&p), 1, "no second write");
}

// ----- A store that answers another composition's row (D3) -----

#[tokio::test]
async fn a_consent_answer_handed_a_foreign_row_answers_503_spends_the_cookie_and_issues_no_code() {
    for forge in [FOREIGN, AS_LOGIN] {
        let p = pair(PairOpts::default()).await;
        let mut b = signed_in(&p.a, ALICE, 0).await;
        b.get(&p.a.router, &req(1).path()).await;
        assert!(b.authorize_cookie().is_some());
        p.pending.forge.store(forge, Ordering::SeqCst);
        let a = b.consent(&p.b.router, "allow").await;
        assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "forge {forge}");
        assert!(is_error_page(&a), "the error page: {}", a.text());
        assert!(a.header("location").is_none(), "nobody sent on");
        assert!(
            a.headers.get_all("set-cookie").iter().any(|c| c
                .to_str()
                .unwrap()
                .starts_with(AUTHORIZE_COOKIE)
                && c.to_str().unwrap().contains("Max-Age=0")),
            "the take committed: the cookie is spent"
        );
        assert!(b.authorize_cookie().is_none());
        assert_eq!(codes(&p), 0, "no code");
        assert_eq!(
            authorize_records(&p),
            vec![(AuditOutcome::Error, Some("pending_store"))]
        );
        // Control: the same request through an honest store issues.
        p.pending.forge.store(HONEST, Ordering::SeqCst);
        let mut c = signed_in(&p.a, ALICE, 0).await;
        c.get(&p.a.router, &req(2).path()).await;
        assert!(has_code(&location(&c.consent(&p.b.router, "allow").await)));
    }
}

#[tokio::test]
async fn a_consent_page_handed_a_foreign_row_answers_503_as_for_a_failed_bind() {
    let p = pair(PairOpts::default()).await;
    let mut b = signed_in(&p.a, ALICE, 0).await;
    b.get(&p.a.router, &req(1).path()).await;
    p.pending.forge.store(FOREIGN, Ordering::SeqCst);
    let page = b.get(&p.b.router, CONSENT_PATH).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_error_page(&page), "the error page: {}", page.text());
    assert!(
        !page.text().contains(WEB.id),
        "the forged row's request is not shown"
    );
    assert_eq!(
        authorize_records(&p),
        vec![(AuditOutcome::Error, Some("pending_store"))]
    );
    // Control: through an honest store, the same pending authorization is
    // shown.
    p.pending.forge.store(HONEST, Ordering::SeqCst);
    assert_eq!(b.get(&p.b.router, CONSENT_PATH).await.status, 200);
}
