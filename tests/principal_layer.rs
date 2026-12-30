//! The principal layer and extractor, end to end through an axum router.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::{header, Request, StatusCode};
use janiform::{
    AuditMode, Config, IssuerId, Janiform, ManualClock, MemorySessionStore, Principal,
    ProviderConfig, SessionDigest, SessionId, SessionRecord, SessionStore, SubjectId,
    VerifiedPrincipal, SESSION_COOKIE,
};
use tower::ServiceExt;

/// What the protected handler observed, in call order.
type Seen = Arc<Mutex<Vec<Principal>>>;

async fn protected(State(seen): State<Seen>, who: VerifiedPrincipal) -> StatusCode {
    seen.lock().unwrap().push(who.into_principal());
    StatusCode::OK
}

struct Harness {
    store: Arc<MemorySessionStore>,
    seen: Seen,
    app: Router,
}

fn harness() -> Harness {
    harness_audited(AuditMode::DiagnosticOnly)
}

fn harness_audited(audit: AuditMode) -> Harness {
    let store = Arc::new(MemorySessionStore::default());
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new("https://idp.test", "app", "https://app.test/callback"),
            session_ttl: Duration::from_secs(3600),
        },
        store.clone(),
        audit,
    )
    .unwrap();
    let seen = Seen::default();
    let app = Router::new()
        .route("/protected", get(protected))
        .layer(jf.layer())
        .with_state(seen.clone());
    Harness { store, seen, app }
}

fn record(id: &str, subject: &str, expires_at: SystemTime) -> SessionRecord {
    SessionRecord {
        digest: SessionDigest::of(&SessionId::new(id)),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new("https://idp.test"),
        expires_at,
        auth_time: None,
    }
}

/// The principal a handler should see for a session stored by `record`,
/// written out rather than taken from `SessionRecord::principal`, the code
/// under test.
fn principal(id: &str, subject: &str) -> Principal {
    Principal {
        subject: SubjectId::new(subject),
        issuer: IssuerId::new("https://idp.test"),
        session: Some(SessionId::new(id)),
    }
}

fn in_an_hour() -> SystemTime {
    SystemTime::now() + Duration::from_secs(3600)
}

async fn get_protected(app: &Router, cookie: Option<&str>) -> StatusCode {
    get_protected_with(app, cookie.map(str::as_bytes).as_slice()).await
}

/// The same, with a `Cookie` header for each of `cookies`.
async fn get_protected_with(app: &Router, cookies: &[&[u8]]) -> StatusCode {
    let mut req = Request::get("/protected");
    for c in cookies {
        req = req.header(header::COOKIE, *c);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    resp.status()
}

fn session_cookie(id: &str) -> String {
    format!("{SESSION_COOKIE}={id}")
}

#[tokio::test]
async fn no_session_is_401() {
    let h = harness();
    assert_eq!(get_protected(&h.app, None).await, StatusCode::UNAUTHORIZED);
    assert!(h.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unknown_session_cookie_is_401() {
    let h = harness();
    let status = get_protected(&h.app, Some(&session_cookie("never-saved"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn handler_sees_the_stored_principal() {
    let h = harness();
    let rec = record("s-alice", "alice", in_an_hour());
    h.store.save(rec.clone(), SystemTime::now()).await.unwrap();

    let cookie = format!("theme=dark; {}", session_cookie("s-alice"));
    assert_eq!(get_protected(&h.app, Some(&cookie)).await, StatusCode::OK);

    assert_eq!(*h.seen.lock().unwrap(), vec![principal("s-alice", "alice")]);
}

/// The host's provider changed and its session store stayed (#318): a
/// session the old provider vouched for is not one here.
#[tokio::test]
async fn a_session_of_another_provider_is_401() {
    let h = harness();
    let rec = SessionRecord {
        issuer: IssuerId::new("https://old-idp.test"),
        ..record("s-alice", "alice", in_an_hour())
    };
    h.store.save(rec, SystemTime::now()).await.unwrap();
    let status = get_protected(&h.app, Some(&session_cookie("s-alice"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn two_sessions_yield_two_principals() {
    let h = harness();
    let alice = record("s-alice", "alice", in_an_hour());
    let bob = record("s-bob", "bob", in_an_hour());
    h.store
        .save(alice.clone(), SystemTime::now())
        .await
        .unwrap();
    h.store.save(bob.clone(), SystemTime::now()).await.unwrap();

    let a = get_protected(&h.app, Some(&session_cookie("s-alice"))).await;
    let b = get_protected(&h.app, Some(&session_cookie("s-bob"))).await;
    assert_eq!((a, b), (StatusCode::OK, StatusCode::OK));

    let seen = h.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![principal("s-alice", "alice"), principal("s-bob", "bob")]
    );
    assert_ne!(seen[0], seen[1]);
}

#[tokio::test]
async fn expired_session_is_401() {
    let h = harness();
    let past = SystemTime::now() - Duration::from_secs(1);
    h.store
        .save(record("s-old", "alice", past), SystemTime::now())
        .await
        .unwrap();

    let status = get_protected(&h.app, Some(&session_cookie("s-old"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn revoked_session_is_401() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    let cookie = session_cookie("s-alice");
    assert_eq!(get_protected(&h.app, Some(&cookie)).await, StatusCode::OK);

    h.store
        .revoke(SessionDigest::of(&SessionId::new("s-alice")))
        .await
        .unwrap();

    assert_eq!(
        get_protected(&h.app, Some(&cookie)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn ambiguous_session_cookies_are_401() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    h.store
        .save(record("s-bob", "bob", in_an_hour()), SystemTime::now())
        .await
        .unwrap();

    let cookie = format!("{}; {}", session_cookie("s-alice"), session_cookie("s-bob"));
    let status = get_protected(&h.app, Some(&cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unresolved_inner_session_drops_an_outer_principal() {
    // Two janiform layers: the outer store knows the session, the inner one doesn't.
    // The inner lookup did not authenticate anyone, so the handler must not see the
    // principal the outer layer attached.
    let outer_store = Arc::new(MemorySessionStore::default());
    outer_store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    let inner_store = Arc::new(MemorySessionStore::default());
    let mk = |store: Arc<MemorySessionStore>| {
        Janiform::new(
            Config {
                provider: ProviderConfig::new(
                    "https://idp.test",
                    "app",
                    "https://app.test/callback",
                ),
                session_ttl: Duration::from_secs(3600),
            },
            store,
            AuditMode::DiagnosticOnly,
        )
        .unwrap()
    };
    let (outer, inner) = (mk(outer_store), mk(inner_store));
    let seen = Seen::default();
    let app = Router::new()
        .route("/protected", get(protected))
        .layer(inner.layer())
        .layer(outer.layer())
        .with_state(seen.clone());
    let status = get_protected(&app, Some(&session_cookie("s-alice"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_valid_and_an_empty_session_cookie_are_ambiguous() {
    // Two session cookies are ambiguous whatever their values or order.
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    for cookie in [
        format!("{SESSION_COOKIE}=s-alice; {SESSION_COOKIE}="),
        format!("{SESSION_COOKIE}=; {SESSION_COOKIE}=s-alice"),
    ] {
        assert_eq!(
            get_protected(&h.app, Some(&cookie)).await,
            StatusCode::UNAUTHORIZED,
            "cookie header: {cookie}"
        );
    }
    assert!(h.seen.lock().unwrap().is_empty());
}

/// Another application on the host can set a cookie that is not ASCII. It
/// says nothing about the session.
#[tokio::test]
async fn a_cookie_that_is_not_ascii_does_not_hide_the_session() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    let session = session_cookie("s-alice");
    let session = session.as_bytes();
    // UTF-8, then Latin-1.
    for city in ["city=Zürich".as_bytes(), b"city=Z\xFCrich"] {
        for cookies in [
            &[&[city, session].join(&b"; "[..])[..]][..],
            &[&[session, city].join(&b"; "[..])],
            &[city, session],
        ] {
            let status = get_protected_with(&h.app, cookies).await;
            assert_eq!(status, StatusCode::OK, "cookie headers: {cookies:?}");
        }
    }
}

/// A cookie whose name only starts with the session cookie's is another
/// application's: it is not counted beside the session's, and it signs nobody
/// in.
#[tokio::test]
async fn a_cookie_with_a_longer_name_is_not_the_session_cookie() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    let session = session_cookie("s-alice");
    let longer = format!("{SESSION_COOKIE}2=x");
    for cookie in [
        format!("{session}; {longer}"),
        format!("{longer}; {session}"),
    ] {
        let status = get_protected(&h.app, Some(&cookie)).await;
        assert_eq!(status, StatusCode::OK, "cookie header: {cookie}");
    }
    assert_eq!(h.seen.lock().unwrap().len(), 2);

    let alone = format!("{SESSION_COOKIE}2=s-alice");
    let status = get_protected(&h.app, Some(&alone)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.seen.lock().unwrap().len(), 2);
}

/// Two session cookies are ambiguous whatever they hold, in one header or
/// two.
#[tokio::test]
async fn a_session_cookie_that_is_not_ascii_is_counted() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), SystemTime::now())
        .await
        .unwrap();
    let session = session_cookie("s-alice");
    let session = session.as_bytes();
    // UTF-8, then Latin-1.
    let utf8 = session_cookie("Zürich");
    let latin1 = [session_cookie("").as_bytes(), b"Z\xFCrich"].concat();
    for other in [utf8.as_bytes(), &latin1] {
        for cookies in [
            &[&[session, other].join(&b"; "[..])[..]][..],
            &[session, other],
            &[other, session],
            &[other],
        ] {
            let status = get_protected_with(&h.app, cookies).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "cookie headers: {cookies:?}"
            );
        }
    }
    assert!(h.seen.lock().unwrap().is_empty());
}

fn clocked_harness(clock: Arc<ManualClock>) -> Harness {
    let store = Arc::new(MemorySessionStore::default());
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new("https://idp.test", "app", "https://app.test/callback"),
            session_ttl: Duration::from_secs(3600),
        },
        store.clone(),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock);
    let seen = Seen::default();
    let app = Router::new()
        .route("/protected", get(protected))
        .layer(jf.layer())
        .with_state(seen.clone());
    Harness { store, seen, app }
}

/// A fixed instant, far from the real clock, so a test that accidentally
/// reads `SystemTime::now()` cannot pass by luck.
fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000)
}

#[tokio::test]
async fn session_is_dead_at_its_expiry_instant() {
    // `expires_at` is the first instant the session is invalid.
    let clock = Arc::new(ManualClock::new(t0()));
    let h = clocked_harness(clock.clone());
    let expires_at = t0() + Duration::from_secs(60);
    h.store
        .save(record("s-alice", "alice", expires_at), t0())
        .await
        .unwrap();
    let cookie = session_cookie("s-alice");

    clock.set(expires_at - Duration::from_nanos(1));
    assert_eq!(get_protected(&h.app, Some(&cookie)).await, StatusCode::OK);

    clock.set(expires_at);
    assert_eq!(
        get_protected(&h.app, Some(&cookie)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_live_session_expires_as_the_host_clock_advances() {
    let clock = Arc::new(ManualClock::new(t0()));
    let h = clocked_harness(clock.clone());
    h.store
        .save(
            record("s-alice", "alice", t0() + Duration::from_secs(60)),
            t0(),
        )
        .await
        .unwrap();
    let cookie = session_cookie("s-alice");
    assert_eq!(get_protected(&h.app, Some(&cookie)).await, StatusCode::OK);

    clock.advance(Duration::from_secs(61));
    assert_eq!(
        get_protected(&h.app, Some(&cookie)).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_principal_layer_never_writes_audit_records() {
    // The layer only reads an existing session; it is not an audit point,
    // so required audit adds nothing to it, whatever the request carries.
    let sink = common::audit::Sink::acking();
    let on_fail = common::audit::Decide::new(janiform::OnFail::Proceed);
    let h = harness_audited(common::audit::required(&sink, &on_fail));
    h.store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    h.store
        .save(
            record("s-old", "alice", SystemTime::now() - Duration::from_secs(1)),
            t0(),
        )
        .await
        .unwrap();
    let cookies = [
        None,
        Some(session_cookie("s-alice")),
        Some(session_cookie("s-old")),
        Some(session_cookie("never-saved")),
        Some(format!(
            "{}; {}",
            session_cookie("s-alice"),
            session_cookie("s-old")
        )),
    ];
    for cookie in &cookies {
        get_protected(&h.app, cookie.as_deref()).await;
    }
    assert_eq!(
        h.seen.lock().unwrap().len(),
        1,
        "the live session got through"
    );
    assert!(sink.records().is_empty(), "{:?}", sink.records());
    assert!(on_fail.asked().is_empty());
}

/// A session's stored digest, as a leaked table or backup shows it, does
/// not sign anyone in when presented as the cookie: as hex in either case
/// or as base64url, it is hashed again and names no session (ADR-0021
/// D92). The control: the session's own id does.
#[tokio::test]
async fn a_stored_digest_presented_as_the_cookie_signs_nobody_in() {
    use base64::Engine as _;
    let h = harness();
    let rec = record("s-alice", "alice", in_an_hour());
    h.store.save(rec.clone(), t0()).await.unwrap();
    let bytes = rec.digest.as_bytes();
    let lower: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let upper: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    for leaked in [lower, upper, b64] {
        let status = get_protected(&h.app, Some(&session_cookie(&leaked))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{leaked}");
    }
    assert!(h.seen.lock().unwrap().is_empty());
    let status = get_protected(&h.app, Some(&session_cookie("s-alice"))).await;
    assert_eq!(status, StatusCode::OK);
}
