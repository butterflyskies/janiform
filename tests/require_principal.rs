//! `require_principal()`: a layer a host puts on a whole subtree so that
//! nothing in it is served without a principal, whether or not its
//! handlers ask for one. Placed inside `Janiform::layer()`, it refuses a
//! request that carries no live session with the `VerifiedPrincipal`
//! extractor's own response, and passes every other request through, its principal
//! unchanged. Placed outside, it runs before any principal is attached and
//! refuses everyone.
//!
//! The documented assembly is: build the subtree completely, add
//! `route_layer(require_principal())` last, then merge it under `layer()`.
//! A route added after `route_layer` is not guarded; one test below pins
//! that hazard so that a change in axum's behaviour is noticed.
//!
//! The generated test at the end checks the invariant ADR-0003 asks for:
//! over random session stores, cookie headers, methods and paths, the
//! guarded subtree is served exactly when the extractor's route is, and
//! every refusal is the extractor's response.
//!
//! Mutants checked by hand against these tests (ADR-0003), each applied to
//! `RequirePrincipalService::call` in `src/layer.rs` at 3097a2f, run, and
//! reverted; "generated" is
//! `the_guarded_subtree_is_served_exactly_when_the_extractor_is`:
//! - refusal: open, the guard never refuses:
//!   `a_nested_service_is_refused_without_a_session`,
//!   `a_plain_handler_in_the_subtree_is_guarded_too`,
//!   `every_route_in_a_subtree_assembled_before_route_layer_is_guarded`,
//!   `a_principal_attached_before_janiforms_layer_does_not_get_through`,
//!   `outside_janiforms_layer_it_refuses_everyone`,
//!   `a_subtree_fallback_is_guarded_only_when_wrapped_itself`,
//!   `hazard_a_route_added_after_route_layer_is_not_guarded` (its `/plain`
//!   half), `the_layer_and_the_extractor_agree_on_every_session_case` and
//!   generated fail.
//! - served: closed, the guard refuses everyone:
//!   `a_nested_service_is_served_with_a_live_session`,
//!   `a_plain_handler_in_the_subtree_is_guarded_too`,
//!   `every_route_in_a_subtree_assembled_before_route_layer_is_guarded`,
//!   `the_inner_handler_gets_the_sessions_principal_unchanged`,
//!   `a_subtree_fallback_is_guarded_only_when_wrapped_itself`,
//!   `the_layer_and_the_extractor_agree_on_every_session_case` and
//!   generated fail.
//! - principal unchanged: the guard removes the `VerifiedPrincipal` before the
//!   inner call: `the_inner_handler_gets_the_sessions_principal_unchanged`,
//!   `every_route_in_a_subtree_assembled_before_route_layer_is_guarded`
//!   and generated fail. The guard sets the subject to another one:
//!   `the_inner_handler_gets_the_sessions_principal_unchanged` and
//!   generated fail.
//! - refusal is the extractor's response: 403 for 401: the same nine
//!   tests as the open mutant fail. 401 with a text body, and separately
//!   401 with an added `WWW-Authenticate` header: each fails only
//!   `the_layer_and_the_extractor_agree_on_every_session_case` and
//!   generated.
//!
//! No mutant of the guard reaches the routes it does not wrap. Those
//! invariants were checked by mutating `harness()` instead: `layer` for
//! `route_layer` fails `a_path_no_route_matches_is_still_404`;
//! `route_layer` on the whole merged router fails
//! `routes_outside_the_subtree_stay_public`. The hazard test's `/late`
//! half pins axum, not janiform, and no mutant here turns it red.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::response::Response;
use axum::routing::{get, MethodRouter};
use axum::Router;
use http::{header, Method, Request, StatusCode};
use janiform::{
    require_principal, AuditMode, Config, IssuerId, Janiform, ManualClock, MemorySessionStore,
    Principal, ProviderConfig, SessionDigest, SessionId, SessionRecord, SessionStore, SubjectId,
    VerifiedPrincipal, SESSION_COOKIE,
};
use proptest::prelude::*;
use tower::{service_fn, Layer, ServiceExt};

/// How many requests reached the guarded nested service.
type Served = Arc<AtomicUsize>;

/// A nested service, like an MCP endpoint, that never asks for a principal.
/// It answers any method.
fn mcp_service(
    served: Served,
) -> impl tower::Service<
    Request<Body>,
    Response = Response,
    Error = Infallible,
    Future = impl Send + 'static,
> + Clone
       + Send
       + Sync
       + 'static {
    service_fn(move |_req: Request<Body>| {
        let served = served.clone();
        async move {
            served.fetch_add(1, Ordering::SeqCst);
            Ok::<_, Infallible>(Response::new(Body::from("mcp")))
        }
    })
}

/// A route handler that never asks for a principal either.
async fn plain() -> &'static str {
    "plain"
}

/// A handler protected the opt-in way, by the extractor.
async fn protected(_who: VerifiedPrincipal) -> &'static str {
    "protected"
}

/// A handler inside the guarded subtree that reports the principal it was
/// handed, field by field.
async fn whoami(who: VerifiedPrincipal) -> String {
    describe(&who)
}

fn describe(who: &Principal) -> String {
    format!(
        "{}|{}|{}",
        who.subject.as_str(),
        who.issuer.as_str(),
        who.session.as_ref().map_or("", |s| s.as_str())
    )
}

async fn health() -> &'static str {
    "ok"
}

/// GET and POST, for every route the tests guard.
fn get_post<H, T>(h: H) -> MethodRouter
where
    H: axum::handler::Handler<T, ()> + Clone,
    T: 'static,
{
    get(h.clone()).post(h)
}

struct Harness {
    store: Arc<MemorySessionStore>,
    served: Served,
    app: Router,
}

const ISSUER: &str = "https://idp.test";

/// Where the test clock stands; session expiries are set around it.
fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000)
}

fn janiform(store: Arc<MemorySessionStore>) -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(ISSUER, "app", "https://app.test/callback"),
            session_ttl: Duration::from_secs(3600),
        },
        store,
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(Arc::new(ManualClock::new(t0())))
}

/// The guarded subtree, assembled completely: plain routes and a nested
/// service, none of which asks for a principal, and one that reports the
/// principal it is handed.
fn subtree(served: Served) -> Router {
    Router::new()
        .route("/plain", get_post(plain))
        .route("/whoami", get_post(whoami))
        .nest_service("/mcp", mcp_service(served))
}

/// The paths in [`subtree`], one per route, the nested service's twice.
const GUARDED: [&str; 4] = ["/plain", "/whoami", "/mcp", "/mcp/tools"];

/// The nested service's own path and two depths below it.
const MCP_PATHS: [&str; 3] = ["/mcp", "/mcp/x", "/mcp/x/y"];

/// The host as documented: the subtree assembled completely,
/// `route_layer(require_principal())` last, merged under `layer()`, with a
/// public route and an extractor-protected route beside it.
fn harness() -> Harness {
    let store = Arc::new(MemorySessionStore::default());
    let jf = janiform(store.clone());
    let served = Served::default();
    let app = Router::new()
        .route("/health", get(health))
        .route("/protected", get_post(protected))
        .merge(subtree(served.clone()).route_layer(require_principal()))
        .layer(jf.layer());
    Harness { store, served, app }
}

fn record(id: &str, subject: &str, expires_at: SystemTime) -> SessionRecord {
    SessionRecord {
        digest: SessionDigest::of(&SessionId::new(id)),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(ISSUER),
        expires_at,
        auth_time: None,
    }
}

fn in_an_hour() -> SystemTime {
    t0() + Duration::from_secs(3600)
}

fn session_cookie(id: &str) -> String {
    format!("{SESSION_COOKIE}={id}")
}

/// Status, headers and body of a response, for comparing two in full.
type Seen = (StatusCode, http::HeaderMap, Vec<u8>);

async fn send_with(app: &Router, method: Method, path: &str, cookie: Option<&str>) -> Seen {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (mut parts, body) = resp.into_parts();
    // axum's route sets Content-Length on what a route returns, and the
    // guard answers from outside the route; that framing header is the
    // server's, not part of either rejection, so it is left out.
    parts.headers.remove(header::CONTENT_LENGTH);
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    (parts.status, parts.headers, body.to_vec())
}

async fn send(app: &Router, path: &str, cookie: Option<&str>) -> Seen {
    send_with(app, Method::GET, path, cookie).await
}

async fn status(app: &Router, path: &str, cookie: Option<&str>) -> StatusCode {
    send(app, path, cookie).await.0
}

#[tokio::test]
async fn a_nested_service_is_refused_without_a_session() {
    // The nested service's own path and paths below it, so a change in how
    // `nest_service` registers its wildcard cannot slip past.
    let h = harness();
    for path in MCP_PATHS {
        for method in [Method::GET, Method::POST] {
            assert_eq!(
                send_with(&h.app, method.clone(), path, None).await.0,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
            assert_eq!(
                send_with(
                    &h.app,
                    method.clone(),
                    path,
                    Some(&session_cookie("never-saved"))
                )
                .await
                .0,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
    }
    assert_eq!(h.served.load(Ordering::SeqCst), 0, "the service never ran");
}

#[tokio::test]
async fn a_nested_service_is_served_with_a_live_session() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    for path in MCP_PATHS {
        for method in [Method::GET, Method::POST] {
            let (st, _, body) = send_with(
                &h.app,
                method.clone(),
                path,
                Some(&session_cookie("s-alice")),
            )
            .await;
            assert_eq!(
                (st, body.as_slice()),
                (StatusCode::OK, &b"mcp"[..]),
                "{method} {path}"
            );
        }
    }
    assert_eq!(
        h.served.load(Ordering::SeqCst),
        MCP_PATHS.len() * 2,
        "once per path and method"
    );
}

#[tokio::test]
async fn a_plain_handler_in_the_subtree_is_guarded_too() {
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    for method in [Method::GET, Method::POST] {
        assert_eq!(
            send_with(&h.app, method.clone(), "/plain", None).await.0,
            StatusCode::UNAUTHORIZED,
            "{method}"
        );
        assert_eq!(
            send_with(
                &h.app,
                method.clone(),
                "/plain",
                Some(&session_cookie("s-alice"))
            )
            .await
            .0,
            StatusCode::OK,
            "{method}"
        );
    }
}

#[tokio::test]
async fn the_inner_handler_gets_the_sessions_principal_unchanged() {
    // The guard passes the request on as it found it: the handler behind it
    // extracts the principal the principal layer attached, every field of
    // it. A guard that removed or replaced the extension would fail here.
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    let want = Principal {
        subject: SubjectId::new("alice"),
        issuer: IssuerId::new(ISSUER),
        session: Some(SessionId::new("s-alice")),
    };
    for method in [Method::GET, Method::POST] {
        let (st, _, body) = send_with(
            &h.app,
            method.clone(),
            "/whoami",
            Some(&session_cookie("s-alice")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{method}");
        assert_eq!(
            String::from_utf8(body).unwrap(),
            describe(&want),
            "{method}"
        );
    }
}

#[tokio::test]
async fn every_route_in_a_subtree_assembled_before_route_layer_is_guarded() {
    // The documented order: every route first, `route_layer` last. Each of
    // them, by each method, is refused without a session and served with one.
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    let alice = session_cookie("s-alice");
    for path in GUARDED {
        for method in [Method::GET, Method::POST] {
            assert_eq!(
                send_with(&h.app, method.clone(), path, None).await.0,
                StatusCode::UNAUTHORIZED,
                "{method} {path} without a session"
            );
            assert_eq!(
                send_with(&h.app, method.clone(), path, Some(&alice))
                    .await
                    .0,
                StatusCode::OK,
                "{method} {path} with a live session"
            );
        }
    }
}

#[tokio::test]
async fn hazard_a_route_added_after_route_layer_is_not_guarded() {
    // NOT desired behaviour: this test documents the hazard the rustdoc and
    // ADR-0009 warn of. axum's `route_layer` wraps only the routes present
    // when it is called, so `/late`, added after it, is served to anyone.
    // If axum changes that, this test fails, and the docs' ordering
    // contract should be revisited.
    let store = Arc::new(MemorySessionStore::default());
    let jf = janiform(store);
    let served = Served::default();
    let wrong_order = subtree(served.clone())
        .route_layer(require_principal())
        .route("/late", get_post(plain));
    let app = Router::new().merge(wrong_order).layer(jf.layer());
    for method in [Method::GET, Method::POST] {
        assert_eq!(
            send_with(&app, method.clone(), "/late", None).await.0,
            StatusCode::OK,
            "{method} /late, added after route_layer, is open"
        );
        assert_eq!(
            send_with(&app, method.clone(), "/plain", None).await.0,
            StatusCode::UNAUTHORIZED,
            "{method} /plain, added before, is still guarded"
        );
    }
}

#[tokio::test]
async fn routes_outside_the_subtree_stay_public() {
    // The layer guards only what it wraps; ADR-0001's public routes are
    // untouched.
    let h = harness();
    assert_eq!(status(&h.app, "/health", None).await, StatusCode::OK);
}

#[tokio::test]
async fn a_path_no_route_matches_is_still_404() {
    // On the subtree's routes, the guard does not reach the merged router's
    // fallback, so an unknown path is not found rather than unauthorized.
    let h = harness();
    assert_eq!(
        status(&h.app, "/nowhere", None).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_subtree_fallback_is_guarded_only_when_wrapped_itself() {
    // `route_layer` does not reach the subtree's fallback; the rustdoc's
    // recipe for a guarded fallback wraps the fallback service itself.
    let store = Arc::new(MemorySessionStore::default());
    store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    let jf = janiform(store);
    let open = Router::new()
        .route("/plain", get(plain))
        .fallback(plain)
        .route_layer(require_principal());
    let open = Router::new().merge(open).layer(jf.layer());
    assert_eq!(status(&open, "/other", None).await, StatusCode::OK);

    let fallback = Router::new()
        .route("/plain", get(plain))
        .fallback_service(require_principal().layer(get(plain)))
        .route_layer(require_principal());
    let app = Router::new().merge(fallback).layer(jf.layer());
    assert_eq!(status(&app, "/other", None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        status(&app, "/other", Some(&session_cookie("s-alice"))).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_layer_and_the_extractor_agree_on_every_session_case() {
    // The fixed cases, named; the generated test below covers the space.
    // For each kind of session the extractor sees, the guarded subtree is
    // served exactly when the extractor's handler is, and a refusal is the
    // extractor's response, byte for byte.
    let h = harness();
    h.store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    h.store
        .save(
            record("s-old", "alice", t0() - Duration::from_secs(1)),
            t0(),
        )
        .await
        .unwrap();
    h.store
        .save(record("s-gone", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    h.store
        .revoke(SessionDigest::of(&SessionId::new("s-gone")))
        .await
        .unwrap();
    let cases = [
        None,
        Some(session_cookie("s-alice")),
        Some(session_cookie("s-old")),
        Some(session_cookie("s-gone")),
        Some(session_cookie("never-saved")),
        Some(format!("{SESSION_COOKIE}=")),
        Some(format!(
            "{}; {}",
            session_cookie("s-alice"),
            session_cookie("s-old")
        )),
    ];
    for cookie in &cases {
        for method in [Method::GET, Method::POST] {
            let by_extractor =
                send_with(&h.app, method.clone(), "/protected", cookie.as_deref()).await;
            let by_layer = send_with(&h.app, method.clone(), "/mcp", cookie.as_deref()).await;
            assert_eq!(
                by_layer.0 == StatusCode::OK,
                by_extractor.0 == StatusCode::OK,
                "{method} cookie: {cookie:?}"
            );
            if by_extractor.0 != StatusCode::OK {
                assert_eq!(by_layer, by_extractor, "{method} cookie: {cookie:?}");
            }
        }
    }
    assert_eq!(
        h.served.load(Ordering::SeqCst),
        2,
        "only the live session, once per method"
    );
}

#[tokio::test]
async fn a_principal_attached_before_janiforms_layer_does_not_get_through() {
    // `layer()` strips a principal it did not authenticate, and the guard
    // runs after it, so a value planted further out is refused, even one
    // another principal layer verified from its own store.
    let outer_store = Arc::new(MemorySessionStore::default());
    outer_store
        .save(record("s-forged", "mallory", in_an_hour()), t0())
        .await
        .unwrap();
    let outer = janiform(outer_store);
    let jf = janiform(Arc::new(MemorySessionStore::default()));
    let served = Served::default();
    let app = Router::new()
        .merge(subtree(served.clone()).route_layer(require_principal()))
        .layer(jf.layer())
        .layer(outer.layer());
    let cookie = session_cookie("s-forged");
    assert_eq!(
        status(&app, "/mcp", Some(&cookie)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(served.load(Ordering::SeqCst), 0);
    // The control: the outer layer alone does attach the principal, and the
    // guard serves it.
    let control = Router::new()
        .merge(subtree(served.clone()).route_layer(require_principal()))
        .layer(outer.layer());
    assert_eq!(
        status(&control, "/mcp", Some(&cookie)).await,
        StatusCode::OK
    );
    assert_eq!(served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn outside_janiforms_layer_it_refuses_everyone() {
    // The order matters: placed outside `layer()`, the guard runs before any
    // principal is attached, so even a live session is refused. That fails
    // closed, which is why it is the order to get wrong.
    let store = Arc::new(MemorySessionStore::default());
    store
        .save(record("s-alice", "alice", in_an_hour()), t0())
        .await
        .unwrap();
    let jf = janiform(store);
    let served = Served::default();
    let app = Router::new()
        .merge(subtree(served.clone()))
        .layer(jf.layer())
        .layer(require_principal());
    assert_eq!(
        status(&app, "/mcp", Some(&session_cookie("s-alice"))).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

// The generated invariant (ADR-0003).

/// The sessions the generated test can store, by id `s-{i}`.
const SESSIONS: usize = 3;

/// What happened to a stored session before the request.
#[derive(Debug, Clone, Copy)]
enum State {
    Live,
    Expired,
    /// Expires exactly at `t0`: dead at that instant.
    ExpiresNow,
    Revoked,
    NeverSaved,
}

fn state() -> impl Strategy<Value = State> {
    prop_oneof![
        3 => Just(State::Live),
        1 => Just(State::Expired),
        1 => Just(State::ExpiresNow),
        1 => Just(State::Revoked),
        1 => Just(State::NeverSaved),
    ]
}

/// One item of a request's `Cookie` header.
#[derive(Debug, Clone)]
enum Crumb {
    /// The session cookie naming session `i`.
    Session(usize),
    /// The session cookie naming an id that was never stored.
    Unknown,
    /// The session cookie with an empty value.
    Empty,
    /// Some other cookie.
    Other,
    /// A cookie whose name is the session cookie's without the prefix.
    Unprefixed(usize),
    /// A cookie whose name is the session cookie's and one character more.
    Longer(usize),
}

fn crumb() -> impl Strategy<Value = Crumb> {
    prop_oneof![
        6 => (0..SESSIONS).prop_map(Crumb::Session),
        1 => Just(Crumb::Unknown),
        1 => Just(Crumb::Empty),
        1 => Just(Crumb::Other),
        1 => (0..SESSIONS).prop_map(Crumb::Unprefixed),
        1 => (0..SESSIONS).prop_map(Crumb::Longer),
    ]
}

fn crumb_text(c: &Crumb) -> String {
    match c {
        Crumb::Session(i) => session_cookie(&format!("s-{i}")),
        Crumb::Unknown => session_cookie("s-never-stored"),
        Crumb::Empty => format!("{SESSION_COOKIE}="),
        Crumb::Other => "theme=dark".to_owned(),
        Crumb::Unprefixed(i) => format!("janiform_session=s-{i}"),
        Crumb::Longer(i) => format!("{SESSION_COOKIE}2=s-{i}"),
    }
}

/// The stored-session indexes the session cookies in `cookie` name, one
/// entry per session cookie (an unknown or empty one counts as `usize::MAX`).
fn crumbs_named(cookie: Option<&str>) -> Vec<usize> {
    let prefix = format!("{SESSION_COOKIE}=");
    cookie
        .unwrap_or("")
        .split("; ")
        .filter_map(|c| c.strip_prefix(prefix.as_str()))
        .map(|v| {
            v.strip_prefix("s-")
                .and_then(|n| n.parse().ok())
                .unwrap_or(usize::MAX)
        })
        .collect()
}

fn method() -> impl Strategy<Value = Method> {
    prop_oneof![Just(Method::GET), Just(Method::POST)]
}

async fn agree(
    states: Vec<State>,
    crumbs: Option<Vec<Crumb>>,
    method: Method,
    path: &'static str,
) -> Result<(), TestCaseError> {
    let h = harness();
    for (i, st) in states.iter().enumerate() {
        let id = format!("s-{i}");
        let subject = format!("user-{i}");
        match st {
            State::Live => {
                h.store
                    .save(record(&id, &subject, in_an_hour()), t0())
                    .await
            }
            State::Expired => {
                h.store
                    .save(record(&id, &subject, t0() - Duration::from_secs(1)), t0())
                    .await
            }
            State::ExpiresNow => h.store.save(record(&id, &subject, t0()), t0()).await,
            State::Revoked => {
                h.store
                    .save(record(&id, &subject, in_an_hour()), t0())
                    .await
                    .unwrap();
                h.store.revoke(SessionDigest::of(&SessionId::new(id))).await
            }
            State::NeverSaved => Ok(()),
        }
        .unwrap();
    }
    let cookie = crumbs.map(|cs| cs.iter().map(crumb_text).collect::<Vec<_>>().join("; "));
    let by_extractor = send_with(&h.app, method.clone(), "/protected", cookie.as_deref()).await;
    let by_layer = send_with(&h.app, method.clone(), path, cookie.as_deref()).await;
    prop_assert_eq!(
        by_layer.0 == StatusCode::OK,
        by_extractor.0 == StatusCode::OK,
        "{} {} cookie: {:?}",
        method,
        path,
        cookie
    );
    if by_extractor.0 == StatusCode::OK {
        // Served: the inner service ran and, where it reports one, saw the
        // principal of the one session the cookie names, written out here
        // field by field rather than through `SessionRecord::principal`.
        let named: Vec<usize> = crumbs_named(cookie.as_deref());
        prop_assert_eq!(named.len(), 1, "served on {:?}", cookie);
        let i = named[0];
        let want = Principal {
            subject: SubjectId::new(format!("user-{i}")),
            issuer: IssuerId::new(ISSUER),
            session: Some(SessionId::new(format!("s-{i}"))),
        };
        match path {
            "/whoami" => prop_assert_eq!(String::from_utf8(by_layer.2).unwrap(), describe(&want)),
            "/plain" => prop_assert_eq!(by_layer.2, b"plain".to_vec()),
            _ => {
                prop_assert_eq!(by_layer.2, b"mcp".to_vec());
                prop_assert_eq!(h.served.load(Ordering::SeqCst), 1);
            }
        }
    } else {
        prop_assert_eq!(
            &by_layer,
            &by_extractor,
            "{} {} cookie: {:?}",
            method,
            path,
            cookie
        );
        prop_assert_eq!(h.served.load(Ordering::SeqCst), 0, "a refused request ran");
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn the_guarded_subtree_is_served_exactly_when_the_extractor_is(
        states in proptest::collection::vec(state(), SESSIONS),
        crumbs in proptest::option::weighted(0.9, proptest::collection::vec(crumb(), 0..=3)),
        method in method(),
        path in proptest::sample::select(GUARDED.to_vec()),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(agree(states, crumbs, method, path))?;
    }
}
