//! `ResourceServer::layer_or_session` (ADR-0010, "Amendment: a layer
//! that takes a token or a session"): a request with an `Authorization` header
//! is judged on that header alone, as `ResourceServer::layer` judges it, and
//! only a request with none is judged on its session cookie, as
//! `Janiform::layer` judges it, unless its `Origin` is not the app's own. A
//! request with no `Authorization` header and no caller gets the challenge
//! for a missing token.
//!
//! The provider is the controlled one from `tests/common/fake_idp.rs`, the
//! clock is pinned, and each challenge is compared as the exact header
//! string, written out here. Each refusal runs beside a request that is
//! served.
//!
//! Mutants checked by hand against these tests (ADR-0003):
//! - fall back to the cookie after a refused token:
//!   `a_refused_token_beside_a_live_session_is_refused` and
//!   `an_empty_doubled_or_basic_header_beside_a_live_session_is_refused`
//!   fail, among others.
//! - read the cookie first:
//!   `a_write_with_bobs_token_and_alices_session_is_recorded_as_bobs` fails,
//!   and those above.
//! - no challenge when there is no credential:
//!   `no_credential_is_answered_with_the_challenge_and_no_error_code` and
//!   `a_cookie_that_signs_nobody_in_is_answered_with_the_challenge_and_no_error_code`
//!   fail, among others.
//! - `ResourceServer::layer` also takes a cookie:
//!   `the_bearer_layer_still_refuses_a_live_session` fails.
//! - no `Origin` rule, and separately `Origin: null` taken for the app's own:
//!   `a_live_session_from_a_foreign_origin_signs_nobody_in` and
//!   `with_the_documented_guard_a_write_by_cookie_needs_the_apps_own_origin`
//!   fail.
//! - the header counted only when it is text:
//!   `a_header_that_is_not_text_beside_a_live_session_is_refused` fails.
//! - certificate binding not refused:
//!   `a_resource_that_requires_bound_tokens_has_no_such_layer` fails.
//!
//! The generated test, `the_caller_is_the_one_the_rule_names`, fails on the
//! first three and on both `Origin` mutants.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request as AxumRequest, State};
use axum::middleware::{from_fn, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any as any_method, get, post};
use axum::Router;
use common::audit::{Decide, Sink};
use common::bearer::{t0, LIFETIME, RESOURCE, SCOPE, T0};
use common::fake_idp::{By, FakeIdp, CLIENT_ID, REDIRECT_URL};
use common::policy::{folder, policies, read};
use common::{token, Store, SESSION_TTL};
use http::{header, HeaderValue, Method, Request, StatusCode};
use janiform::{
    require_principal, AuditMode, Config, Facts, IssuerId, Janiform, ManualClock,
    MemoryPolicyStore, MemorySessionStore, OidcError, OnFail, Principal, PrincipalLayer,
    ProtectedResource, ProviderConfig, ResourceServer, SessionDigest, SessionId, SessionRecord,
    SessionStore, StaleRevocations, SubjectId, VerifiedPrincipal, SESSION_COOKIE,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use tower::ServiceExt;

/// The challenge for a request with no bearer token: no error code.
const BARE: &str =
    "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\"";
/// The challenge for a token that was presented and refused.
const INVALID: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", error=\"invalid_token\"";
/// With [`SCOPE`] required: no bearer token.
const SCOPED: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\"";
/// With [`SCOPE`] required: a valid token without it.
const INSUFFICIENT: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\", error=\"insufficient_scope\"";

/// Alice's live session.
const ALICE: &str = "s-alice";
/// A live session of a provider that is not the configured one.
const ELSEWHERE: &str = "s-elsewhere";

/// The app's own origin, written out: that of the redirect URL,
/// `http://app.test/auth/callback`.
const OWN_ORIGIN: &str = "http://app.test";
/// Values of `Origin` that are not it, near misses among them.
const FOREIGN_ORIGINS: [&str; 9] = [
    "null",
    "",
    "https://app.test",
    "http://app.test:8080",
    "http://app.test/",
    "http://APP.test",
    "http://notes.app.test",
    "http://app.test.attacker.test",
    "https://mcp.test",
];

/// What `/observe` saw of each request: its principal, if any, and whether
/// it carried `Authorization`.
type Observed = Arc<Mutex<Vec<(Option<Principal>, bool)>>>;

struct Host {
    idp: FakeIdp,
    jf: Arc<Janiform>,
    rs: ResourceServer,
    clock: Arc<ManualClock>,
    store: Arc<Store>,
    sink: Arc<Sink>,
    observed: Observed,
}

/// What a client sees: the status and every `WWW-Authenticate` value.
type Answer = (StatusCode, Vec<String>);

fn refused(challenge: &str) -> Answer {
    (StatusCode::UNAUTHORIZED, vec![challenge.to_string()])
}

fn served() -> Answer {
    (StatusCode::OK, vec![])
}

async fn host() -> Host {
    host_for(ProtectedResource::new(RESOURCE)).await
}

/// A host for `resource`, with Alice signed in, a session of another
/// provider in the same store, and an audit sink that keeps every check.
async fn host_for(resource: ProtectedResource) -> Host {
    host_at(resource, REDIRECT_URL).await
}

/// [`host_for`], with `redirect_url` for the app.
async fn host_at(resource: ProtectedResource, redirect_url: &str) -> Host {
    let idp = FakeIdp::start().await;
    let store = Arc::new(Store::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let sink = Sink::acking();
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(&idp.issuer, CLIENT_ID, redirect_url),
            session_ttl: SESSION_TTL,
        },
        store.clone(),
        AuditMode::Required {
            sink: sink.clone(),
            on_fail: Decide::new(OnFail::Proceed),
        },
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_policies(Arc::new(MemoryPolicyStore::new(policies(
        "permit(principal, action, resource);",
    ))));
    for (id, issuer) in [
        (ALICE, idp.issuer.as_str()),
        (ELSEWHERE, "https://other.test"),
    ] {
        let rec = SessionRecord {
            digest: SessionDigest::of(&SessionId::new(id)),
            subject: SubjectId::new("alice"),
            issuer: IssuerId::new(issuer),
            expires_at: t0() + SESSION_TTL,
            auth_time: None,
        };
        store.save(rec, t0()).await.unwrap();
    }
    let rs = jf.resource_server(&resource).await.unwrap();
    Host {
        idp,
        jf: Arc::new(jf),
        rs,
        clock,
        store,
        sink,
        observed: Observed::default(),
    }
}

/// A write that is checked, and so audited, as the caller.
async fn write(State(jf): State<Arc<Janiform>>, who: VerifiedPrincipal) -> StatusCode {
    match jf.check(&who, &read(), &folder("f"), &Facts::new()).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl Host {
    /// The layer under test.
    fn either(&self) -> PrincipalLayer {
        self.rs.layer_or_session().unwrap()
    }

    /// The host's router under `layer`: `/write`, a checked write that takes
    /// the caller; `/guarded`, which only `require_principal()` guards; and
    /// `/observe`, open to all, which records what reached it.
    fn router(&self, layer: PrincipalLayer) -> Router {
        let observed = self.observed.clone();
        let observe = move |req: AxumRequest| {
            observed.lock().unwrap().push((
                req.extensions()
                    .get::<VerifiedPrincipal>()
                    .map(|who| who.principal().clone()),
                req.headers().contains_key(header::AUTHORIZATION),
            ));
            std::future::ready(StatusCode::OK)
        };
        let guarded = Router::new()
            .route("/guarded", any_method(|| async { StatusCode::OK }))
            .route_layer(require_principal());
        Router::new()
            .route("/write", post(write))
            .with_state(self.jf.clone())
            .route("/observe", any_method(observe))
            .merge(guarded)
            .layer(layer)
    }

    /// The answer to `headers` at both `/write` and `/guarded`, which must
    /// be one answer.
    async fn ask(&self, headers: &[(&str, &str)]) -> Answer {
        let app = self.router(self.either());
        let answer = send(&app, Method::POST, "/write", headers).await;
        assert_eq!(
            send(&app, Method::POST, "/guarded", headers).await,
            answer,
            "the guard and the extractor differ on {headers:?}"
        );
        answer
    }

    /// What `/observe` saw of a request with `headers`.
    async fn seen(&self, headers: &[(&str, &str)]) -> (Option<Principal>, bool) {
        let app = self.router(self.either());
        assert_eq!(
            send(&app, Method::POST, "/observe", headers).await,
            served()
        );
        self.observed.lock().unwrap().pop().unwrap()
    }

    /// `Bearer` and a correct access token for `subject`, after `edit` has
    /// changed its header and claims.
    fn bearer_with(&self, subject: &str, edit: impl FnOnce(&mut Value, &mut Value)) -> String {
        let mut header = json!({ "alg": "EdDSA", "kid": self.idp.signer_kid(), "typ": "at+jwt" });
        let mut claims = json!({
            "iss": self.idp.issuer,
            "sub": subject,
            "aud": [RESOURCE],
            "exp": T0 + LIFETIME,
            "iat": T0,
            "client_id": "mcp-client",
            "jti": "jti-1",
        });
        edit(&mut header, &mut claims);
        format!("Bearer {}", self.idp.mint(&header, &claims, By::Signer))
    }

    fn bearer(&self, subject: &str) -> String {
        self.bearer_with(subject, |_, _| {})
    }

    /// The principal for `subject` of this provider, written out.
    fn principal(&self, subject: &str, session: Option<&str>) -> Principal {
        Principal {
            subject: SubjectId::new(subject),
            issuer: IssuerId::new(&self.idp.issuer),
            session: session.map(SessionId::new),
        }
    }
}

fn cookie(id: &str) -> String {
    format!("{SESSION_COOKIE}={id}")
}

async fn send(app: &Router, method: Method, path: &str, headers: &[(&str, &str)]) -> Answer {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    answer(app, req.body(Body::empty()).unwrap()).await
}

async fn answer(app: &Router, req: Request<Body>) -> Answer {
    let res = app.clone().oneshot(req).await.unwrap();
    let challenges = res
        .headers()
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    (res.status(), challenges)
}

/// A refused token is not rescued by the live session beside it, whose
/// cookie is not even looked up.
#[tokio::test]
async fn a_refused_token_beside_a_live_session_is_refused() {
    let h = host().await;
    let alice = cookie(ALICE);
    let id_token = h.bearer_with("alice", |h, _| h["typ"] = json!("JWT"));
    let expired = h.bearer_with("alice", |_, c| c["exp"] = json!(T0));
    let elsewhere = h.bearer_with("alice", |_, c| c["aud"] = json!("https://other.test/mcp"));
    for auth in [
        id_token.as_str(),
        expired.as_str(),
        elsewhere.as_str(),
        "Bearer not-a-jwt",
    ] {
        let headers = [("cookie", alice.as_str()), ("authorization", auth)];
        assert_eq!(h.ask(&headers).await, refused(INVALID), "{auth}");
        assert_eq!(h.seen(&headers).await, (None, false), "{auth}");
    }
    assert_eq!(h.store.loads(), 0, "the cookie was read");
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
}

/// Any `Authorization` header at all decides the request: one that carries
/// no bearer token is refused, not passed over for the cookie.
#[tokio::test]
async fn an_empty_doubled_or_basic_header_beside_a_live_session_is_refused() {
    let h = host().await;
    let alice = cookie(ALICE);
    for auth in [
        "",
        " ",
        "Bearer",
        "Bearer ",
        "Bearer a b",
        "Basic YWxpY2U6cHc=",
    ] {
        let headers = [("cookie", alice.as_str()), ("authorization", auth)];
        assert_eq!(h.ask(&headers).await, refused(BARE), "{auth:?}");
        assert_eq!(h.seen(&headers).await, (None, false), "{auth:?}");
    }
    // Two copies of a token that is good alone.
    let good = h.bearer("alice");
    for (first, second) in [(good.as_str(), good.as_str()), ("", &good), (&good, "")] {
        let headers = [
            ("cookie", alice.as_str()),
            ("authorization", first),
            ("authorization", second),
        ];
        assert_eq!(h.ask(&headers).await, refused(BARE));
        assert_eq!(h.seen(&headers).await, (None, false));
    }
    assert_eq!(h.store.loads(), 0, "the cookie was read");
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
    assert_eq!(h.ask(&[("authorization", &good)]).await, served());
}

/// The question is whether the header is there, not whether it can be read.
#[tokio::test]
async fn a_header_that_is_not_text_beside_a_live_session_is_refused() {
    let h = host().await;
    let alice = cookie(ALICE);
    let app = h.router(h.either());
    for value in [&b"Bearer \xFF"[..], b"\xFF", b"\x80\x81"] {
        let mut req = Request::post("/write")
            .header("cookie", &alice)
            .body(Body::empty())
            .unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(value).unwrap(),
        );
        assert_eq!(answer(&app, req).await, refused(BARE), "{value:?}");
    }
    assert_eq!(h.store.loads(), 0, "the cookie was read");
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
}

/// Only the `Bearer` scheme, in any case, carries an access token.
#[tokio::test]
async fn a_good_token_under_another_scheme_is_refused() {
    let h = host().await;
    let alice = cookie(ALICE);
    let good = h.bearer("alice");
    let token = good.strip_prefix("Bearer ").unwrap();
    for scheme in ["Basic", "Token", "DPoP", "Bearerx"] {
        let auth = format!("{scheme} {token}");
        for headers in [
            &[("authorization", auth.as_str())][..],
            &[("cookie", &alice), ("authorization", &auth)],
        ] {
            assert_eq!(h.ask(headers).await, refused(BARE), "{scheme}");
        }
    }
    let lower = format!("bearer {token}");
    assert_eq!(h.ask(&[("authorization", &lower)]).await, served());
    assert_eq!(h.store.loads(), 0, "the cookie was read");
}

/// A 200 would not show whose write it was: the audit record does.
#[tokio::test]
async fn a_write_with_bobs_token_and_alices_session_is_recorded_as_bobs() {
    let h = host().await;
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));
    let app = h.router(h.either());
    let both = [("cookie", alice.as_str()), ("authorization", bob.as_str())];
    assert_eq!(send(&app, Method::POST, "/write", &both).await, served());
    let records = h.sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].subject, Some(SubjectId::new("bob")));
    assert_eq!(records[0].issuer, Some(IssuerId::new(&h.idp.issuer)));
    // Bob came by token, so he has no session, Alice's least of all.
    assert_eq!(h.seen(&both).await, (Some(h.principal("bob", None)), false));
    assert_eq!(h.store.loads(), 0, "the cookie was read");
}

#[tokio::test]
async fn a_live_session_alone_is_that_person_with_that_session() {
    let h = host().await;
    let alice = cookie(ALICE);
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
    let records = h.sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].subject, Some(SubjectId::new("alice")));
    assert_eq!(
        h.seen(&[("cookie", &alice)]).await,
        (Some(h.principal("alice", Some(ALICE))), false)
    );
}

/// RFC 6750, section 3.1: a request with no credential gets no error code.
#[tokio::test]
async fn no_credential_is_answered_with_the_challenge_and_no_error_code() {
    let h = host().await;
    let got = h.ask(&[]).await;
    assert_eq!(got, refused(BARE));
    assert!(!got.1[0].contains("error="), "{got:?}");
    assert_eq!(h.seen(&[]).await, (None, false));
}

/// No token was presented, so a cookie that signs nobody in is never
/// reported as an `invalid_token`.
#[tokio::test]
async fn a_cookie_that_signs_nobody_in_is_answered_with_the_challenge_and_no_error_code() {
    let h = host().await;
    let alice = cookie(ALICE);
    let assert_bare = |got: Answer, case: &str| {
        assert_eq!(got, refused(BARE), "{case}");
        assert!(!got.1[0].contains("error="), "{case}");
    };
    for (case, value) in [
        ("unknown", cookie("never-saved")),
        ("empty", cookie("")),
        ("another provider's", cookie(ELSEWHERE)),
        ("doubled", format!("{alice}; {alice}")),
        ("another cookie", "theme=dark".to_string()),
    ] {
        assert_bare(h.ask(&[("cookie", &value)]).await, case);
        assert_eq!(h.seen(&[("cookie", &value)]).await, (None, false));
    }
    // Live until the instant it expires, on the handle's own clock.
    h.clock.advance(SESSION_TTL - Duration::from_nanos(1));
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
    h.clock.advance(Duration::from_nanos(1));
    assert_bare(h.ask(&[("cookie", &alice)]).await, "expired");
}

#[tokio::test]
async fn a_revoked_session_and_a_failing_store_are_answered_with_the_challenge() {
    let h = host().await;
    let alice = cookie(ALICE);
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
    h.store
        .revoke(SessionDigest::of(&SessionId::new(ALICE)))
        .await
        .unwrap();
    assert_eq!(h.ask(&[("cookie", &alice)]).await, refused(BARE));

    let h = host().await;
    h.store.fail_loads();
    assert_eq!(h.ask(&[("cookie", &alice)]).await, refused(BARE));
    // A token does not need the session store.
    let bob = h.bearer("bob");
    assert_eq!(h.ask(&[("authorization", &bob)]).await, served());
}

/// A page of another origin, a sibling domain's included, cannot act as the
/// person whose cookie the browser sends. The request is not rejected: it
/// has no caller.
#[tokio::test]
async fn a_live_session_from_a_foreign_origin_signs_nobody_in() {
    let h = host().await;
    let alice = cookie(ALICE);
    for origin in FOREIGN_ORIGINS {
        let headers = [("cookie", alice.as_str()), ("origin", origin)];
        assert_eq!(h.ask(&headers).await, refused(BARE), "{origin:?}");
        assert_eq!(h.seen(&headers).await, (None, false), "{origin:?}");
    }
    assert_eq!(h.store.loads(), 0, "the cookie was read");

    let as_alice = (Some(h.principal("alice", Some(ALICE))), false);
    let own = [("cookie", alice.as_str()), ("origin", OWN_ORIGIN)];
    assert_eq!(h.ask(&own).await, served());
    assert_eq!(h.seen(&own).await, as_alice);
    // An ordinary same-origin GET names no origin.
    assert_eq!(h.seen(&[("cookie", &alice)]).await, as_alice);
}

/// A browser does not add a token by itself, so a token is judged the same
/// wherever the page that sent it came from.
#[tokio::test]
async fn a_token_is_judged_without_regard_to_its_origin() {
    let h = host().await;
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));
    for origin in FOREIGN_ORIGINS.into_iter().chain([OWN_ORIGIN]) {
        let good = [
            ("cookie", alice.as_str()),
            ("authorization", bob.as_str()),
            ("origin", origin),
        ];
        assert_eq!(h.ask(&good).await, served(), "{origin:?}");
        assert_eq!(
            h.seen(&good).await,
            (Some(h.principal("bob", None)), false),
            "{origin:?}"
        );
        let bad = [
            ("cookie", alice.as_str()),
            ("authorization", "Bearer x"),
            ("origin", origin),
        ];
        assert_eq!(h.ask(&bad).await, refused(INVALID), "{origin:?}");
    }
}

/// "Tokens only" stays what `layer()` says.
#[tokio::test]
async fn the_bearer_layer_still_refuses_a_live_session() {
    let h = host().await;
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));
    let app = h.router(h.rs.layer());
    for path in ["/write", "/guarded"] {
        let got = send(&app, Method::POST, path, &[("cookie", &alice)]).await;
        assert_eq!(got, refused(BARE), "{path}");
        let got = send(&app, Method::POST, path, &[("authorization", &bob)]).await;
        assert_eq!(got, served(), "{path}");
    }
    assert_eq!(h.store.loads(), 0, "the cookie was read");
}

/// And "sessions only" stays what `Janiform::layer` says: no token, no
/// challenge, `Authorization` left as it was and `Origin` not read.
#[tokio::test]
async fn the_cookie_layer_still_ignores_a_token_and_the_origin() {
    let h = host().await;
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));
    let app = h.router(h.jf.layer());
    let got = send(&app, Method::POST, "/write", &[("authorization", &bob)]).await;
    assert_eq!(got, (StatusCode::UNAUTHORIZED, vec![]));
    let both = [
        ("cookie", alice.as_str()),
        ("authorization", bob.as_str()),
        ("origin", "https://other.test"),
    ];
    send(&app, Method::POST, "/observe", &both).await;
    assert_eq!(
        h.observed.lock().unwrap().pop().unwrap(),
        (Some(h.principal("alice", Some(ALICE))), true)
    );
}

/// The layer owns the caller and the challenge: nothing a layer further out
/// left survives, whichever credential it judges by.
#[tokio::test]
async fn what_an_outer_layer_left_is_dropped() {
    let h = host().await;
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));

    // The outer cookie layer attaches Alice; the inner layer refuses the
    // token, so nobody is attached.
    let app = h.router(h.either()).layer(h.jf.layer());
    let bad = [("cookie", alice.as_str()), ("authorization", "Bearer x")];
    assert_eq!(
        send(&app, Method::POST, "/write", &bad).await,
        refused(INVALID)
    );

    // The outer bearer layer attaches Bob and strips his token, so the inner
    // layer sees a request with no credential.
    let app = h.router(h.either()).layer(h.rs.layer());
    let token = [("authorization", bob.as_str())];
    assert_eq!(
        send(&app, Method::POST, "/write", &token).await,
        refused(BARE)
    );

    // A session that authenticates leaves no challenge, its own or an outer
    // layer's: with the caller then taken off the request, the extractor's
    // answer is a bare 401.
    async fn forget(mut req: AxumRequest, next: Next) -> Response {
        assert!(req.extensions_mut().remove::<VerifiedPrincipal>().is_some());
        next.run(req).await
    }
    let app = Router::new()
        .route("/", get(|_: VerifiedPrincipal| async {}))
        .layer(from_fn(forget))
        .layer(h.either())
        .layer(h.rs.layer());
    assert_eq!(
        send(&app, Method::GET, "/", &[("cookie", &alice)]).await,
        (StatusCode::UNAUTHORIZED, vec![])
    );
}

/// The app's own origin includes its port: another port, or none, is
/// another origin.
#[tokio::test]
async fn the_port_of_the_redirect_url_is_part_of_the_apps_own_origin() {
    let h = host_at(
        ProtectedResource::new(RESOURCE),
        "http://localhost:3000/auth/callback",
    )
    .await;
    let alice = cookie(ALICE);
    for (origin, answer) in [
        ("http://localhost:3000", served()),
        ("http://localhost:3001", refused(BARE)),
        ("http://localhost", refused(BARE)),
    ] {
        let headers = [("cookie", alice.as_str()), ("origin", origin)];
        assert_eq!(h.ask(&headers).await, answer, "{origin}");
    }
}

/// A bearer layer further out removes the `Authorization` header, whatever
/// it made of it. The layer inside still does not read the cookie: the
/// request came with a token.
#[tokio::test]
async fn a_token_an_outer_layer_took_does_not_fall_back_to_the_cookie() {
    let h = host().await;
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));
    for outer in [h.rs.layer(), h.either()] {
        let app = h.router(h.either()).layer(outer);
        for auth in [bob.as_str(), "Bearer not-a-jwt", "Basic YWxpY2U6cHc=", ""] {
            let headers = [("cookie", alice.as_str()), ("authorization", auth)];
            assert_eq!(
                send(&app, Method::POST, "/write", &headers).await,
                refused(BARE),
                "{auth:?}"
            );
        }
        assert_eq!(h.store.loads(), 0, "the cookie was read");
    }

    // With no token at any layer, the cookie still signs Alice in.
    let app = h.router(h.either()).layer(h.rs.layer());
    assert_eq!(
        send(&app, Method::POST, "/write", &[("cookie", &alice)]).await,
        served()
    );
}

/// The required scope limits what a token lets an app do. A person's own
/// session is not a grant to an app, so it is let in without it, and the
/// caller says that it has no scopes. A token is held to the scope as
/// before, whatever cookie is beside it.
#[tokio::test]
async fn a_required_scope_is_asked_of_a_token_and_not_of_a_session() {
    let h = host_for(ProtectedResource::new(RESOURCE).with_scope(SCOPE)).await;
    let alice = cookie(ALICE);
    assert_eq!(h.ask(&[("cookie", &alice)]).await, served());
    assert_eq!(
        h.seen(&[("cookie", &alice)]).await,
        (Some(h.principal("alice", Some(ALICE))), false)
    );
    let app = Router::new()
        .route(
            "/",
            get(|who: VerifiedPrincipal| async move {
                assert!(who.scopes().is_none());
            }),
        )
        .layer(h.either());
    let got = send(&app, Method::GET, "/", &[("cookie", &alice)]).await;
    assert_eq!(got, served());
    let loads = h.store.loads();

    let lacking = h.bearer("alice");
    let both = [
        ("cookie", alice.as_str()),
        ("authorization", lacking.as_str()),
    ];
    assert_eq!(
        h.ask(&both).await,
        (StatusCode::FORBIDDEN, vec![INSUFFICIENT.to_string()])
    );
    assert_eq!(h.seen(&both).await, (None, false));
    assert_eq!(h.store.loads(), loads, "the cookie was read");

    let granted = h.bearer_with("bob", |_, c| c["scope"] = json!(SCOPE));
    assert_eq!(h.ask(&[("authorization", &granted)]).await, served());
    // With no credential the challenge names the scope to ask for.
    assert_eq!(h.ask(&[]).await, refused(SCOPED));
}

/// A session cookie is bound to no certificate, so it would get past the
/// one rule such a resource asks for.
#[tokio::test]
async fn a_resource_that_requires_bound_tokens_has_no_such_layer() {
    let bound = ProtectedResource::new(RESOURCE).require_certificate_binding();
    let h = host_for(bound).await;
    assert!(matches!(
        h.rs.layer_or_session().err(),
        Some(OidcError::CertificateBindingRequired)
    ));
    // Its tokens-only layer is there as before.
    let app = h.router(h.rs.layer());
    assert_eq!(send(&app, Method::POST, "/write", &[]).await, refused(BARE));
}

/// The app's own origin comes from the redirect URL. One with no origin to
/// compare with, whose text form would be `null`, is refused, not matched
/// with `Origin: null`.
#[tokio::test]
async fn a_redirect_url_with_no_origin_has_no_such_layer() {
    let idp = FakeIdp::start().await;
    for (redirect, ok) in [
        (REDIRECT_URL, true),
        ("com.example.app:/callback", false),
        ("not a url", false),
    ] {
        let jf = Janiform::new(
            Config {
                provider: ProviderConfig::new(&idp.issuer, CLIENT_ID, redirect),
                session_ttl: SESSION_TTL,
            },
            Arc::new(MemorySessionStore::default()),
            AuditMode::DiagnosticOnly,
        )
        .unwrap();
        // A resource server for tokens alone needs no redirect URL.
        let rs = jf
            .resource_server(&ProtectedResource::new(RESOURCE))
            .await
            .unwrap();
        let got = rs.layer_or_session();
        assert_eq!(got.is_ok(), ok, "{redirect}");
        if let Err(e) = got {
            assert!(
                matches!(
                    e,
                    OidcError::InvalidUrl {
                        field: "redirect_url",
                        ..
                    }
                ),
                "{redirect}: {e}"
            );
        }
    }
}

/// While janiform cannot tell whether its token is revoked, a request is
/// answered 503 with no challenge, as under `layer()`, and not served as
/// the person whose cookie is beside the token.
#[tokio::test]
async fn a_token_under_a_stale_revocation_list_is_503_beside_a_live_session() {
    let known = token::known();
    let h = token::host_stale(&known, StaleRevocations::FailClosed).await;
    let form = token::form(&token::assertion(&known[0], "a1", T0), token::MCP, None);
    let issued = token::post_token(&h.router, &form, &[]).await;
    assert_eq!(issued.status, StatusCode::OK);
    let auth = format!("Bearer {}", issued.json()["access_token"].as_str().unwrap());
    let alice = token::session_cookie(&h.sessions, "alice").await;
    let rs =
        h.jf.resource_server(&ProtectedResource::new(token::MCP))
            .await
            .unwrap();
    let app = Router::new()
        .route(
            "/",
            get(|who: VerifiedPrincipal| async move { who.subject.as_str().to_string() }),
        )
        .layer(rs.layer_or_session().unwrap());
    let ask = |headers: Vec<(&'static str, String)>| {
        let app = app.clone();
        async move {
            let mut req = Request::get("/");
            for (k, v) in headers {
                req = req.header(k, v);
            }
            token::send(&app, req.body(Body::empty()).unwrap()).await
        }
    };
    let both = vec![("cookie", alice.clone()), ("authorization", auth)];
    let got = ask(both.clone()).await;
    assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(got.header("www-authenticate"), None);
    // The cookie alone is judged without the list.
    let got = ask(vec![("cookie", alice)]).await;
    assert_eq!((got.status, got.text()), (StatusCode::OK, "alice".into()));
    // Once the list is read, the token is the one that counts.
    token::refresh_once(&h.jf).await;
    let got = ask(both).await;
    assert_eq!((got.status, got.text()), (StatusCode::OK, "indexer".into()));
}

/// The guard the docs give a host for writes a cookie authenticates, as the
/// example on `ResourceServer::layer_or_session` writes it. The layer
/// refuses a foreign `Origin`; the guard refuses a missing one.
#[tokio::test]
async fn with_the_documented_guard_a_write_by_cookie_needs_the_apps_own_origin() {
    async fn writes_name_their_origin(req: AxumRequest, next: Next) -> Response {
        let by_cookie = req
            .extensions()
            .get::<VerifiedPrincipal>()
            .is_some_and(|who| who.session.is_some());
        if by_cookie && !req.method().is_safe() && !req.headers().contains_key(header::ORIGIN) {
            return StatusCode::FORBIDDEN.into_response();
        }
        next.run(req).await
    }

    let h = host().await;
    let app = Router::new()
        .route("/mcp", any_method(|| async { StatusCode::OK }))
        .route_layer(from_fn(writes_name_their_origin))
        .route_layer(require_principal())
        .layer(h.either());
    let (alice, bob) = (cookie(ALICE), h.bearer("bob"));
    let by_cookie = ("cookie", alice.as_str());
    let by_token = ("authorization", bob.as_str());

    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        let ask = |headers: Vec<(&'static str, String)>| {
            let (app, method) = (app.clone(), method.clone());
            async move {
                let headers: Vec<_> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                send(&app, method, "/mcp", &headers).await
            }
        };
        let own = |(k, v): (&'static str, &str)| (k, v.to_string());
        let got = ask(vec![own(by_cookie), own(("origin", OWN_ORIGIN))]).await;
        assert_eq!(got, served(), "{method}");
        let got = ask(vec![own(by_cookie)]).await;
        assert_eq!(got, (StatusCode::FORBIDDEN, vec![]), "{method}");
        for origin in FOREIGN_ORIGINS {
            let got = ask(vec![own(by_cookie), own(("origin", origin))]).await;
            assert_eq!(got, refused(BARE), "{method} {origin:?}");
        }
        assert_eq!(ask(vec![own(by_token)]).await, served(), "{method}");
    }
    let got = send(&app, Method::GET, "/mcp", &[by_cookie]).await;
    assert_eq!(got, served(), "a read names no origin");
}

/// One `Authorization` value, by what it is.
#[derive(Debug, Clone, Copy)]
enum Auth {
    BobsToken,
    IdToken,
    Garbage,
    Basic,
    Empty,
}

/// One session cookie, by what it is.
#[derive(Debug, Clone, Copy)]
enum Crumb {
    Alice,
    Unknown,
    Elsewhere,
    Empty,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Over random lists of `Authorization` headers and session cookies, and
    /// an `Origin` or none, the caller and the answer are the ones the rule
    /// names. The model decides from what each case was made of, never
    /// through the code under test.
    #[test]
    fn the_caller_is_the_one_the_rule_names(
        auths in prop_oneof![
            Just(vec![]),
            prop::collection::vec(
                prop_oneof![
                    Just(Auth::BobsToken),
                    Just(Auth::IdToken),
                    Just(Auth::Garbage),
                    Just(Auth::Basic),
                    Just(Auth::Empty),
                ],
                1..3,
            ),
        ],
        crumbs in prop_oneof![
            Just(vec![Crumb::Alice]),
            prop::collection::vec(
                prop_oneof![
                    Just(Crumb::Alice),
                    Just(Crumb::Unknown),
                    Just(Crumb::Elsewhere),
                    Just(Crumb::Empty),
                ],
                0..3,
            ),
        ],
        origin in prop_oneof![
            Just(None),
            Just(Some(OWN_ORIGIN)),
            prop::sample::select(&FOREIGN_ORIGINS[..]).prop_map(Some),
        ],
        cookies_first in any::<bool>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let h = host().await;
            let auth_values: Vec<String> = auths
                .iter()
                .map(|a| match a {
                    Auth::BobsToken => h.bearer("bob"),
                    Auth::IdToken => h.bearer_with("bob", |h, _| h["typ"] = json!("JWT")),
                    Auth::Garbage => "Bearer not-a-jwt".to_string(),
                    Auth::Basic => "Basic Ym9iOnB3".to_string(),
                    Auth::Empty => String::new(),
                })
                .collect();
            let cookie_values: Vec<String> = crumbs
                .iter()
                .map(|c| {
                    cookie(match c {
                        Crumb::Alice => ALICE,
                        Crumb::Unknown => "never-saved",
                        Crumb::Elsewhere => ELSEWHERE,
                        Crumb::Empty => "",
                    })
                })
                .collect();
            let auth_headers = auth_values.iter().map(|v| ("authorization", v.as_str()));
            let cookie_headers = cookie_values.iter().map(|v| ("cookie", v.as_str()));
            let mut headers: Vec<(&str, &str)> = if cookies_first {
                cookie_headers.chain(auth_headers).collect()
            } else {
                auth_headers.chain(cookie_headers).collect()
            };
            headers.extend(origin.map(|o| ("origin", o)));

            let own_or_none = matches!(origin, None | Some(OWN_ORIGIN));
            let (caller, answer) = match (&auths[..], &crumbs[..]) {
                ([Auth::BobsToken], _) => (Some(h.principal("bob", None)), served()),
                ([Auth::IdToken | Auth::Garbage], _) => (None, refused(INVALID)),
                ([], [Crumb::Alice]) if own_or_none => {
                    (Some(h.principal("alice", Some(ALICE))), served())
                }
                _ => (None, refused(BARE)),
            };
            prop_assert_eq!(h.ask(&headers).await, answer);
            prop_assert_eq!(h.seen(&headers).await, (caller, false));
            if !auths.is_empty() || !own_or_none {
                prop_assert_eq!(h.store.loads(), 0, "the cookie was read");
            }
            Ok(())
        })?;
    }
}
