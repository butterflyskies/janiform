//! The `Authorize` audit point and the code grant's `Token` records (#25
//! increment 3; D27; design page, "Audit"): what each record carries, the
//! write order that lets a host's `Reject` prevent what it rejects
//! (invariant 28's consent and token halves), the refusal tags, and that
//! no record carries a code, a verifier, a pending id, a session id or a
//! token (invariant 13).
//!
//! Mutants (`scripts/mutants-authorize.sh`): a code grant's token record
//! naming the client, not the code's person (`audit-person-dropped`); and
//! the person named only once check 3 has passed, so a code presented by
//! another client is recorded naming that client
//! (`audit-person-after-check-3`).

mod common;

use std::sync::Arc;

use common::audit::{required, Decide, Sink};
use common::authorize::{
    allow, code_of, host, is_consent_route, location, redeem_form, session, verifier, AsHost,
    Browser, Call, Opts, Recording, Req, Upstream, ALICE, CONSENT_PATH, DESKTOP, ORIGIN,
    PENDING_TTL, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{post_token, ISSUER, MCP};
use janiform::{
    AuditOutcome, AuditPoint, AuditRecord, Clock, CodePut, MemoryGrantStore, OnFail, SESSION_COOKIE,
};

const WEB_CB: &str = "https://client.test/cb";

struct Setup {
    _idp: FakeIdp,
    h: AsHost,
    b: Browser,
    sink: Arc<Sink>,
    store: Arc<Recording>,
}

async fn setup_with(sink: Arc<Sink>, decide: OnFail) -> Setup {
    let idp = FakeIdp::start().await;
    let store = Recording::new(MemoryGrantStore::default());
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            audit: required(&sink, &Decide::new(decide)),
            grants: Some(store.clone()),
            ..Opts::default()
        },
    )
    .await;
    let s = session(&h, ALICE, None).await;
    Setup {
        _idp: idp,
        h,
        b: Browser::with_session(&s),
        sink,
        store,
    }
}

async fn setup() -> Setup {
    setup_with(Sink::acking(), OnFail::Proceed).await
}

fn req() -> Req {
    Req::new(WEB.id, WEB_CB, &verifier(1)).scope("notes:read")
}

fn at(s: &Setup, point: AuditPoint) -> Vec<AuditRecord> {
    s.sink
        .records()
        .into_iter()
        .filter(|r| r.point == point)
        .collect()
}

async fn start(s: &mut Setup) {
    let a = s.b.get(&s.h.router, &req().path()).await;
    assert!(
        location(&a).is_some_and(|l| is_consent_route(&l)),
        "{}",
        a.status
    );
}

fn codes_stored(store: &Recording) -> usize {
    store
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::PutCode(_, CodePut::Stored)))
        .count()
}

#[tokio::test]
async fn an_allowed_consent_writes_one_authorize_record() {
    let mut s = setup().await;
    start(&mut s).await;
    let now = s.h.clock.now();
    let a = s.b.consent(&s.h.router, "allow").await;
    assert!(a.status.is_redirection());
    let records = at(&s, AuditPoint::Authorize);
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(r.outcome, AuditOutcome::Ok);
    assert_eq!(r.reason, None);
    assert_eq!(r.subject.as_ref().map(|x| x.as_str()), Some(ALICE));
    assert_eq!(
        r.issuer.as_ref().map(|x| x.as_str()),
        Some(s.h.upstream.as_str())
    );
    assert_eq!(r.client_id.as_ref().map(|x| x.as_str()), Some(WEB.id));
    assert_eq!(r.scope.as_deref(), Some("notes:read"));
    assert_eq!(r.audience.as_deref(), Some(MCP));
    assert_eq!(r.at, now);
}

#[tokio::test]
async fn a_rejected_authorize_write_leaves_no_code_and_no_redirect_with_one() {
    let mut s = setup_with(
        Sink::failing_at(&[AuditPoint::Authorize]),
        OnFail::Reject(http::StatusCode::SERVICE_UNAVAILABLE),
    )
    .await;
    start(&mut s).await;
    let a = s.b.consent(&s.h.router, "allow").await;
    assert_eq!(a.status, 503, "the host's status");
    assert!(location(&a).is_none_or(|l| !l.contains("code=")));
    assert_eq!(codes_stored(&s.store), 0, "write, then create the code");
}

#[tokio::test]
async fn a_failed_authorize_write_the_host_lets_proceed_issues_the_code() {
    let mut s = setup_with(Sink::failing_at(&[AuditPoint::Authorize]), OnFail::Proceed).await;
    start(&mut s).await;
    let a = s.b.consent(&s.h.router, "allow").await;
    assert!(location(&a).is_some_and(|l| l.contains("code=")));
}

/// The tag each refusal at the consent answer is recorded with.
#[tokio::test]
async fn consent_refusals_are_recorded_with_stable_tags() {
    let mut s = setup().await;
    // A forged form token.
    start(&mut s).await;
    s.b.consent_with(&s.h.router, "allow", "forged", Some(ORIGIN))
        .await;
    // A cross-origin consent POST: logout's tag, `cross_origin` (ADR-0005;
    // D41).
    s.b.consent_with(&s.h.router, "allow", "x", Some("https://evil.test"))
        .await;
    // A late answer.
    s.h.clock
        .advance(std::time::Duration::from_secs(PENDING_TTL));
    s.b.consent(&s.h.router, "allow").await;
    // A denial: the RFC 6749 error the client is sent, `access_denied`
    // (D41).
    start(&mut s).await;
    s.b.consent(&s.h.router, "deny").await;
    let tags: Vec<(AuditOutcome, Option<&str>)> = at(&s, AuditPoint::Authorize)
        .iter()
        .map(|r| (r.outcome, r.reason))
        .collect();
    assert_eq!(
        tags,
        vec![
            (AuditOutcome::Rejected, Some("consent_forged")),
            (AuditOutcome::Rejected, Some("cross_origin")),
            (AuditOutcome::Rejected, Some("pending_expired")),
            (AuditOutcome::Rejected, Some("access_denied")),
        ]
    );
}

#[tokio::test]
async fn a_redemption_writes_a_token_record_for_the_code_grant() {
    let mut s = setup().await;
    let v = verifier(1);
    let code = code_of(&allow(&s.h, &mut s.b, &req()).await);
    let form = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None);
    assert_eq!(post_token(&s.h.router, &form, &[]).await.status, 200);
    let replay = post_token(&s.h.router, &form, &[]).await;
    assert_eq!(replay.status, 400);
    let unknown = redeem_form(WEB.id, "no-such-code", Some(WEB_CB), Some(&v), None);
    post_token(&s.h.router, &unknown, &[]).await;
    let records = at(&s, AuditPoint::Token);
    assert_eq!(records.len(), 3, "{records:?}");
    let ok = &records[0];
    assert_eq!(ok.outcome, AuditOutcome::Ok);
    assert_eq!(ok.grant_type, Some("authorization_code"));
    assert_eq!(ok.client_id.as_ref().map(|x| x.as_str()), Some(WEB.id));
    assert_eq!(ok.scope.as_deref(), Some("notes:read"));
    assert_eq!(ok.audience.as_deref(), Some(MCP));
    // The token's `sub` is the person the code was issued to, vouched for
    // by the upstream provider; the client is in `client_id`.
    assert_eq!(ok.subject.as_ref().map(|x| x.as_str()), Some(ALICE));
    assert_eq!(
        ok.issuer.as_ref().map(|x| x.as_str()),
        Some(s.h.upstream.as_str())
    );
    assert_eq!(
        (records[1].outcome, records[1].reason),
        (AuditOutcome::Rejected, Some("code_reused"))
    );
    assert_eq!(
        (records[2].outcome, records[2].reason),
        (AuditOutcome::Rejected, Some("invalid_grant"))
    );
    // A request whose code was never taken is tied to no person: the
    // client it authenticated as, vouched for by janiform.
    for r in &records[1..] {
        assert_eq!(r.subject.as_ref().map(|x| x.as_str()), Some(WEB.id));
        assert_eq!(r.issuer.as_ref().map(|x| x.as_str()), Some(ISSUER));
    }
}

#[tokio::test]
async fn a_refusal_after_the_take_names_the_person_the_code_was_issued_to() {
    let mut s = setup().await;
    let code = code_of(&allow(&s.h, &mut s.b, &req()).await);
    // The code is taken, then refused at check 6: another verifier.
    let form = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&verifier(2)), None);
    assert_eq!(post_token(&s.h.router, &form, &[]).await.status, 400);
    let records = at(&s, AuditPoint::Token);
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("invalid_grant"))
    );
    assert_eq!(r.client_id.as_ref().map(|x| x.as_str()), Some(WEB.id));
    assert_eq!(r.subject.as_ref().map(|x| x.as_str()), Some(ALICE));
    assert_eq!(
        r.issuer.as_ref().map(|x| x.as_str()),
        Some(s.h.upstream.as_str())
    );
}

/// A code presented by a client other than its own is refused at check 3,
/// after the take: the record names the client that presented it, and the
/// person whose code it was.
#[tokio::test]
async fn a_code_presented_by_another_client_names_that_client_and_the_codes_person() {
    let mut s = setup().await;
    let v = verifier(1);
    let code = code_of(&allow(&s.h, &mut s.b, &req()).await);
    // `web`'s code, its redirect URI and verifier, presented as `desktop`.
    let form = redeem_form(DESKTOP.id, &code, Some(WEB_CB), Some(&v), None);
    assert_eq!(post_token(&s.h.router, &form, &[]).await.status, 400);
    let records = at(&s, AuditPoint::Token);
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("invalid_grant"))
    );
    assert_eq!(r.client_id.as_ref().map(|x| x.as_str()), Some(DESKTOP.id));
    assert_eq!(r.subject.as_ref().map(|x| x.as_str()), Some(ALICE));
    assert_eq!(
        r.issuer.as_ref().map(|x| x.as_str()),
        Some(s.h.upstream.as_str())
    );
}

#[tokio::test]
async fn a_rejected_token_write_activates_nothing_and_sends_no_token() {
    let mut s = setup_with(
        Sink::failing_at(&[AuditPoint::Token]),
        OnFail::Reject(http::StatusCode::SERVICE_UNAVAILABLE),
    )
    .await;
    let v = verifier(1);
    let code = code_of(&allow(&s.h, &mut s.b, &req()).await);
    let a = post_token(
        &s.h.router,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        &[],
    )
    .await;
    assert_eq!(a.status, 503);
    assert!(a.json().get("access_token").is_none());
    let calls = s.store.calls();
    assert!(
        calls.iter().any(|c| matches!(c, Call::TakeCode(..))),
        "the code is spent"
    );
    assert!(
        !calls.iter().any(|c| matches!(c, Call::Activate(..))),
        "take, validate, write, then activate: a rejected write activates nothing"
    );
}

#[tokio::test]
async fn no_record_carries_a_code_verifier_pending_id_session_id_or_token() {
    let mut s = setup().await;
    let v = verifier(1);
    let session = s.b.cookies[SESSION_COOKIE].clone();
    let a = s.b.get(&s.h.router, &req().path()).await;
    assert!(a.status.is_redirection());
    let pending = s.b.authorize_cookie().expect("a pending authorization");
    assert_eq!(s.b.get(&s.h.router, CONSENT_PATH).await.status, 200);
    let loc = location(&s.b.consent(&s.h.router, "allow").await).unwrap();
    let code = code_of(&loc);
    let form = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None);
    let t = post_token(&s.h.router, &form, &[]).await;
    let token = t.json()["access_token"].as_str().unwrap().to_string();
    post_token(&s.h.router, &form, &[]).await; // a replay, audited too
    let records = s.sink.records();
    assert!(records.len() >= 3);
    for r in &records {
        let text = format!("{r:?}");
        for secret in [&code, &v, &pending, &session, &token] {
            assert!(
                !text.contains(secret.as_str()),
                "a record carries a secret: {text}"
            );
        }
    }
}
