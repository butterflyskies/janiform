//! The token endpoint as an audit point (D27; ADR-0006), and what it never
//! lets out (design invariants 13 and 28).
//!
//! - Every request at the token endpoint writes one record at
//!   `AuditPoint::Token` under `AuditMode::Required`, and emits one
//!   `janiform::audit` event with `point = "token"`, each with the
//!   refusal's tag. An issued token's record names the client, the grant
//!   type, the granted scope and the resource; a refusal of client
//!   authentication names no client, since none was authenticated.
//! - Write order, client credentials: validate, write, then issue and
//!   answer ("Audit" on the design page). While the write is held, no key
//!   has been made, so nothing was signed before it.
//! - **28** (the token half): under `Required` with a host `Reject`, no
//!   answer carries a token, for any request; with `Proceed` the request
//!   is answered as without audit.
//! - **13**: no assertion, no access token and no client key appears in
//!   any `tracing` event, any audit record, or an error body.
//! - A body over axum's default limit (2 MiB) is refused by the token
//!   endpoint, audited, and answered with its headers, not by axum before
//!   the endpoint runs.
//! - A store that fails: the grant store's failure is a 500 with an
//!   `Error` record (`grant_store`) and no token; a key store failing
//!   after the request was allowed is a 500 with a second record, `Error`
//!   (`key_store`), after the `Ok` one, and no token; a host clock before
//!   1970 gives the same answer with that record tagged `clock`. A host
//!   `Reject` on either record replaces the 500.
//! - Each of those answers, the 500s and a host `Reject`'s status, has an
//!   empty body and carries `no-store`, `Pragma: no-cache` and CORS
//!   (rows 13 and 26).
//!
//! Every test here installs a `tracing` subscriber, as
//! `tests/audit_trace.rs` does, those that assert no event included. A
//! test that ran without one could have `tracing` cache a callsite's
//! interest, or the global maximum level, as "off" while another test's
//! subscriber was live, and that test's audit event would then be dropped
//! before it reached its subscriber.
//!
//! Mutants this test is to fail under (ADR-0003), with the invariant each
//! breaks and, in brackets, its name in `scripts/mutants-token.sh`. That
//! script is the one list: it applies each as a one-line edit, runs the
//! test targets that are to kill it, and reverts it. Run `sh
//! scripts/mutants-token.sh` from the repository root (`DRY=1` shows each
//! edit without running cargo):
//! - 28, `Reject` ignored (`28-reject`): `if let OnFail::Reject(status) = e.write(..).await` became `let _ = e.write(..).await; if let OnFail::Reject(status) = OnFail::Proceed` in `src/token.rs`;
//! - 26, the audit `Reject` before issuance unfinished (`26-reject-unfinished`): `return finish(status.into_response());` became `return status.into_response();` in `src/token.rs`, so no `no-store` and no CORS;
//! - 13, a grant store failure named (`13-store-named`): the `grant_store` 500's `StatusCode::INTERNAL_SERVER_ERROR.into_response()` became `(StatusCode::INTERNAL_SERVER_ERROR, "grant store backend failed: the test store is down").into_response()` in `src/token.rs`;
//! - the issuance failure's tag (`issue-tag`): `Outcome::Error(err.reason())` became `Outcome::Error("key_store")` in `src/token.rs`;
//! - the issuance failure's tag, each variant's own (`issue-tag-random`): in `SigningKeyError::reason` in `src/issuer.rs`, `=> "random"` became `=> "not_configured"`; killed by `each_issuance_failure_has_its_documented_tag` in `src/issuer.rs`.

mod common;

use std::sync::Arc;

use http::StatusCode;
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, ClientId, IssuerId, ManualClock, MemoryGrantStore,
    MemorySigningKeyStore, OnFail, SubjectId,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use serde_json::json;

use common::audit::{Decide, Gate, Sink};
use common::token::{
    assertion, form, host, host_on, known, post_token, router_on, stranger_key, Answer,
    FailingGrantStore, FailingKeyStore, ISSUER, MCP, T0,
};
use common::trace::{
    assert_events_name_whom_the_records_do, install, install_all, Collect, CollectAll,
};

/// An answer with no body of janiform's own, a host `Reject` or a store
/// failure, still carries the token endpoint's headers, `Cache-Control:
/// no-store`, `Pragma: no-cache` and CORS for any origin without
/// credentials (row 26), and has an empty body, so it names no store or
/// backend (row 13). `Ok`, or the first thing that differs.
fn bare(a: &Answer) -> Result<(), String> {
    if !a.body.is_empty() {
        return Err(format!("a body: {:?}", a.text()));
    }
    for (name, want) in [
        ("cache-control", Some("no-store")),
        ("pragma", Some("no-cache")),
        ("access-control-allow-origin", Some("*")),
        ("access-control-allow-credentials", None),
    ] {
        if a.header(name) != want {
            return Err(format!("{name}: {:?}", a.header(name)));
        }
    }
    Ok(())
}

fn required(sink: Arc<Sink>, decide: Arc<Decide>) -> AuditMode {
    AuditMode::Required {
        sink,
        on_fail: decide,
    }
}

/// An issued token's record, and a refusal's at each stage.
#[tokio::test]
async fn each_token_request_writes_one_record_with_its_details() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let k = known();
    let sink = Sink::acking();
    let h = host(&k, required(sink.clone(), Decide::new(OnFail::Proceed))).await;
    let ok = post_token(
        &h.router,
        &form(&assertion(&k[0], "a1", T0), MCP, Some("notes:write")),
        &[],
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);
    let bad_client = post_token(&h.router, &form("not-a-jwt", MCP, None), &[]).await;
    assert_eq!(bad_client.status, StatusCode::UNAUTHORIZED);
    let dormant = post_token(
        &h.router,
        &form(&assertion(&k[2], "a2", T0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(dormant.status, StatusCode::BAD_REQUEST);
    let target = post_token(
        &h.router,
        &form(&assertion(&k[0], "a3", T0), "https://app.test/files", None),
        &[],
    )
    .await;
    assert_eq!(target.status, StatusCode::BAD_REQUEST);
    let records = sink.records();
    assert_eq!(records.len(), 4, "{records:?}");
    assert!(records.iter().all(|r| r.point == AuditPoint::Token));

    let r = &records[0];
    assert_eq!((r.outcome, r.reason), (AuditOutcome::Ok, None));
    assert_eq!(r.client_id.as_ref().map(ClientId::as_str), Some("indexer"));
    assert_eq!(r.grant_type, Some("client_credentials"));
    assert_eq!(r.scope.as_deref(), Some("notes:write"));
    assert_eq!(r.audience.as_deref(), Some(MCP));
    assert_eq!(r.subject, Some(SubjectId::new("indexer")));
    assert_eq!(r.issuer, Some(IssuerId::new(ISSUER)));
    assert_eq!(r.at, common::token::t0());

    let r = &records[1];
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("invalid_client"))
    );
    assert_eq!(r.client_id, None, "no client was authenticated");
    assert_eq!(r.subject, None);

    let r = &records[2];
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("unauthorized_client"))
    );
    assert_eq!(r.client_id.as_ref().map(ClientId::as_str), Some("dormant"));

    let r = &records[3];
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("invalid_target"))
    );
    assert_eq!(r.client_id.as_ref().map(ClientId::as_str), Some("indexer"));
    assert_eq!(r.scope, None);
    assert_events_name_whom_the_records_do(&collect, &records);
}

/// The `tracing` events agree with the records, with audit diagnostic only.
#[tokio::test]
async fn each_token_request_emits_one_audit_event() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    post_token(
        &h.router,
        &form(&assertion(&k[0], "t1", T0), MCP, None),
        &[],
    )
    .await;
    post_token(
        &h.router,
        &form(&assertion(&k[0], "t1", T0), MCP, None),
        &[],
    )
    .await;
    post_token(
        &h.router,
        &form(&assertion(&k[0], "t2", T0), MCP, Some("admin")),
        &[],
    )
    .await;
    post_token(&h.router, &[("grant_type".into(), "password".into())], &[]).await;
    use common::trace::ev;
    assert_eq!(
        collect.summary(),
        vec![
            ev("token", "ok", None),
            ev("token", "rejected", Some("invalid_client")),
            ev("token", "rejected", Some("invalid_scope")),
            ev("token", "rejected", Some("unsupported_grant_type")),
        ]
    );
}

/// The write comes before issuance: while the record is held, the key
/// store has no key, so nothing has been signed; once the sink fails and
/// the host rejects, the answer is the host's status with no token.
#[tokio::test]
async fn the_record_is_written_before_anything_is_signed() {
    // A subscriber in every test here: see the module docs.
    let _trace = install(&Collect::default());
    let k = known();
    let gate = Arc::new(Gate::default());
    let sink = Sink::gated_failing_at(AuditPoint::Token, gate.clone());
    let h = host(
        &k,
        required(
            sink.clone(),
            Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE)),
        ),
    )
    .await;
    let router = h.router.clone();
    let f = form(&assertion(&k[0], "held", T0), MCP, None);
    let pending = tokio::spawn(async move { post_token(&router, &f, &[]).await });
    // Bounded, so that a request that never reaches the write fails here
    // instead of holding the test open.
    tokio::time::timeout(std::time::Duration::from_secs(10), gate.entered())
        .await
        .expect("the token request reached its audit write");
    use janiform::SigningKeyStore as _;
    assert_eq!(
        h.keys.load().await.unwrap().generation(),
        0,
        "nothing signed yet"
    );
    gate.release();
    let got = pending.await.unwrap();
    assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!got.text().contains("access_token"), "{}", got.text());
    assert_eq!(bare(&got), Ok(()));
    assert_eq!(
        h.keys.load().await.unwrap().generation(),
        0,
        "nothing signed at all"
    );
}

/// Invariant 28, the token half: with every write failing and the host
/// rejecting, no request of a random mix gets a token, and each gets the
/// host's status; with `Proceed`, the same mix is answered as it would be
/// with no audit.
#[test]
fn a_rejected_token_request_never_returns_a_token() {
    // A subscriber in every test here: see the module docs.
    let _trace = install(&Collect::default());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 32,
        ..ProptestConfig::default()
    });
    let case = prop::collection::vec(
        (
            0usize..5,
            0usize..3,
            prop::option::of(prop::sample::select(vec!["notes:read", "admin", "nope"])),
        ),
        1..6,
    );
    runner
        .run(&case, |reqs| {
            rt.block_on(async {
                let k = known();
                let reject = host(
                    &k,
                    required(
                        Sink::failing(),
                        Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE)),
                    ),
                )
                .await;
                let proceed =
                    host(&k, required(Sink::failing(), Decide::new(OnFail::Proceed))).await;
                let plain = host(&k, AuditMode::DiagnosticOnly).await;
                for (i, (client, target, scope)) in reqs.into_iter().enumerate() {
                    let resource =
                        [MCP, "https://app.test/files", "https://app.test/elsewhere"][target];
                    let a = match client {
                        4 => common::token::sign(
                            &common::token::header(&stranger_key()),
                            &common::token::claims("stranger", &format!("r{i}"), T0),
                            &stranger_key(),
                        ),
                        c => assertion(&k[c], &format!("r{i}"), T0),
                    };
                    let f = form(&a, resource, scope);
                    let rejected = post_token(&reject.router, &f, &[]).await;
                    prop_assert_eq!(rejected.status, StatusCode::SERVICE_UNAVAILABLE);
                    prop_assert!(!rejected.text().contains("access_token"));
                    prop_assert_eq!(bare(&rejected), Ok(()));
                    let proceeded = post_token(&proceed.router, &f, &[]).await;
                    let baseline = post_token(&plain.router, &f, &[]).await;
                    prop_assert_eq!(proceeded.status, baseline.status);
                    prop_assert_eq!(proceeded.error(), baseline.error());
                }
                Ok(())
            })
        })
        .unwrap();
}

/// Invariant 13: an assertion, the access token and the client keys
/// appear in no `tracing` event, in no audit record, and in no error body.
#[tokio::test]
async fn no_assertion_token_or_key_is_logged_or_recorded() {
    let all = CollectAll::default();
    let _guard = install_all(&all);
    let k = known();
    let sink = Sink::acking();
    let h = host(&k, required(sink.clone(), Decide::new(OnFail::Proceed))).await;
    let mut secrets: Vec<String> = Vec::new();
    let mut bodies = Vec::new();
    for (i, f) in [
        form(&assertion(&k[0], "s1", T0), MCP, None),
        form(&assertion(&k[0], "s1", T0), MCP, None),
        form(&assertion(&k[1], "s2", T0), MCP, Some("nope")),
        form(&assertion(&k[2], "s3", T0), MCP, None),
        form(&assertion(&k[3], "s4", T0 + 100_000), MCP, None),
    ]
    .into_iter()
    .enumerate()
    {
        let a = f[2].1.clone();
        secrets.push(a.clone());
        secrets.push(a.rsplit('.').next().unwrap().to_string());
        let got = post_token(&h.router, &f, &[]).await;
        if let Some(t) = got.json()["access_token"].as_str() {
            secrets.push(t.to_string());
            secrets.push(t.rsplit('.').next().unwrap().to_string());
        } else {
            bodies.push((i, got.text()));
        }
    }
    for c in &k {
        secrets.push(c.key.x());
    }
    let events = format!("{:?}", all.0.lock().unwrap());
    let records = format!("{:?}", sink.records());
    for s in &secrets {
        assert!(!events.contains(s.as_str()), "an event holds a secret");
        assert!(!records.contains(s.as_str()), "a record holds a secret");
        for (i, b) in &bodies {
            assert!(!b.contains(s.as_str()), "error body {i} holds a secret");
        }
    }
    assert!(
        !bodies.is_empty() && secrets.len() > 2 * 5 + k.len() + 1,
        "control: the mix had refusals and at least one token"
    );
}

/// axum's default request body limit, written out: 2 MiB.
const BODY_LIMIT: usize = 2 * 1024 * 1024;

/// A correct request padded past the body limit is refused at the token
/// endpoint, not by axum before it: 413 with `invalid_request`, the
/// endpoint's headers, one record and one event, and no token. With the
/// sink failing, the host's `Reject` is honoured. Control: the same request
/// unpadded gets a token, so its `jti` was not used by the refusal.
#[tokio::test]
async fn an_oversized_body_is_refused_and_audited_at_the_endpoint() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let k = known();
    let sink = Sink::acking();
    let h = host(&k, required(sink.clone(), Decide::new(OnFail::Proceed))).await;
    let f = form(&assertion(&k[0], "big", T0), MCP, None);
    let mut padded = f.clone();
    padded.push(("padding".into(), "x".repeat(BODY_LIMIT)));
    let got = post_token(&h.router, &padded, &[]).await;
    assert_eq!(got.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", got.text());
    assert_eq!(got.json(), json!({ "error": "invalid_request" }));
    assert_eq!(got.header("cache-control"), Some("no-store"));
    assert_eq!(got.header("access-control-allow-origin"), Some("*"));
    assert!(!got.text().contains("access_token"));
    use janiform::SigningKeyStore as _;
    assert_eq!(
        h.keys.load().await.unwrap().generation(),
        0,
        "nothing signed"
    );
    let records = sink.records();
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(r.point, AuditPoint::Token);
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Rejected, Some("invalid_request"))
    );
    assert_eq!(r.client_id, None);
    assert_eq!(r.grant_type, None);
    use common::trace::ev;
    assert_eq!(
        collect.summary(),
        vec![ev("token", "rejected", Some("invalid_request"))]
    );
    // Control.
    let ok = post_token(&h.router, &f, &[]).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(sink.records().len(), 2);

    let reject = host(
        &k,
        required(
            Sink::failing(),
            Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE)),
        ),
    )
    .await;
    let got = post_token(&reject.router, &padded, &[]).await;
    assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bare(&got), Ok(()));
}

/// The grant store fails while the assertion's `jti` is recorded: 500, no
/// token, one `Error` record tagged `grant_store` with no client, since
/// authentication did not finish, and its event. With the sink failing
/// and the host rejecting, the host's status replaces the 500.
#[tokio::test]
async fn a_failing_grant_store_is_a_500_with_an_error_record() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let k = known();
    let sink = Sink::acking();
    let router = router_on(
        &k,
        required(sink.clone(), Decide::new(OnFail::Proceed)),
        Arc::new(janiform::MemorySigningKeyStore::default()),
        Arc::new(FailingGrantStore::use_assertion_fails()),
    )
    .await;
    let f = form(&assertion(&k[0], "g1", T0), MCP, None);
    let got = post_token(&router, &f, &[]).await;
    assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(bare(&got), Ok(()));
    let records = sink.records();
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(r.point, AuditPoint::Token);
    assert_eq!(
        (r.outcome, r.reason),
        (AuditOutcome::Error, Some("grant_store"))
    );
    assert_eq!(r.client_id, None);
    assert_eq!(r.grant_type, Some("client_credentials"));
    use common::trace::ev;
    assert_eq!(
        collect.summary(),
        vec![ev("token", "error", Some("grant_store"))],
        "the janiform::audit events; the sink's records were {records:?}"
    );

    let reject = router_on(
        &k,
        required(
            Sink::failing(),
            Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE)),
        ),
        Arc::new(janiform::MemorySigningKeyStore::default()),
        Arc::new(FailingGrantStore::use_assertion_fails()),
    )
    .await;
    let got = post_token(&reject, &f, &[]).await;
    assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bare(&got), Ok(()));
}

/// The key store fails after the request was allowed and its `Ok` record
/// written: 500, no token, and a second record, `Error` tagged `key_store`,
/// naming the client. When the first write fails and the host proceeds,
/// then rejects the second, the host's status replaces the 500.
#[tokio::test]
async fn a_key_store_failing_after_the_allow_writes_a_second_error_record() {
    // A subscriber in every test here: see the module docs.
    let _trace = install(&Collect::default());
    let k = known();
    let sink = Sink::acking();
    let keys = Arc::new(FailingKeyStore::default());
    let router = router_on(
        &k,
        required(sink.clone(), Decide::new(OnFail::Proceed)),
        keys.clone(),
        Arc::new(janiform::MemoryGrantStore::default()),
    )
    .await;
    // Control: with the store working, a token is issued.
    let ok = post_token(&router, &form(&assertion(&k[0], "k0", T0), MCP, None), &[]).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    keys.fail_from_now();
    let got = post_token(&router, &form(&assertion(&k[0], "k1", T0), MCP, None), &[]).await;
    assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(bare(&got), Ok(()));
    let records = sink.records();
    assert_eq!(records.len(), 3, "{records:?}");
    let (first, second) = (&records[1], &records[2]);
    assert_eq!((first.outcome, first.reason), (AuditOutcome::Ok, None));
    assert_eq!(
        first.client_id.as_ref().map(ClientId::as_str),
        Some("indexer")
    );
    assert_eq!(
        (second.outcome, second.reason),
        (AuditOutcome::Error, Some("key_store"))
    );
    assert_eq!(second.point, AuditPoint::Token);
    assert_eq!(
        second.client_id.as_ref().map(ClientId::as_str),
        Some("indexer")
    );
    assert_eq!(second.grant_type, Some("client_credentials"));

    let keys = Arc::new(FailingKeyStore::default());
    let decide = Decide::in_order(&[
        OnFail::Proceed,
        OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE),
    ]);
    let failing = Sink::failing();
    let reject = router_on(
        &k,
        required(failing.clone(), decide.clone()),
        keys.clone(),
        Arc::new(janiform::MemoryGrantStore::default()),
    )
    .await;
    keys.fail_from_now();
    let got = post_token(&reject, &form(&assertion(&k[0], "k2", T0), MCP, None), &[]).await;
    assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bare(&got), Ok(()));
    assert_eq!(decide.asked(), vec![AuditPoint::Token, AuditPoint::Token]);
    assert_eq!(
        failing.summary(),
        vec![
            (AuditPoint::Token, AuditOutcome::Ok, None),
            (AuditPoint::Token, AuditOutcome::Error, Some("key_store")),
        ]
    );
}

/// Issuance that fails after the request was allowed is tagged by what
/// failed, not always `key_store`: with the host clock before 1970, no
/// `iat` can be written, and the second record is `Error` tagged `clock`.
/// The answer is the same bare 500.
#[tokio::test]
async fn a_host_clock_before_1970_tags_the_second_record_clock() {
    // A subscriber in every test here: see the module docs.
    let _trace = install(&Collect::default());
    let k = known();
    let sink = Sink::acking();
    let before = std::time::SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
    let h = host_on(
        &k,
        required(sink.clone(), Decide::new(OnFail::Proceed)),
        Arc::new(ManualClock::new(before)),
        Arc::new(MemorySigningKeyStore::default()),
        Arc::new(MemoryGrantStore::default()),
    )
    .await;
    // Made at the epoch and good for 60 s: its `exp` is 61 s after the
    // host clock, within the maximum assertion lifetime.
    let got = post_token(
        &h.router,
        &form(&assertion(&k[0], "pre", 0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(
        got.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        got.text()
    );
    assert_eq!(bare(&got), Ok(()));
    assert_eq!(
        sink.summary(),
        vec![
            (AuditPoint::Token, AuditOutcome::Ok, None),
            (AuditPoint::Token, AuditOutcome::Error, Some("clock")),
        ]
    );
}
