//! `Janiform::revoke_subject` (#25 increment 5; D12; design page,
//! "Revocation" and the increment plan's "revocation ordering"): it
//! revokes every grant of a principal, and every token of them, ordered by
//! the subject's generation in the store, never by a timestamp (invariant
//! 45): a grant made before it is refused and one made after it is not,
//! for a sign-in racing it, a refresh in flight across it, two grants made
//! at the same instant, and a host clock set back across it. A service
//! account's token is ordered the same way, by the store's
//! `issue_service` step, with an issuance caught on either side of it.
//! Each call leaves a `Revoke`
//! record, written after the revocation (D27; invariant 28).
//!
//! Mutants to record once it is built (ADR-0003, tier 1, invariant 45): the
//! generation compared with `<=` instead of `<`, so a sign-in after the
//! revocation is refused too
//! (`a_grant_made_after_revoke_subject_passes_and_one_made_before_does_not`);
//! the cutoff judged by `iat` against the revocation's time
//! (`a_clock_set_back_across_revoke_subject_cannot_reorder_it`); a service
//! token's generation read in a step apart from the one that raises the
//! subject's `live_until`
//! (`a_service_issuance_racing_revoke_subject_is_ordered_by_the_store`).

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use common::audit::{required, Decide, Gate, Sink};
use common::authorize::{session, whoami_with, AsHost, Browser, Opts, Recording, ALICE, BOB};
use common::refresh::{
    grant_of, refresh, refused, setup, tokens, web_grant, Setup, Tokens, WEB, WEB_CB,
};
use http::{Request, StatusCode};
use janiform::{
    AuditOutcome, AuditPoint, BoxFut, Clock, GrantStore, GrantStoreError, IssuerId,
    MemoryGrantStore, OnFail, RefreshIssue, RefreshRotation, RevokeError, SubjectId, TokenDigest,
};

/// Revokes Alice at the host's upstream.
async fn revoke_alice(h: &AsHost) {
    h.jf.revoke_subject(&IssuerId::new(&h.upstream), &SubjectId::new(ALICE))
        .await
        .unwrap();
}

/// Every token of `t` is refused: its access token at the resource, and
/// its refresh token at `/token`.
async fn all_refused(h: &AsHost, t: &Tokens) {
    assert_eq!(whoami_with(h, &t.access).await, Err(401));
    refused(
        &refresh(&h.router, WEB, &t.refresh).await,
        400,
        "invalid_grant",
    );
}

/// Every token of `t` works.
async fn all_work(h: &AsHost, t: &Tokens) -> Tokens {
    assert_eq!(
        whoami_with(h, &t.access).await.map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
    tokens(&refresh(&h.router, WEB, &t.refresh).await)
}

/// A grant made before `revoke_subject` is refused, every token of it;
/// one made after it, by a new sign-in, passes; another principal's grant
/// is left as it was.
#[tokio::test]
async fn a_grant_made_after_revoke_subject_passes_and_one_made_before_does_not() {
    // Invariant 45.
    let mut s = setup(Opts::default()).await;
    let before = web_grant(&mut s, 1).await;
    let mut bob = Browser::with_session(&session(&s.h, BOB, None).await);
    std::mem::swap(&mut s.b, &mut bob);
    let bobs = web_grant(&mut s, 2).await;
    std::mem::swap(&mut s.b, &mut bob);
    revoke_alice(&s.h).await;
    all_refused(&s.h, &before).await;
    let after = web_grant(&mut s, 3).await;
    all_work(&s.h, &after).await;
    assert!(
        whoami_with(&s.h, &bobs.access).await.is_ok(),
        "Bob's grant is not Alice's"
    );
}

/// Two grants made at the same instant on the host clock, one before the
/// revocation and one after it, are told apart by the generation: the
/// clock never moves in this test.
#[tokio::test]
async fn two_grants_made_at_the_same_instant_are_ordered_by_the_generation() {
    // Invariant 45.
    let mut s = setup(Opts::default()).await;
    let at = s.h.clock.now();
    let before = web_grant(&mut s, 1).await;
    revoke_alice(&s.h).await;
    let after = web_grant(&mut s, 2).await;
    assert_eq!(s.h.clock.now(), at, "one instant throughout");
    all_refused(&s.h, &before).await;
    all_work(&s.h, &after).await;
}

/// A host clock set back across the revocation cannot reorder it: a grant
/// made after it, stamped earlier than the revocation, passes, and the one
/// made before it, stamped later than that grant, is refused.
#[tokio::test]
async fn a_clock_set_back_across_revoke_subject_cannot_reorder_it() {
    // Invariant 45.
    let mut s = setup(Opts::default()).await;
    let start = s.h.clock.now();
    s.h.clock.set(start + Duration::from_secs(100));
    let before = web_grant(&mut s, 1).await;
    revoke_alice(&s.h).await;
    s.h.clock.set(start);
    let after = web_grant(&mut s, 2).await;
    all_refused(&s.h, &before).await;
    all_work(&s.h, &after).await;
}

/// A grant store that holds the next `rotate_refresh` until the test
/// releases it, so a refresh can be caught after its reads and before its
/// rotation; or the next `issue_service`, before or after its step, so a
/// service account's issuance can be caught on either side of it.
#[derive(Default)]
struct Held {
    inner: MemoryGrantStore,
    gate: std::sync::Mutex<Option<Arc<Gate>>>,
    issuance: std::sync::Mutex<Option<(Arc<Gate>, Side)>>,
}

/// Where [`Held`] holds an `issue_service`.
#[derive(Clone, Copy, Debug)]
enum Side {
    /// Before its step: the store has not yet read the generation.
    Before,
    /// After its step: the generation is read and `live_until` raised,
    /// and the token is not yet signed.
    After,
}

impl GrantStore for Held {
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
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        self.inner.refresh(digest)
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        Box::pin(async move {
            let gate = self.gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.enter_and_wait().await;
            }
            self.inner
                .rotate_refresh(presented, next, now, live_until)
                .await
        })
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        Box::pin(async move {
            let held = self.issuance.lock().unwrap().take();
            if let Some((gate, Side::Before)) = &held {
                gate.enter_and_wait().await;
            }
            let got = self.inner.issue_service(issuer, subject, live_until).await;
            if let Some((gate, Side::After)) = &held {
                gate.enter_and_wait().await;
            }
            got
        })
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
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner.revoke_token(issuer, jti, until)
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<janiform::RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<janiform::RevocationPage, GrantStoreError>> {
        self.inner.revocations_since(cursor, now)
    }
}

/// A refresh caught between its reads and its rotation while
/// `revoke_subject` runs yields no live token: whatever it answers, every
/// token it hands out is refused, and so is the token it presented.
#[tokio::test]
async fn a_refresh_in_flight_across_revoke_subject_yields_no_live_token() {
    // Invariant 45.
    let store = Arc::new(Held::default());
    let mut s = setup(Opts {
        grants: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let first = web_grant(&mut s, 1).await;
    let gate = Arc::new(Gate::default());
    *store.gate.lock().unwrap() = Some(gate.clone());
    let router = s.h.router.clone();
    let token = first.refresh.clone();
    let in_flight = tokio::spawn(async move { refresh(&router, WEB, &token).await });
    gate.entered().await;
    revoke_alice(&s.h).await;
    gate.release();
    let a = in_flight.await.unwrap();
    if a.status == 200 {
        all_refused(&s.h, &tokens(&a)).await;
    } else {
        refused(&a, 400, "invalid_grant");
    }
    all_refused(&s.h, &first).await;
}

/// A sign-in whose code is taken before `revoke_subject` and whose grant
/// activates after it yields no live token: the take recorded the old
/// generation in its own step, so the grant is one the revocation covers.
#[tokio::test]
async fn a_sign_in_racing_revoke_subject_is_ordered_by_the_store() {
    // Invariant 45.
    let store = Recording::new(MemoryGrantStore::default());
    let mut s: Setup = setup(Opts {
        grants: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let v = common::authorize::verifier(1);
    let code = common::authorize::code_for(
        &s.h,
        &mut s.b,
        &common::authorize::Req::new(WEB, WEB_CB, &v).scope("notes:read"),
    )
    .await;
    let gate = Arc::new(Gate::default());
    store.hold_next_fresh_take(gate.clone());
    let router = s.h.router.clone();
    let redemption = tokio::spawn(async move {
        common::token::post_token(
            &router,
            &common::authorize::redeem_form(WEB, &code, Some(WEB_CB), Some(&v), None),
            &[],
        )
        .await
    });
    gate.entered().await;
    revoke_alice(&s.h).await;
    gate.release();
    let a = redemption.await.unwrap();
    if a.status == 200 {
        all_refused(&s.h, &tokens(&a)).await;
    } else {
        refused(&a, 400, "invalid_grant");
    }
    // A sign-in begun after the revocation passes.
    let after = grant_of(&mut s, WEB, WEB_CB, 2, "notes:read").await;
    all_work(&s.h, &after).await;
}

/// A service account's token issued before `revoke_subject` of its client
/// id, at janiform's own issuer, is refused; one issued after it opens
/// the resource (design page, "Two boundaries").
#[tokio::test]
async fn a_service_token_is_ordered_by_the_generation_read_at_issuance() {
    // Invariant 45.
    use common::token::{assertion, form, host, known, post_token, send, ISSUER, MCP, T0};
    let k = known();
    let h = host(&k, janiform::AuditMode::DiagnosticOnly).await;
    let token = |a: &common::token::Answer| {
        assert_eq!(a.status, StatusCode::OK, "{}", a.text());
        a.json()["access_token"].as_str().unwrap().to_string()
    };
    let who = |t: String| {
        let router = h.router.clone();
        async move {
            send(
                &router,
                Request::get("/mcp/whoami")
                    .header("authorization", format!("Bearer {t}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .status
        }
    };
    let before = token(
        &post_token(
            &h.router,
            &form(&assertion(&k[0], "b1", T0), MCP, None),
            &[],
        )
        .await,
    );
    assert_eq!(who(before.clone()).await, StatusCode::OK);
    h.jf.revoke_subject(&IssuerId::new(ISSUER), &SubjectId::new(k[0].id))
        .await
        .unwrap();
    assert_eq!(who(before).await, StatusCode::UNAUTHORIZED);
    let after = token(
        &post_token(
            &h.router,
            &form(&assertion(&k[0], "a1", T0), MCP, None),
            &[],
        )
        .await,
    );
    assert_eq!(who(after).await, StatusCode::OK);
}

/// A client credentials request caught on one side of its
/// `issue_service` step while `revoke_subject` of its client id runs: held
/// after the step, its token carries the old generation and is refused,
/// and the store wrote the subject's entry for as long as that token can
/// live, so every instance refuses it; held before the step, its token is
/// at the new generation and opens the resource ("Two boundaries"; D12a).
#[tokio::test]
async fn a_service_issuance_racing_revoke_subject_is_ordered_by_the_store() {
    // Invariants 45 and 46, from both sides.
    use common::token::{assertion, form, host_on, known, post_token, send, ISSUER, MCP, T0};
    for side in [Side::After, Side::Before] {
        let k = known();
        let store = Arc::new(Held::default());
        let h = host_on(
            &k,
            janiform::AuditMode::DiagnosticOnly,
            Arc::new(janiform::ManualClock::new(common::token::t0())),
            Arc::new(janiform::MemorySigningKeyStore::default()),
            store.clone(),
        )
        .await;
        let gate = Arc::new(Gate::default());
        *store.issuance.lock().unwrap() = Some((gate.clone(), side));
        let router = h.router.clone();
        let form = form(&assertion(&k[0], "race", T0), MCP, None);
        let issuing = tokio::spawn(async move { post_token(&router, &form, &[]).await });
        tokio::time::timeout(Duration::from_secs(10), gate.entered())
            .await
            .unwrap_or_else(|_| panic!("{side:?}: the issuance never reached issue_service"));
        h.jf.revoke_subject(&IssuerId::new(ISSUER), &SubjectId::new(k[0].id))
            .await
            .unwrap();
        gate.release();
        let a = issuing.await.unwrap();
        assert_eq!(a.status, StatusCode::OK, "{side:?}: {}", a.text());
        let token = a.json()["access_token"].as_str().unwrap().to_string();
        let status = send(
            &h.router,
            Request::get("/mcp/whoami")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status;
        match side {
            Side::After => {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{side:?}");
                // `live_until` is the token's `exp` + 60 s (D12a).
                let live_until =
                    SystemTime::UNIX_EPOCH + Duration::from_secs(T0 + common::token::TTL + 60);
                let page = store
                    .inner
                    .revocations_since(None, h.clock.now())
                    .await
                    .unwrap();
                assert!(
                    page.entries.iter().any(|e| matches!(
                        e,
                        janiform::Revocation::Subject { subject, until, .. }
                            if subject.as_str() == k[0].id && *until >= live_until
                    )),
                    "{side:?}: the store holds the subject's entry for other instances: {page:?}"
                );
            }
            Side::Before => assert_eq!(status, StatusCode::OK, "{side:?}"),
        }
    }
}

// ----- The `Revoke` record (D27; invariant 28) -----

/// `revoke_subject` writes a `Revoke` record after it revokes; a write the
/// sink does not acknowledge is returned to the host, and the revocation
/// stands (design page, "Audit").
#[tokio::test]
async fn revoke_subject_writes_its_record_after_it_revokes() {
    // Invariant 28; D27.
    let sink = Sink::failing_at(&[AuditPoint::Revoke]);
    let mut s = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        ..Opts::default()
    })
    .await;
    let before = web_grant(&mut s, 1).await;
    let got =
        s.h.jf
            .revoke_subject(&IssuerId::new(&s.h.upstream), &SubjectId::new(ALICE))
            .await;
    assert!(
        matches!(got, Err(RevokeError::AuditUnacknowledged(_))),
        "{got:?}"
    );
    assert!(
        sink.summary()
            .iter()
            .any(|(p, o, _)| *p == AuditPoint::Revoke && *o == AuditOutcome::Ok),
        "{:?}",
        sink.summary()
    );
    all_refused(&s.h, &before).await;
}

/// Without an authorization server there is nothing to revoke.
#[tokio::test]
async fn revoke_subject_without_an_authorization_server_is_not_configured() {
    // Invariant 45, the handle's error.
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
        janiform::AuditMode::DiagnosticOnly,
    )
    .unwrap();
    let got = jf
        .revoke_subject(&IssuerId::new("https://idp.test"), &SubjectId::new(ALICE))
        .await;
    assert!(matches!(got, Err(RevokeError::NotConfigured)), "{got:?}");
}
