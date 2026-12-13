//! The code flow's limits and store failures as a client sees them (#25
//! increment 3): the code caps at the consent answer, the client's and
//! the person's (`temporarily_unavailable`, no code), the grant cap at the take
//! (`invalid_grant`, the code spent), a grant store error at either
//! (`server_error`, or 500, never a refusal: ADR-0012, "Errors are not
//! answers"), and a public client's redemption charged to the issuance
//! limit (D35): nothing before the take, and the deployment's bucket and
//! its own share together after a fresh one and checks 3 to 7 (D49); a
//! refusal there is 503 with no `Retry-After`, since the code is spent.
//!
//! The store-level caps are model tests in `tests/grant_store_codes.rs`;
//! this file shows each answer through the routes, beside a control.
//!
//! Mutants this file is to fail under (ADR-0003; `scripts/mutants-authorize.sh`):
//! - 30, the code cap's `AtCapacity` treated as `Stored` at the consent
//!   answer (`30-code-cap-ignored`);
//! - 30, the take's `AtCapacity` answered as a store error
//!   (`30-grant-cap-500`);
//! - a store error storing a code treated as stored
//!   (`store-error-put-ignored`);
//! - a store error at the take answered `invalid_grant`
//!   (`store-error-take-refused`);
//! - a public client's issuance charge deleted (`pub-charge`);
//! - D49, a public client's charge made before the take, as its
//!   deployment's bucket was before the maintainer's answer to Decision 3
//!   (`d49-charge-early`); its charge made after check 3, before checks
//!   4 to 7 (`d49-share-after-check-3`);
//! - D49, a refusal after the take answered with `Retry-After`, over the
//!   limit (`d49-spent-retry-after`) or disputed
//!   (`d49-spent-clock-retry-after`), or recorded under the tag of one
//!   before the take (`d49-spent-tag`), or leaving the grant the take
//!   reserved unrevoked (`d49-spent-grant-kept`, #63);
//! - the code cap's refusal recorded with another tag
//!   (`code-capacity-tag`), and the grant cap's (`grant-capacity-tag`).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::audit::{required, Decide, Sink};
use common::authorize::{
    allow, code_for, code_of, host, param, redeem_form, session, split, verifier, AsHost, Browser,
    Issuance, Opts, Req, Upstream, ALICE, BOB, DESKTOP, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{post_token, Answer, ISSUER};
use janiform::{
    AssertionUse, AuditOutcome, AuditPoint, BoxFut, ClientId, Clock, CodePut, CodeRecord, CodeTake,
    GrantActivation, GrantId, GrantStore, GrantStoreError, InstanceId, IssuanceBucket,
    IssuanceCharge, IssuanceLimit, IssuanceShare, IssuerId, MemoryGrantStore, OnFail, SubjectId,
    TokenDigest,
};

const WEB_CB: &str = "https://client.test/cb";
const DESKTOP_CB: &str = "http://127.0.0.1/callback";

async fn setup(opts: Opts) -> (FakeIdp, AsHost, Browser) {
    let idp = FakeIdp::start().await;
    let h = host(Upstream::Fake(&idp), opts).await;
    let s = session(&h, ALICE, None).await;
    (idp, h, Browser::with_session(&s))
}

fn req(seed: u64) -> (Req, String) {
    let v = verifier(seed);
    (Req::new(WEB.id, WEB_CB, &v).scope("notes:read"), v)
}

async fn redeem(h: &AsHost, code: &str, v: &str) -> Answer {
    post_token(
        &h.router,
        &redeem_form(WEB.id, code, Some(WEB_CB), Some(v), None),
        &[],
    )
    .await
}

fn ok(a: &Answer) {
    assert_eq!(a.status, 200, "{}", a.text());
    assert!(a.json()["access_token"].is_string(), "{}", a.text());
}

fn invalid_grant(a: &Answer) {
    assert_eq!(
        (a.status.as_u16(), a.error().as_deref()),
        (400, Some("invalid_grant")),
        "{}",
        a.text()
    );
}

/// `loc` is an error redirect to the web client with `error`, the
/// request's state, `iss`, and no code.
fn error_redirect(loc: &str, error: &str) {
    let (base, params) = split(loc);
    assert_eq!(base, WEB_CB);
    assert_eq!(param(&params, "error"), Some(error), "{loc}");
    assert_eq!(param(&params, "state"), Some("st-1"));
    assert_eq!(param(&params, "iss"), Some(ISSUER));
    assert_eq!(param(&params, "code"), None, "no code: {loc}");
}

/// The outcome and reason of each record the sink holds at `point`, in
/// order.
fn tags(sink: &Sink, point: AuditPoint) -> Vec<(AuditOutcome, Option<&'static str>)> {
    sink.records()
        .iter()
        .filter(|r| r.point == point)
        .map(|r| (r.outcome, r.reason))
        .collect()
}

// ----- The caps (invariant 30) -----

#[tokio::test]
async fn a_consent_at_the_code_cap_redirects_temporarily_unavailable_with_no_code() {
    let sink = Sink::acking();
    let (_idp, h, mut b) = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        grants: Some(Arc::new(MemoryGrantStore::default().with_caps(1, 100))),
        ..Opts::default()
    })
    .await;
    let (first, _) = req(1);
    let control = allow(&h, &mut b, &first).await;
    assert!(!code_of(&control).is_empty(), "control: a code");
    // The client's cap is one live code, and that code is unredeemed: the
    // next consent is over the client's cap (Alice is under her own).
    let (second, _) = req(2);
    error_redirect(&allow(&h, &mut b, &second).await, "temporarily_unavailable");
    // The allowed consent is recorded, then the refusal with the tag a
    // host alerts on.
    assert_eq!(
        tags(&sink, AuditPoint::Authorize),
        vec![
            (AuditOutcome::Ok, None),
            (AuditOutcome::Ok, None),
            (AuditOutcome::Rejected, Some("code_capacity")),
        ]
    );
}

/// The cap of live codes per principal, through the routes: with it at
/// one and the client's cap at its default, Alice's one unredeemed code
/// refuses her next consent, while Bob at the same client still gets a
/// code, so it is her cap and not the client's that refused.
#[tokio::test]
async fn a_consent_at_the_per_person_code_cap_redirects_temporarily_unavailable() {
    let (_idp, h, mut alice) = setup(Opts {
        grants: Some(Arc::new(
            MemoryGrantStore::default().with_principal_code_cap(1),
        )),
        ..Opts::default()
    })
    .await;
    let (first, _) = req(1);
    let control = allow(&h, &mut alice, &first).await;
    assert!(!code_of(&control).is_empty(), "control: a code");
    let (second, _) = req(2);
    error_redirect(
        &allow(&h, &mut alice, &second).await,
        "temporarily_unavailable",
    );
    let mut bob = Browser::with_session(&session(&h, BOB, None).await);
    let (third, _) = req(3);
    let other = allow(&h, &mut bob, &third).await;
    assert!(!code_of(&other).is_empty(), "another person: a code");
}

#[tokio::test]
async fn a_redemption_at_the_grant_cap_is_invalid_grant_and_spends_the_code() {
    let sink = Sink::acking();
    let (_idp, h, mut b) = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        grants: Some(Arc::new(MemoryGrantStore::default().with_caps(100, 1))),
        ..Opts::default()
    })
    .await;
    let (first, v1) = req(1);
    let code = code_for(&h, &mut b, &first).await;
    ok(&redeem(&h, &code, &v1).await);
    // Alice's one grant is live: the next take is over the cap.
    let (second, v2) = req(2);
    let code = code_for(&h, &mut b, &second).await;
    invalid_grant(&redeem(&h, &code, &v2).await);
    invalid_grant(&redeem(&h, &code, &v2).await);
    // The wire answer is invalid_grant both times; the record of the take
    // at the cap says why, and the spent code is then unknown.
    assert_eq!(
        tags(&sink, AuditPoint::Token),
        vec![
            (AuditOutcome::Ok, None),
            (AuditOutcome::Rejected, Some("grant_capacity")),
            (AuditOutcome::Rejected, Some("invalid_grant")),
        ]
    );
}

// ----- Store errors (ADR-0012, "Errors are not answers") -----

/// A memory grant store whose `put_code` or `take_code` fails while its
/// flag is set.
#[derive(Default)]
struct Failing {
    inner: MemoryGrantStore,
    put: AtomicBool,
    take: AtomicBool,
}

fn down() -> GrantStoreError {
    GrantStoreError::Backend("the test's grant store is down".into())
}

impl GrantStore for Failing {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        self.inner.use_assertion(client, jti, exp, now)
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        self.inner.charge_issuance(share, limit, instance, now)
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        if self.put.load(Ordering::SeqCst) {
            return Box::pin(async { Err(down()) });
        }
        self.inner.put_code(code, now)
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        if self.take.load(Ordering::SeqCst) {
            return Box::pin(async { Err(down()) });
        }
        self.inner.take_code(digest, grant, now)
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<janiform::RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        self.inner.activate_grant(grant, refresh, live_until)
    }

    crate::delegate_refresh_ops!(inner);

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<janiform::Revocation>, GrantStoreError>> {
        self.inner.revoke_grant(grant, now)
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        self.inner.consent(issuer, subject, client, resource)
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner
            .put_consent(issuer, subject, client, resource, scope)
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner
            .add_consent_scopes(issuer, subject, client, resource, scope)
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner.revoke_consent(issuer, subject, client, resource)
    }

    fn export(
        &self,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::GrantExport, GrantStoreError>> {
        self.inner.export(now)
    }

    fn import(
        &self,
        export: janiform::GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, GrantStoreError>> {
        self.inner.import(export, now)
    }
}

#[tokio::test]
async fn a_store_error_storing_a_code_redirects_server_error_with_no_code() {
    let store = Arc::new(Failing::default());
    let (_idp, h, mut b) = setup(Opts {
        grants: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let (control, _) = req(1);
    assert!(!code_of(&allow(&h, &mut b, &control).await).is_empty());
    store.put.store(true, Ordering::SeqCst);
    let (r, _) = req(2);
    error_redirect(&allow(&h, &mut b, &r).await, "server_error");
}

#[tokio::test]
async fn a_store_error_at_the_take_is_500_never_invalid_grant() {
    let store = Arc::new(Failing::default());
    let (_idp, h, mut b) = setup(Opts {
        grants: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let (r, v) = req(1);
    let code = code_for(&h, &mut b, &r).await;
    store.take.store(true, Ordering::SeqCst);
    let a = redeem(&h, &code, &v).await;
    assert_eq!(a.status, 500, "{}", a.text());
    assert!(a.text().is_empty(), "no RFC 6749 error: {}", a.text());
    // Control: the store back, the same code (never taken) redeems.
    store.take.store(false, Ordering::SeqCst);
    ok(&redeem(&h, &code, &v).await);
}

// ----- The issuance limit (D35) -----

/// A public client's redemption is charged to the issuance limit, by its
/// `client_id`, like an authenticated client's request: with a share of
/// one request a second, a second redemption in the same instant is 503,
/// and one a second later is served. The 503 carries no `Retry-After`:
/// the charge follows the take, so the refused code is spent (D49).
#[tokio::test]
async fn a_public_clients_redemption_is_charged_to_its_issuance_share() {
    let (_idp, h, mut b) = setup(Opts {
        issuance: Some(Issuance {
            rate: 1,
            capacity: 1,
            share: (1, 1),
        }),
        ..Opts::default()
    })
    .await;
    let mut codes = Vec::new();
    for seed in 1..=3 {
        let (r, v) = req(seed);
        codes.push((code_for(&h, &mut b, &r).await, v));
    }
    ok(&redeem(&h, &codes[0].0, &codes[0].1).await);
    let a = redeem(&h, &codes[1].0, &codes[1].1).await;
    assert_eq!(a.status, 503, "{}", a.text());
    assert_eq!(a.header("retry-after"), None);
    h.clock.advance(Duration::from_secs(1));
    ok(&redeem(&h, &codes[2].0, &codes[2].1).await);
}

fn issuance(rate: u32, capacity: u32, share: (u32, u32)) -> Opts {
    Opts {
        issuance: Some(Issuance {
            rate,
            capacity,
            share,
        }),
        ..Opts::default()
    }
}

/// A public client's redemption with no live code spends no bucket (D49):
/// anyone can name a public client, so nothing is charged until its code
/// is taken fresh and checks 3 to 7 have passed. With a deployment of 2
/// and each client's share 1, two redemptions of codes that do not exist
/// leave both the web client's share and the deployment whole, and its
/// real code still redeems; had either refusal charged the share, or both
/// the deployment, that would be 503.
#[tokio::test]
async fn a_public_redemption_with_an_invalid_code_spends_no_bucket() {
    let (_idp, h, mut b) = setup(issuance(2, 2, (1, 2))).await;
    let (r, v) = req(1);
    let code = code_for(&h, &mut b, &r).await;
    invalid_grant(&redeem(&h, "no-such-code", &v).await);
    invalid_grant(&redeem(&h, "no-such-code-either", &v).await);
    ok(&redeem(&h, &code, &v).await);
}

/// A public client's redemption that checks out is charged to the
/// deployment's bucket as well as its share, both or neither (D49), so
/// the deployment still bounds what every public client together is
/// issued. With a deployment of 1 and each share 1, the web client's code
/// spends the deployment, and the desktop client's, its own share whole,
/// is then 503; had the web client's charge spared the deployment, it
/// would redeem.
#[tokio::test]
async fn a_public_redemption_that_checks_out_spends_the_deployment_too() {
    let (_idp, h, mut b) = setup(issuance(1, 1, (1, 1))).await;
    let (r, v) = req(1);
    let web = code_for(&h, &mut b, &r).await;
    let dv = verifier(2);
    let desktop = Req::new(DESKTOP.id, DESKTOP_CB, &dv).scope("notes:read");
    let desktop = code_for(&h, &mut b, &desktop).await;
    ok(&redeem(&h, &web, &v).await);
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &desktop, Some(DESKTOP_CB), Some(&dv), None),
        &[],
    )
    .await;
    assert_eq!(a.status, 503, "the deployment is spent: {}", a.text());
}

/// A public client's own share is charged once its code is taken fresh
/// and checks 3 to 7 have passed (D49): with each share 1 and the
/// deployment 3, the web client's second real code is 503 though the
/// deployment holds 2, and the desktop client, whose share is whole, still
/// redeems: the refused charge took from neither bucket.
#[tokio::test]
async fn a_public_clients_share_is_charged_once_its_code_is_taken() {
    let (_idp, h, mut b) = setup(issuance(3, 3, (1, 3))).await;
    let (first, v1) = req(1);
    let first = code_for(&h, &mut b, &first).await;
    let (second, v2) = req(2);
    let second = code_for(&h, &mut b, &second).await;
    let dv = verifier(3);
    let desktop = Req::new(DESKTOP.id, DESKTOP_CB, &dv).scope("notes:read");
    let desktop = code_for(&h, &mut b, &desktop).await;
    ok(&redeem(&h, &first, &v1).await);
    let a = redeem(&h, &second, &v2).await;
    assert_eq!(a.status, 503, "web's share is spent: {}", a.text());
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &desktop, Some(DESKTOP_CB), Some(&dv), None),
        &[],
    )
    .await;
    ok(&a);
}

/// A public client's own share is charged only once the request has shown
/// a live code of that client and passed checks 3 to 7 (D49): with each
/// share 1 and the deployment 3, the web client's live code redeemed in a
/// request naming the desktop client is `invalid_grant` at check 3, and the
/// desktop client's share is still whole, so its own code then redeems;
/// had the refusal charged that share, it would be 503.
#[tokio::test]
async fn a_live_code_of_another_client_leaves_the_public_clients_share_uncharged() {
    let (_idp, h, mut b) = setup(issuance(3, 3, (1, 3))).await;
    let (r, v) = req(1);
    let web = code_for(&h, &mut b, &r).await;
    let dv = verifier(2);
    let desktop = Req::new(DESKTOP.id, DESKTOP_CB, &dv).scope("notes:read");
    let desktop = code_for(&h, &mut b, &desktop).await;
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &web, Some(WEB_CB), Some(&v), None),
        &[],
    )
    .await;
    invalid_grant(&a);
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &desktop, Some(DESKTOP_CB), Some(&dv), None),
        &[],
    )
    .await;
    ok(&a);
}

/// A public client's own share waits for check 6, the verifier (D49): a
/// loopback code intercepted without its verifier is the threat PKCE
/// exists for, and whoever holds it must not spend the client's share.
/// With each share 1 and the deployment 4, the desktop client's code
/// redeemed with the wrong verifier is `invalid_grant`, and its share is
/// still whole, so its own other code then redeems; had the refusal
/// charged that share, it would be 503.
#[tokio::test]
async fn a_stolen_code_without_its_verifier_leaves_the_share_uncharged() {
    let (_idp, h, mut b) = setup(issuance(4, 4, (1, 4))).await;
    let dv = verifier(2);
    let stolen = Req::new(DESKTOP.id, DESKTOP_CB, &dv).scope("notes:read");
    let stolen = code_for(&h, &mut b, &stolen).await;
    let dv2 = verifier(3);
    let own = Req::new(DESKTOP.id, DESKTOP_CB, &dv2).scope("notes:read");
    let own = code_for(&h, &mut b, &own).await;
    let wrong = verifier(9);
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &stolen, Some(DESKTOP_CB), Some(&wrong), None),
        &[],
    )
    .await;
    invalid_grant(&a);
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &own, Some(DESKTOP_CB), Some(&dv2), None),
        &[],
    )
    .await;
    ok(&a);
}

/// A public client's own share waits for check 4, the redirect URI (D49):
/// the checks after check 3 are what show the request is the client's
/// own, not only that the code is. With each share 1 and the deployment
/// 4, the desktop client's code redeemed with another redirect URI is
/// `invalid_grant`, and its share is still whole, so its own other code
/// then redeems; had the refusal charged that share, it would be 503.
#[tokio::test]
async fn a_code_with_the_wrong_redirect_leaves_the_share_uncharged() {
    let (_idp, h, mut b) = setup(issuance(4, 4, (1, 4))).await;
    let dv = verifier(2);
    let first = Req::new(DESKTOP.id, DESKTOP_CB, &dv).scope("notes:read");
    let first = code_for(&h, &mut b, &first).await;
    let dv2 = verifier(3);
    let own = Req::new(DESKTOP.id, DESKTOP_CB, &dv2).scope("notes:read");
    let own = code_for(&h, &mut b, &own).await;
    let a = post_token(
        &h.router,
        &redeem_form(
            DESKTOP.id,
            &first,
            Some("http://127.0.0.1/elsewhere"),
            Some(&dv),
            None,
        ),
        &[],
    )
    .await;
    invalid_grant(&a);
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &own, Some(DESKTOP_CB), Some(&dv2), None),
        &[],
    )
    .await;
    ok(&a);
}

/// Nothing is charged before a public client's code checks out (D49):
/// anyone can name a public client and send a code that does not exist,
/// with no credential at all, and such a request must spend no bucket, the
/// deployment's included, or a stranger naming one client could refuse
/// every other client with 503. With a deployment of 3 and each share 1,
/// ten redemptions of junk codes naming the web client leave the desktop
/// client's live code redeemable; had each been charged to the
/// deployment, the third would have emptied it.
#[tokio::test]
async fn a_stranger_naming_one_public_client_does_not_starve_another() {
    let (_idp, h, mut b) = setup(issuance(3, 3, (1, 3))).await;
    let dv = verifier(1);
    let desktop = Req::new(DESKTOP.id, DESKTOP_CB, &dv).scope("notes:read");
    let desktop = code_for(&h, &mut b, &desktop).await;
    let junk_verifier = verifier(2);
    let mut junk = Vec::new();
    for i in 0..10 {
        let form = redeem_form(
            WEB.id,
            &format!("junk-code-{i}"),
            Some(WEB_CB),
            Some(&junk_verifier),
            None,
        );
        junk.push(post_token(&h.router, &form, &[]).await);
    }
    let a = post_token(
        &h.router,
        &redeem_form(DESKTOP.id, &desktop, Some(DESKTOP_CB), Some(&dv), None),
        &[],
    )
    .await;
    ok(&a);
    // Each junk request was refused as junk, never as over the limit.
    for a in &junk {
        invalid_grant(a);
    }
}

/// A public client over its own share learns it after its code is spent
/// (D49), so the 503 must not invite a retry: the same request sent again
/// meets the spent code, `invalid_grant` audited `code_reused`. With a
/// deployment of 3 and each share 1, the web client's second code is 503
/// with no `Retry-After`, recorded under a tag of its own,
/// `issuance_limit_code_spent`; sent again once the share has refilled it
/// is `invalid_grant`, and a fresh code then redeems.
#[tokio::test]
async fn a_public_redemption_over_its_share_after_the_take_does_not_invite_a_retry() {
    let sink = Sink::acking();
    let (_idp, h, mut b) = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        ..issuance(3, 3, (1, 3))
    })
    .await;
    let mut codes = Vec::new();
    for seed in 1..=3 {
        let (r, v) = req(seed);
        codes.push((code_for(&h, &mut b, &r).await, v));
    }
    ok(&redeem(&h, &codes[0].0, &codes[0].1).await);
    let a = redeem(&h, &codes[1].0, &codes[1].1).await;
    assert_eq!(a.status, 503, "web's share is spent: {}", a.text());
    assert_eq!(a.header("retry-after"), None, "the code is spent: no retry");
    assert!(a.text().is_empty(), "no RFC 6749 error: {}", a.text());
    // The share regains one charge a second: the resend is not over it,
    // and is refused for the spent code all the same.
    h.clock.advance(Duration::from_secs(3));
    invalid_grant(&redeem(&h, &codes[1].0, &codes[1].1).await);
    ok(&redeem(&h, &codes[2].0, &codes[2].1).await);
    assert_eq!(
        tags(&sink, AuditPoint::Token),
        vec![
            (AuditOutcome::Ok, None),
            (AuditOutcome::Rejected, Some("issuance_limit_code_spent")),
            (AuditOutcome::Rejected, Some("code_reused")),
            (AuditOutcome::Ok, None),
        ]
    );
}

/// A clock dispute met after the take (D35, D49) spends the code as the
/// limit does, so its 503 must not invite a retry either. Another instance
/// whose clock is an hour ahead charges the shared store; this host's
/// redemption is then disputed after its code is taken: 503 with no
/// `Retry-After`, recorded `issuance_clock_code_spent`.
#[tokio::test]
async fn a_clock_dispute_after_the_take_does_not_invite_a_retry() {
    let sink = Sink::acking();
    let (_idp, h, mut b) = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        ..Opts::default()
    })
    .await;
    let (r, v) = req(1);
    let code = code_for(&h, &mut b, &r).await;
    let bucket = IssuanceBucket {
        capacity: 10,
        interval: Duration::from_secs(1),
    };
    let limit = IssuanceLimit {
        deployment: bucket,
        client: bucket,
    };
    let ahead = h
        .grants
        .charge_issuance(
            &IssuanceShare::Client(ClientId::new(DESKTOP.id)),
            &limit,
            &InstanceId::new("an-instance-an-hour-ahead"),
            h.clock.now() + Duration::from_secs(3600),
        )
        .await
        .expect("the memory store answers");
    assert_eq!(
        ahead,
        IssuanceCharge::Charged,
        "control: the clock ahead is served"
    );
    let a = redeem(&h, &code, &v).await;
    assert_eq!(a.status, 503, "disputed: {}", a.text());
    assert_eq!(a.header("retry-after"), None, "the code is spent: no retry");
    assert_eq!(
        tags(&sink, AuditPoint::Token),
        vec![(AuditOutcome::Rejected, Some("issuance_clock_code_spent"))]
    );
}

/// A public client's charge refused after the take revokes the grant the
/// take reserved (D48), so it stops counting toward the grant cap at once,
/// not at its code's expiry plus 60 s (D47). The grant issued nothing, so
/// no refresh token or revocation entry names it; the cap is where its
/// revocation shows. With Alice's cap of live grants 2, a deployment of 3
/// and each share 1, the web client's first code redeems and its second is
/// refused over the share; once the share has refilled, its third
/// redeems. Had the refusal left its grant `Pending`, Alice would hold two
/// live grants, and the third take would be over the cap: `invalid_grant`,
/// audited `grant_capacity`.
#[tokio::test]
async fn a_public_redemption_refused_after_the_take_revokes_its_grant() {
    let sink = Sink::acking();
    let (_idp, h, mut b) = setup(Opts {
        audit: required(&sink, &Decide::new(OnFail::Proceed)),
        grants: Some(Arc::new(MemoryGrantStore::default().with_caps(100, 2))),
        ..issuance(3, 3, (1, 3))
    })
    .await;
    let mut codes = Vec::new();
    for seed in 1..=3 {
        let (r, v) = req(seed);
        codes.push((code_for(&h, &mut b, &r).await, v));
    }
    ok(&redeem(&h, &codes[0].0, &codes[0].1).await);
    let a = redeem(&h, &codes[1].0, &codes[1].1).await;
    assert_eq!(a.status, 503, "web's share is spent: {}", a.text());
    // The share regains one charge a second; the refused grant's code
    // expires in minutes, so had it not been revoked it would count still.
    h.clock.advance(Duration::from_secs(3));
    ok(&redeem(&h, &codes[2].0, &codes[2].1).await);
    assert_eq!(
        tags(&sink, AuditPoint::Token),
        vec![
            (AuditOutcome::Ok, None),
            (AuditOutcome::Rejected, Some("issuance_limit_code_spent")),
            (AuditOutcome::Ok, None),
        ]
    );
}
