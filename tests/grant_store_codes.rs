//! The code, grant and consent operations of the grant store (#25
//! increment 3; ADR-0012, "The atomicity contract is part of the trait";
//! design page, "The stores"), against `MemoryGrantStore`: a code is taken
//! once and its tombstone names the grant it reserved, a revoked grant
//! never activates, the admission caps on live codes and live grants hold
//! (design invariant 30), and a remembered consent is keyed by principal,
//! client and resource (D13).
//!
//! The caps are model tests (ADR-0003, tier 1: admission is part of the
//! store's atomic contract). Mutants (ADR-0003), applied and seen to fail
//! at `68f6198`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `30-*` and `11-store-activate`):
//! - 30, codes: the live-code count compared with `>` instead of `>=`;
//! - 30, codes per client: only the principal's count checked;
//! - 30, codes per principal: the principal's count held to the client's
//!   cap (`30-codes-principal-cap`, added after that run);
//! - D54, codes per principal counted across all clients, not at the
//!   code's client alone (`d54-across-clients`, not yet run);
//! - D57, invariant 43: no cap across clients (`d57-no-total`), compared
//!   with `>` (`d57-total-gt`), counted at the code's client alone
//!   (`d57-total-here`), or by subject without issuer
//!   (`d57-total-no-issuer`), not yet run;
//! - 30, expiry: a code counted as live at and after its `expires_at`;
//! - 30, grants: `take_code` reserving a grant without counting the
//!   principal's live grants;
//! - 11, store half: `activate_grant` answering `Activated` for a revoked
//!   grant.
//!
//! - D47, a grant counted as live past its `until` (`d47-forever`), or
//!   at it (`d47-boundary`), not yet run.
//!
//! And, in the same script: `revoke_grant` ending only a `Pending` grant
//! (`11-revoke-active`); a tombstone forgotten at its code's expiry, with
//! no skew allowance (`tomb-no-allowance`), or kept at the expiry plus 60 s
//! (`tomb-boundary`).
//!
//! The test runs one store through two handles (`Arc` clones) where it
//! says "across instances", which for the memory store is the same object.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    ClientId, CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, GrantStore, IssuerId,
    MemoryGrantStore, SubjectId, TokenDigest, DEFAULT_CODE_CAP, DEFAULT_PRINCIPAL_CODE_CAP,
    DEFAULT_PRINCIPAL_TOTAL_CODE_CAP,
};
use proptest::prelude::*;

use common::authorize::sha256;

const UPSTREAM: &str = "https://idp.test";

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn at(secs: u64) -> SystemTime {
    t0() + Duration::from_secs(secs)
}

fn digest(name: &str) -> TokenDigest {
    TokenDigest::from_bytes(sha256(name))
}

/// A code of `subject` for `client`, named `name`, dead at `expires_at`.
fn code(name: &str, subject: &str, client: &str, expires_at: SystemTime) -> CodeRecord {
    CodeRecord {
        digest: digest(name),
        client_id: ClientId::new(client),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(UPSTREAM),
        scope: vec!["notes:read".into()],
        resource: "https://app.test/mcp".into(),
        expires_at,
        refresh_token: false,
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

// ----- take_code, activate_grant, revoke_grant (invariant 11, store half) -----

#[tokio::test]
async fn a_code_is_taken_once_and_its_tombstone_names_the_first_grant() {
    let store = MemoryGrantStore::default();
    let c = code("code-1", "alice", "web", at(60));
    assert_eq!(
        store.put_code(c.clone(), at(0)).await.unwrap(),
        CodePut::Stored
    );
    let (g1, g2) = (GrantId::new("g1"), GrantId::new("g2"));
    assert_eq!(
        store.take_code(&c.digest, &g1, at(1)).await.unwrap(),
        CodeTake::Fresh {
            code: c.clone(),
            generation: 0
        }
    );
    assert_eq!(
        store.take_code(&c.digest, &g2, at(2)).await.unwrap(),
        CodeTake::Redeemed { grant: g1.clone() }
    );
    // The tombstone lives until the code's expiry: one second before it,
    // a replay is still told which grant to revoke.
    assert_eq!(
        store.take_code(&c.digest, &g2, at(59)).await.unwrap(),
        CodeTake::Redeemed { grant: g1 }
    );
}

#[tokio::test]
async fn an_unknown_code_is_unknown() {
    let store = MemoryGrantStore::default();
    let c = code("stored", "alice", "web", at(60));
    store.put_code(c, at(0)).await.unwrap();
    assert_eq!(
        store
            .take_code(&digest("never-stored"), &GrantId::new("g"), at(1))
            .await
            .unwrap(),
        CodeTake::Unknown
    );
}

#[tokio::test]
async fn concurrent_takes_of_one_code_give_exactly_one_fresh() {
    let store = Arc::new(MemoryGrantStore::default());
    let c = code("raced", "alice", "web", at(60));
    store.put_code(c.clone(), at(0)).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..16 {
        // Two handles on one store stand for two instances.
        let s = store.clone();
        let d = c.digest;
        tasks.push(tokio::spawn(async move {
            let g = GrantId::new(format!("g{i}"));
            (g.clone(), s.take_code(&d, &g, at(1)).await.unwrap())
        }));
    }
    let mut fresh = Vec::new();
    let mut redeemed = Vec::new();
    for t in tasks {
        match t.await.unwrap() {
            (g, CodeTake::Fresh { .. }) => fresh.push(g),
            (_, CodeTake::Redeemed { grant }) => redeemed.push(grant),
            (_, other) => panic!("a concurrent take answered {other:?}"),
        }
    }
    assert_eq!(fresh.len(), 1, "exactly one take wins");
    assert!(redeemed.iter().all(|g| *g == fresh[0]));
}

#[tokio::test]
async fn a_pending_grant_activates_once_taken() {
    let store = MemoryGrantStore::default();
    let c = code("ok", "alice", "web", at(60));
    store.put_code(c.clone(), at(0)).await.unwrap();
    let g = GrantId::new("g");
    store.take_code(&c.digest, &g, at(1)).await.unwrap();
    assert_eq!(
        store.activate_grant(&g, None, at(3600)).await.unwrap(),
        GrantActivation::Activated
    );
}

#[tokio::test]
async fn a_revoked_pending_grant_never_activates() {
    let store = MemoryGrantStore::default();
    let c = code("revoked", "alice", "web", at(60));
    store.put_code(c.clone(), at(0)).await.unwrap();
    let g = GrantId::new("g");
    store.take_code(&c.digest, &g, at(1)).await.unwrap();
    store.revoke_grant(&g, at(2)).await.unwrap();
    for _ in 0..2 {
        assert_eq!(
            store.activate_grant(&g, None, at(3600)).await.unwrap(),
            GrantActivation::Revoked,
            "revocation is sticky"
        );
    }
}

/// `revoke_grant` ends an `Active` grant too, not only a `Pending` one:
/// the grant's place in the cap is freed. Probing with `activate_grant`
/// cannot show this, since it answers `Revoked` for any grant that is not
/// `Pending`; the cap can.
#[tokio::test]
async fn a_revoked_active_grant_is_no_longer_live() {
    let store = MemoryGrantStore::default().with_caps(100, 1);
    let first = code("active-1", "alice", "web", at(60));
    store.put_code(first.clone(), at(0)).await.unwrap();
    let g = GrantId::new("g-active");
    assert_eq!(
        store.take_code(&first.digest, &g, at(1)).await.unwrap(),
        CodeTake::Fresh {
            code: first.clone(),
            generation: 0
        }
    );
    assert_eq!(
        store.activate_grant(&g, None, at(3600)).await.unwrap(),
        GrantActivation::Activated
    );
    // Control: while it is active, it holds alice's one place.
    let held = code("active-2", "alice", "web", at(60));
    store.put_code(held.clone(), at(2)).await.unwrap();
    assert_eq!(
        store
            .take_code(&held.digest, &GrantId::new("g-held"), at(3))
            .await
            .unwrap(),
        CodeTake::AtCapacity
    );
    store.revoke_grant(&g, at(3)).await.unwrap();
    let freed = code("active-3", "alice", "web", at(60));
    store.put_code(freed.clone(), at(4)).await.unwrap();
    assert_eq!(
        store
            .take_code(&freed.digest, &GrantId::new("g-freed"), at(5))
            .await
            .unwrap(),
        CodeTake::Fresh {
            code: freed.clone(),
            generation: 0
        },
        "a revoked active grant frees its place"
    );
}

/// An `Active` grant stops counting toward the cap of live grants at the
/// `live_until` its activation stored (D47): with a cap of one, it holds
/// alice's place until that instant, and not at it. Before D47 an active
/// grant counted until it was revoked, so the cap was a lifetime quota.
#[tokio::test]
async fn an_active_grant_stops_counting_toward_the_cap_at_its_live_until() {
    let store = MemoryGrantStore::default().with_caps(100, 1);
    let first = code("until-1", "alice", "web", at(120));
    store.put_code(first.clone(), at(0)).await.unwrap();
    let g = GrantId::new("g-until");
    assert_eq!(
        store.take_code(&first.digest, &g, at(1)).await.unwrap(),
        CodeTake::Fresh {
            code: first,
            generation: 0
        }
    );
    assert_eq!(
        store.activate_grant(&g, None, at(400)).await.unwrap(),
        GrantActivation::Activated
    );
    let held = code("until-2", "alice", "web", at(1000));
    store.put_code(held.clone(), at(2)).await.unwrap();
    assert_eq!(
        store
            .take_code(&held.digest, &GrantId::new("g-held"), at(399))
            .await
            .unwrap(),
        CodeTake::AtCapacity,
        "control: live until its live_until"
    );
    let freed = code("until-3", "alice", "web", at(1000));
    store.put_code(freed.clone(), at(3)).await.unwrap();
    assert_eq!(
        store
            .take_code(&freed.digest, &GrantId::new("g-freed"), at(400))
            .await
            .unwrap(),
        CodeTake::Fresh {
            code: freed,
            generation: 0
        },
        "dead at its live_until"
    );
}

/// A `Pending` grant, never activated, stops counting toward the cap at
/// its code's expiry plus the skew allowance, 60 s (D47): the backstop for
/// a redemption that ended between the take and the activation without
/// revoking it (D48).
#[tokio::test]
async fn a_pending_grant_stops_counting_toward_the_cap_at_its_codes_expiry_plus_60_s() {
    let store = MemoryGrantStore::default().with_caps(100, 1);
    let first = code("pending-1", "alice", "web", at(120));
    store.put_code(first.clone(), at(0)).await.unwrap();
    assert_eq!(
        store
            .take_code(&first.digest, &GrantId::new("g-pending"), at(1))
            .await
            .unwrap(),
        CodeTake::Fresh {
            code: first,
            generation: 0
        }
    );
    let held = code("pending-2", "alice", "web", at(1000));
    store.put_code(held.clone(), at(2)).await.unwrap();
    assert_eq!(
        store
            .take_code(&held.digest, &GrantId::new("g-held"), at(179))
            .await
            .unwrap(),
        CodeTake::AtCapacity,
        "control: live until 60 s past its code's expiry"
    );
    let freed = code("pending-3", "alice", "web", at(1000));
    store.put_code(freed.clone(), at(3)).await.unwrap();
    assert_eq!(
        store
            .take_code(&freed.digest, &GrantId::new("g-freed"), at(180))
            .await
            .unwrap(),
        CodeTake::Fresh {
            code: freed,
            generation: 0
        },
        "dead at its code's expiry plus 60 s"
    );
}

/// A tombstone outlives its code's expiry by the skew allowance (60 s,
/// `ASSERTION_KEPT_AFTER_EXP`), as a used assertion does: a replay from an
/// instance whose clock is up to 60 s ahead is still told which grant to
/// revoke. The memory store then forgets it, at that instant.
#[tokio::test]
async fn a_tombstone_is_kept_until_its_codes_expiry_plus_60_s() {
    let store = MemoryGrantStore::default();
    let c = code("late", "alice", "web", at(60));
    store.put_code(c.clone(), at(0)).await.unwrap();
    let first = GrantId::new("g-first");
    store.take_code(&c.digest, &first, at(1)).await.unwrap();
    assert_eq!(
        store
            .take_code(&c.digest, &GrantId::new("g-late"), at(119))
            .await
            .unwrap(),
        CodeTake::Redeemed { grant: first },
        "59 s past the expiry, the tombstone still names the grant"
    );
    assert_eq!(
        store
            .take_code(&c.digest, &GrantId::new("g-later"), at(120))
            .await
            .unwrap(),
        CodeTake::Unknown,
        "forgotten at the expiry plus 60 s"
    );
}

// ----- Admission caps (invariant 30) -----

/// One person cannot fill a client's code cap for everyone: with the
/// defaults, her own cap of live codes, 20 (a code lives 120 s, so twenty
/// consents in two minutes), is reached far below the client's, and another
/// person of the same client is still given a code.
#[tokio::test]
async fn one_person_cannot_fill_a_clients_code_cap() {
    let store = MemoryGrantStore::default();
    let mut stored = 0;
    for i in 0..=DEFAULT_CODE_CAP {
        let c = code(&format!("alice-{i}"), "alice", "web", at(60));
        match store.put_code(c, at(0)).await.unwrap() {
            CodePut::Stored => stored += 1,
            CodePut::AtCapacity => break,
        }
    }
    assert_eq!(stored, 20, "alice's own cap");
    assert_eq!(DEFAULT_PRINCIPAL_CODE_CAP, 20);
    let bob = code("bob-0", "bob", "web", at(60));
    assert_eq!(
        store.put_code(bob, at(0)).await.unwrap(),
        CodePut::Stored,
        "bob, of the same client"
    );
    // Control: the client's cap still holds across people.
    let store = MemoryGrantStore::default();
    let mut stored = 0;
    for i in 0..=DEFAULT_CODE_CAP {
        let c = code(&format!("c-{i}"), &format!("person-{i}"), "web", at(60));
        if store.put_code(c, at(0)).await.unwrap() == CodePut::Stored {
            stored += 1;
        }
    }
    assert_eq!(stored, DEFAULT_CODE_CAP, "the client's cap");
}

/// A person's cap of live codes is counted at each client apart (D54):
/// twenty unredeemed codes at one client, her cap there, do not refuse a
/// code at another, and the twenty-first at the first client is still
/// refused.
#[tokio::test]
async fn a_persons_code_cap_at_one_client_does_not_refuse_a_code_at_another() {
    let store = MemoryGrantStore::default();
    for i in 0..DEFAULT_PRINCIPAL_CODE_CAP {
        let c = code(&format!("x-{i}"), "alice", "web", at(120));
        assert_eq!(store.put_code(c, at(0)).await.unwrap(), CodePut::Stored);
    }
    let over = code("x-over", "alice", "web", at(120));
    assert_eq!(
        store.put_code(over, at(0)).await.unwrap(),
        CodePut::AtCapacity,
        "control: her cap at web is reached"
    );
    let other = code("y-0", "alice", "desktop", at(120));
    assert_eq!(
        store.put_code(other, at(0)).await.unwrap(),
        CodePut::Stored,
        "her codes at web do not count at desktop"
    );
}

/// A code of `subject` at `issuer` for `client`, named `name`.
fn code_of(name: &str, issuer: &str, subject: &str, client: &str) -> CodeRecord {
    CodeRecord {
        issuer: IssuerId::new(issuer),
        ..code(name, subject, client, at(120))
    }
}

/// A principal's live codes are capped across all clients (D57,
/// invariant 43), at the default of 100: one code at each of 100 clients,
/// as one person could hold with client ids minted for free, is stored
/// (99 is under the cap, the 100th reaches it), and the 101st, at a client
/// she holds no code at, is refused, through a second handle on the store
/// (another instance). Neither another person nor the same subject at
/// another issuer is refused, and once her codes expire she is given one
/// again.
#[tokio::test]
async fn a_principals_codes_across_all_clients_are_capped() {
    let store = Arc::new(MemoryGrantStore::default());
    let other = store.clone();
    assert_eq!(DEFAULT_PRINCIPAL_TOTAL_CODE_CAP, 100);
    for i in 0..DEFAULT_PRINCIPAL_TOTAL_CODE_CAP {
        let c = code_of(
            &format!("a-{i}"),
            UPSTREAM,
            "alice",
            &format!("https://c{i}.example/app"),
        );
        assert_eq!(
            store.put_code(c, at(0)).await.unwrap(),
            CodePut::Stored,
            "code {} of the cap",
            i + 1
        );
    }
    let over = code_of("a-over", UPSTREAM, "alice", "https://fresh.example/app");
    assert_eq!(
        other.put_code(over, at(1)).await.unwrap(),
        CodePut::AtCapacity,
        "one more, at a new client, from another instance"
    );
    let bob = code_of("b-0", UPSTREAM, "bob", "https://fresh.example/app");
    assert_eq!(
        other.put_code(bob, at(1)).await.unwrap(),
        CodePut::Stored,
        "another person does not share her cap"
    );
    let elsewhere = code_of(
        "a-elsewhere",
        "https://other-idp.test",
        "alice",
        "https://fresh.example/app",
    );
    assert_eq!(
        other.put_code(elsewhere, at(1)).await.unwrap(),
        CodePut::Stored,
        "the same subject at another issuer is another principal"
    );
    let later = code_of("a-later", UPSTREAM, "alice", "https://fresh.example/app");
    assert_eq!(
        store.put_code(later, at(120)).await.unwrap(),
        CodePut::Stored,
        "her codes are dead at their expiry, and count no longer"
    );
}

/// The cap across clients counts pre-registered clients' codes as well as
/// any other's (D57): with a cap of 3 across clients and 20 at one client,
/// three codes at `web` leave her none at `desktop`.
#[tokio::test]
async fn the_cap_across_clients_counts_every_clients_codes() {
    let store = MemoryGrantStore::default().with_principal_total_code_cap(3);
    for i in 0..3 {
        let c = code(&format!("w-{i}"), "alice", "web", at(120));
        assert_eq!(store.put_code(c, at(0)).await.unwrap(), CodePut::Stored);
    }
    let d = code("d-0", "alice", "desktop", at(120));
    assert_eq!(store.put_code(d, at(0)).await.unwrap(), CodePut::AtCapacity);
}

/// The cap the models use, for codes per principal and for grants.
const CAP: usize = 2;
/// The models' cap of codes per client, apart from the principal's, so a
/// check against the wrong one is seen.
const CLIENT_CODE_CAP: usize = 3;
/// The models' cap of codes per principal across all clients (D57): above
/// `CAP`, below `CAP` at each of the three clients, so it binds apart from
/// both.
const TOTAL_CODE_CAP: usize = 4;
const SUBJECTS: [&str; 3] = ["alice", "bob", "carol"];
const CLIENTS: [&str; 3] = ["web", "desktop", "cli"];

#[derive(Debug, Clone)]
enum CodeOp {
    Put { subject: usize, client: usize },
    Advance(u64),
}

fn code_op() -> impl Strategy<Value = CodeOp> {
    prop_oneof![
        4 => (0..3usize, 0..3usize).prop_map(|(subject, client)| CodeOp::Put { subject, client }),
        1 => (0..90u64).prop_map(CodeOp::Advance),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// A code is stored exactly when, at that instant, its principal holds
    /// fewer than the cap per principal of live codes at its client (D54)
    /// and fewer than its cap across all clients (D57), and its client
    /// fewer than the cap per client; a code is
    /// live until its `expires_at`, dead at it (the design's rule for code
    /// expiry, applied to the count; "Admission limits").
    #[test]
    fn live_codes_never_exceed_the_cap_per_principal_or_client(
        ops in proptest::collection::vec(code_op(), 1..40)
    ) {
        rt().block_on(async {
            let store = MemoryGrantStore::default()
                .with_caps(CLIENT_CODE_CAP, 100)
                .with_principal_code_cap(CAP)
                .with_principal_total_code_cap(TOTAL_CODE_CAP);
            let mut now = 0u64;
            // (subject, client, expires) of each stored code.
            let mut live: Vec<(usize, usize, u64)> = Vec::new();
            for (i, op) in ops.iter().enumerate() {
                match *op {
                    CodeOp::Advance(s) => now += s,
                    CodeOp::Put { subject, client } => {
                        live.retain(|&(_, _, exp)| now < exp);
                        // D54: a person's codes are counted at each client
                        // apart.
                        let by_subject = live
                            .iter()
                            .filter(|c| c.0 == subject && c.1 == client)
                            .count();
                        let everywhere = live.iter().filter(|c| c.0 == subject).count();
                        let by_client = live.iter().filter(|c| c.1 == client).count();
                        let fits = by_subject < CAP
                            && everywhere < TOTAL_CODE_CAP
                            && by_client < CLIENT_CODE_CAP;
                        let c = code(
                            &format!("c{i}"),
                            SUBJECTS[subject],
                            CLIENTS[client],
                            at(now + 60),
                        );
                        let got = store.put_code(c, at(now)).await.unwrap();
                        let want = if fits { CodePut::Stored } else { CodePut::AtCapacity };
                        prop_assert_eq!(got, want, "step {} {:?}", i, op);
                        if fits {
                            live.push((subject, client, now + 60));
                        }
                    }
                }
            }
            Ok(())
        })?;
    }
}

#[derive(Debug, Clone)]
enum GrantOp {
    /// A code is stored and taken, reserving a grant.
    Mint { subject: usize, client: usize },
    /// The `n`-th grant reserved so far is revoked.
    Revoke(usize),
}

fn grant_op() -> impl Strategy<Value = GrantOp> {
    prop_oneof![
        3 => (0..3usize, 0..3usize).prop_map(|(subject, client)| GrantOp::Mint { subject, client }),
        1 => (0..20usize).prop_map(GrantOp::Revoke),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// `take_code` reserves a grant exactly when the code's principal and
    /// client each hold fewer than the cap of live grants; otherwise it is
    /// `AtCapacity`, the code is spent, and a second take is not `Fresh`
    /// (ADR-0012, "Admission limits"). A revoked grant is not live.
    ///
    /// A `Pending` grant (reserved, never activated) is live for the cap
    /// (D38): it is a grant record the principal holds.
    #[test]
    fn live_grants_never_exceed_the_cap_and_a_revoked_one_frees_a_place(
        ops in proptest::collection::vec(grant_op(), 1..30)
    ) {
        rt().block_on(async {
            let store = MemoryGrantStore::default().with_caps(100, CAP);
            // (grant, subject, client, revoked) of each reserved grant.
            let mut grants: Vec<(GrantId, usize, usize, bool)> = Vec::new();
            for (i, op) in ops.iter().enumerate() {
                match *op {
                    GrantOp::Revoke(n) => {
                        if let Some(g) = grants.get_mut(n) {
                            store.revoke_grant(&g.0, at(1)).await.unwrap();
                            g.3 = true;
                        }
                    }
                    GrantOp::Mint { subject, client } => {
                        let by_subject = grants.iter().filter(|g| !g.3 && g.1 == subject).count();
                        let by_client = grants.iter().filter(|g| !g.3 && g.2 == client).count();
                        let fits = by_subject < CAP && by_client < CAP;
                        let c = code(&format!("c{i}"), SUBJECTS[subject], CLIENTS[client], at(60));
                        prop_assert_eq!(store.put_code(c.clone(), at(0)).await.unwrap(), CodePut::Stored);
                        let g = GrantId::new(format!("g{i}"));
                        let got = store.take_code(&c.digest, &g, at(1)).await.unwrap();
                        if fits {
                            prop_assert_eq!(got, CodeTake::Fresh {
            code: c,
            generation: 0
        }, "step {} {:?}", i, op);
                            grants.push((g, subject, client, false));
                        } else {
                            prop_assert_eq!(got, CodeTake::AtCapacity, "step {} {:?}", i, op);
                            let again = store
                                .take_code(&c.digest, &GrantId::new(format!("again{i}")), at(1))
                                .await
                                .unwrap();
                            prop_assert!(
                                !matches!(again, CodeTake::Fresh { .. }),
                                "a code refused at capacity is spent"
                            );
                        }
                    }
                }
            }
            Ok(())
        })?;
    }
}

// ----- Remembered consent (D13) -----

#[tokio::test]
async fn a_remembered_consent_is_keyed_by_principal_client_and_resource() {
    let store = MemoryGrantStore::default();
    let (idp, other_idp) = (IssuerId::new(UPSTREAM), IssuerId::new("https://other.test"));
    let (alice, bob) = (SubjectId::new("alice"), SubjectId::new("bob"));
    let (web, desktop) = (ClientId::new("web"), ClientId::new("desktop"));
    let (mcp, files) = ("https://app.test/mcp", "https://app.test/files");
    let scope = vec!["notes:read".to_string(), "calendar:read".to_string()];
    assert_eq!(store.consent(&idp, &alice, &web, mcp).await.unwrap(), None);
    store
        .put_consent(&idp, &alice, &web, mcp, &scope)
        .await
        .unwrap();
    let got: Option<BTreeSet<String>> = store
        .consent(&idp, &alice, &web, mcp)
        .await
        .unwrap()
        .map(|v| v.into_iter().collect());
    assert_eq!(got, Some(scope.iter().cloned().collect()));
    for (i, s, c, r) in [
        (&idp, &bob, &web, mcp),
        (&other_idp, &alice, &web, mcp),
        (&idp, &alice, &desktop, mcp),
        (&idp, &alice, &web, files),
    ] {
        assert_eq!(
            store.consent(i, s, c, r).await.unwrap(),
            None,
            "a consent is not shared across {:?} {:?} {:?} {r}",
            i,
            s,
            c
        );
    }
    store.revoke_consent(&idp, &alice, &web, mcp).await.unwrap();
    assert_eq!(store.consent(&idp, &alice, &web, mcp).await.unwrap(), None);
}
