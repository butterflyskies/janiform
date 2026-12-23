//! The `SessionStore` contract a host runs against its own store (ADR-0003,
//! "Storage contracts run against every backend"; ADR-0021 D90, D92).
//! Janiform's own tests run it against [`super::MemorySessionStore`] and,
//! behind their features, the SQLite and Postgres session stores; a host
//! with another backend calls [`session_store_contract`] from a test of its
//! own.
//!
//! The cases: a digest never saved loads nothing; a saved record is loaded
//! exactly through the other handle, its instants to the nanosecond, ids
//! holding a NUL and non-ASCII text included, with and without an
//! `auth_time` (invariant 55's round trip); a second save under one digest
//! replaces the first; no save forgets a session until 60 s past its
//! expiry, or one renewed since (janiform#123); a revoked session loads
//! nothing through either handle, revoking one not stored succeeds, and a
//! revocation touches no other session (invariant 8); sessions saved at once through both
//! handles are each kept, apart; a lookup by person (`sessions_of`,
//! ADR-0021 D90, card P2) answers exactly that person's digests, by issuer
//! and subject together, ids holding a NUL included, each digest it
//! answers revokes its session, a revoked session is not answered, and a
//! record saved again as another person's is answered for the new person
//! alone; and, for a store that can be opened again, a session, a
//! revocation and the lookup all survive a restart (invariant 52).
//!
//! From janiform#128 (ADR-0023 D105, "What proves it"), the whole-store
//! [`SessionStore::export`] and [`SessionStore::import`], each case given
//! a second fresh store as the target: an export holds every session live
//! at its `now`, exactly, sorted by digest and the same twice, and
//! imported into an empty store it answers every load and lookup as the
//! source does (`session_export_imported_answers_as_the_source`); an
//! import into a store holding a live session is `NotEmpty` and changes
//! nothing, while one holding only expired sessions is empty
//! (`session_import_into_a_store_holding_anything_is_not_empty`); an import
//! holding two records under one digest fails and leaves the store empty,
//! and the sessions then go in whole
//! (`session_import_failing_part_way_leaves_the_store_empty`; invariant
//! 53); and an export at a `now` past a session's expiry does not hold it
//! (`session_export_holds_no_expired_session`).
//!
//! Mutants these cases are to fail under (ADR-0003), not yet confirmed by
//! a run of `scripts/mutants-contract.sh`, which does not name them, each
//! failing at least the cases named:
//! - `revoke` as a no-op: `session_revoked_is_gone`, and `session_restart`
//!   for a store that runs it (`RevokeDoesNothing` in
//!   `tests/session_store_contract.rs` fails the first and no other);
//! - `save` keeping the first record under a digest:
//!   `session_save_replaces`;
//! - `save` forgetting a session at its expiry, with no allowance for a
//!   clock behind: `session_in_force_is_not_forgotten` (`ForgetsAtExpiry`
//!   in `tests/session_store_contract.rs` fails it and no other);
//! - a store keyed by subject, not digest: `sessions_are_kept_apart`;
//! - a store that keeps instants to the second:
//!   `session_saved_is_loaded_exactly`;
//! - `sessions_of` matching the subject alone, or the issuer and subject
//!   joined with no length between them:
//!   `sessions_of_a_person_are_found` (`LookupIgnoresIssuer` in
//!   `tests/session_store_contract.rs` fails it and no other);
//! - `sessions_of` answering a revoked session:
//!   `sessions_of_a_person_end_when_revoked`;
//! - a save under a stored digest that keeps the old person for the
//!   lookup: `sessions_of_follow_a_replaced_record`.
//!
//! Names and shape are provisional.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{SessionDigest, SessionRecord, SessionStore, StoreError};
use crate::grants::contract::{
    join_all, ContractFailure, ContractRun, ContractStores, Reopen, Restart, RESTART_UNSAID,
};
use crate::principal::{IssuerId, SessionId, SubjectId};
use crate::{BoxFut, StoreImport};

/// The restart case's stable name.
const RESTART: &str = "session_restart";

/// Runs every case of the `SessionStore` contract against a host's store
/// (ADR-0003). The cases: a digest never saved loads nothing; a saved
/// record is loaded exactly through the other handle (invariant 55); a
/// second save under one digest replaces the first; no save forgets a
/// session until [`crate::SESSION_KEPT_AFTER_EXPIRY`] past its expiry; a
/// revoked session loads nothing and a revocation touches no other
/// (invariant 8);
/// sessions saved at once are each kept, apart; `sessions_of` answers
/// exactly a person's digests, each of which revokes its session, and
/// follows a record saved again as another person's (ADR-0021 D90); and a
/// session, a revocation and the lookup survive a restart (52). As for
/// [`crate::grant_store_contract`], the races overlap only at await
/// points, and invariants 53, 54 and 56 are the adapter's own, for its own
/// tests.
///
/// `open` makes a fresh store, holding no session, and answers two handles
/// onto it ([`ContractStores`]); each case awaits it once and needs a store
/// of its own. An `open` that fails fails that case with its error,
/// displayed. The restart case, `session_restart`, runs for a store opened
/// with [`ContractStores::with_reopen`], is named in
/// [`ContractRun::not_run`] for one opened
/// [`ContractStores::without_restart`], and fails one that says neither.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn session_store_contract<F, Fut, E>(open: F) -> Result<ContractRun, Vec<ContractFailure>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<ContractStores<dyn SessionStore>, E>>,
    E: std::fmt::Display,
{
    let mut failures = Vec::new();
    let mut run_ = ContractRun::default();
    for (case, run) in cases() {
        let stores = match open().await {
            Ok(stores) => stores.handles,
            Err(e) => {
                failures.push(ContractFailure {
                    case,
                    detail: format!("open failed: {e}"),
                });
                continue;
            }
        };
        if let Err(detail) = run(stores).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    for (case, run) in pair_cases() {
        let (source, target) = match (open().await, open().await) {
            (Ok(source), Ok(target)) => (source.handles, target.handles),
            (Err(e), _) | (_, Err(e)) => {
                failures.push(ContractFailure {
                    case,
                    detail: format!("open failed: {e}"),
                });
                continue;
            }
        };
        if let Err(detail) = run(source, target).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    match open().await {
        Err(e) => failures.push(ContractFailure {
            case: RESTART,
            detail: format!("open failed: {e}"),
        }),
        Ok(stores) => match stores.restart {
            Restart::Reopen(reopen) => {
                if let Err(detail) = restart(stores.handles, reopen).await {
                    failures.push(ContractFailure {
                        case: RESTART,
                        detail,
                    });
                }
            }
            Restart::Without => run_.not_run.push(RESTART),
            Restart::Unsaid => failures.push(ContractFailure {
                case: RESTART,
                detail: RESTART_UNSAID.into(),
            }),
        },
    }
    if failures.is_empty() {
        Ok(run_)
    } else {
        Err(failures)
    }
}

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// One case: it is given two handles onto a fresh store.
type Case = fn([Arc<dyn SessionStore>; 2]) -> BoxFut<'static, Outcome>;

fn cases() -> Vec<(&'static str, Case)> {
    vec![
        ("session_unknown_is_none", |s| {
            Box::pin(session_unknown_is_none(s))
        }),
        ("session_saved_is_loaded_exactly", |s| {
            Box::pin(session_saved_is_loaded_exactly(s))
        }),
        ("session_save_replaces", |s| {
            Box::pin(session_save_replaces(s))
        }),
        ("session_in_force_is_not_forgotten", |s| {
            Box::pin(session_in_force_is_not_forgotten(s))
        }),
        ("session_revoked_is_gone", |s| {
            Box::pin(session_revoked_is_gone(s))
        }),
        ("sessions_are_kept_apart", |s| {
            Box::pin(sessions_are_kept_apart(s))
        }),
        ("sessions_of_a_person_are_found", |s| {
            Box::pin(sessions_of_a_person_are_found(s))
        }),
        ("sessions_of_a_person_end_when_revoked", |s| {
            Box::pin(sessions_of_a_person_end_when_revoked(s))
        }),
        ("sessions_of_follow_a_replaced_record", |s| {
            Box::pin(sessions_of_follow_a_replaced_record(s))
        }),
    ]
}

/// One case given two fresh stores, each as two handles: the source, and
/// the target an export of it is imported into.
type PairCase =
    fn([Arc<dyn SessionStore>; 2], [Arc<dyn SessionStore>; 2]) -> BoxFut<'static, Outcome>;

fn pair_cases() -> Vec<(&'static str, PairCase)> {
    vec![
        ("session_export_imported_answers_as_the_source", |s, t| {
            Box::pin(session_export_imported_answers_as_the_source(s, t))
        }),
        (
            "session_import_into_a_store_holding_anything_is_not_empty",
            |s, t| {
                Box::pin(session_import_into_a_store_holding_anything_is_not_empty(
                    s, t,
                ))
            },
        ),
        (
            "session_import_failing_part_way_leaves_the_store_empty",
            |s, t| Box::pin(session_import_failing_part_way_leaves_the_store_empty(s, t)),
        ),
        ("session_export_holds_no_expired_session", |s, t| {
            Box::pin(session_export_holds_no_expired_session(s, t))
        }),
    ]
}

/// Fails the case with the message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(format!($($arg)*));
        }
    };
}

fn ok<T>(what: &str, got: Result<T, StoreError>) -> Result<T, String> {
    got.map_err(|e| format!("{what}: the store failed: {e}"))
}

async fn load(
    store: &dyn SessionStore,
    digest: SessionDigest,
) -> Result<Option<SessionRecord>, String> {
    ok("load", store.load(digest).await)
}

/// Saves `rec` at an instant before any session here expires.
async fn save(store: &dyn SessionStore, rec: SessionRecord) -> Outcome {
    save_at(store, rec, at(0, 0)).await
}

async fn save_at(store: &dyn SessionStore, rec: SessionRecord, now: SystemTime) -> Outcome {
    ok("save", store.save(rec, now).await)
}

async fn revoke(store: &dyn SessionStore, digest: SessionDigest) -> Outcome {
    ok("revoke", store.revoke(digest).await)
}

/// The digests `sessions_of` answers for the person `issuer` and
/// `subject`, as a set; a digest answered twice fails the case.
async fn sessions_of(
    store: &dyn SessionStore,
    issuer: &str,
    subject: &str,
) -> Result<HashSet<SessionDigest>, String> {
    let (issuer, subject) = (IssuerId::new(issuer), SubjectId::new(subject));
    let got = ok("sessions_of", store.sessions_of(&issuer, &subject).await)?;
    let set: HashSet<SessionDigest> = got.iter().copied().collect();
    ensure!(
        set.len() == got.len(),
        "sessions_of answered a digest more than once: {got:?}"
    );
    Ok(set)
}

/// The digests of the session ids `names`, as a set.
fn digests(names: &[&str]) -> HashSet<SessionDigest> {
    names.iter().map(|n| digest(n)).collect()
}

/// An instant with nanoseconds, `secs` past 2033-05-18.
fn at(secs: u64, nanos: u32) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(2_000_000_000 + secs, nanos)
}

/// The digest of the session id `name`.
fn digest(name: &str) -> SessionDigest {
    SessionDigest::of(&SessionId::new(name))
}

/// A session `name` of `subject`, at the provider `issuer`: every instant
/// has nanoseconds, so a store that keeps less than a `SystemTime` holds
/// answers another record.
fn record(name: &str, issuer: &str, subject: &str, auth_time: Option<SystemTime>) -> SessionRecord {
    SessionRecord {
        digest: digest(name),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(issuer),
        expires_at: at(3_600, 123_456_789),
        auth_time,
    }
}

/// A digest never saved loads nothing, through either handle; so does one
/// beside a saved session.
async fn session_unknown_is_none([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = load(&**s, digest("never-saved")).await?;
        ensure!(
            got.is_none(),
            "a digest never saved, through the {h} handle: {got:?}"
        );
    }
    save(&*a, record("saved", "https://idp.test", "alice", None)).await?;
    let got = load(&*b, digest("never-saved")).await?;
    ensure!(
        got.is_none(),
        "a digest never saved, beside a saved session: {got:?}"
    );
    Ok(())
}

/// A saved record is loaded exactly through the other handle: its digest,
/// subject, issuer, expiry and `auth_time` to the nanosecond, with ids
/// that hold a NUL and non-ASCII text, and with no `auth_time` (invariant
/// 55).
async fn session_saved_is_loaded_exactly([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let records = [
        record(
            "plain",
            "https://idp.test",
            "alice",
            Some(at(0, 999_999_999)),
        ),
        record("no-auth-time", "https://idp.test", "bob", None),
        record(
            "odd-ids",
            "https://idp.test/ノート\0x",
            "ålice\0☃",
            Some(at(1, 1)),
        ),
    ];
    for rec in &records {
        save(&*a, rec.clone()).await?;
    }
    for rec in &records {
        let got = load(&*b, rec.digest).await?;
        ensure!(
            got.as_ref() == Some(rec),
            "the session saved, loaded through the other handle: {got:?}, not {rec:?}"
        );
    }
    Ok(())
}

/// A second save under one digest replaces the first: the later record is
/// loaded, through either handle.
async fn session_save_replaces([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    save(&*a, record("s", "https://idp.test", "alice", None)).await?;
    let mut later = record("s", "https://other.test", "carol", Some(at(5, 6)));
    later.expires_at = at(7_200, 42);
    save(&*b, later.clone()).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = load(&**s, later.digest).await?;
        ensure!(
            got.as_ref() == Some(&later),
            "after a second save under one digest, through the {h} handle: {got:?}, not \
             {later:?}"
        );
    }
    Ok(())
}

/// No save forgets a session until [`crate::SESSION_KEPT_AFTER_EXPIRY`]
/// past its expiry, since an instance whose clock is that far behind the
/// saving one's still has it in force: one is loaded exactly, through
/// either handle, and found by person, after saves through both a
/// nanosecond before then. Nor does one forget a session by an expiry a
/// later save under its digest replaced (janiform#123). That a store
/// forgets anything is not asked: it may.
async fn session_in_force_is_not_forgotten([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let idp = "https://idp.test";
    let held = record("held", idp, "alice", Some(at(5, 6)));
    save(&*a, held.clone()).await?;
    save(&*b, record("renewed", idp, "bob", None)).await?;
    let mut renewed = record("renewed", idp, "bob", None);
    renewed.expires_at = at(90_000, 42);
    save(&*a, renewed.clone()).await?;
    let last = held.expires_at + crate::SESSION_KEPT_AFTER_EXPIRY - Duration::from_nanos(1);
    for (i, s) in [&a, &b].into_iter().enumerate() {
        let mut other = record(&format!("other-{i}"), idp, "carol", None);
        other.expires_at = at(90_000, 0);
        save_at(&**s, other, last).await?;
    }
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = load(&**s, held.digest).await?;
        ensure!(
            got.as_ref() == Some(&held),
            "a session a clock 60 s behind still has in force, after two later saves, through \
             the {h} handle: {got:?}, not {held:?}"
        );
        let got = sessions_of(&**s, idp, "alice").await?;
        ensure!(
            got == digests(&["held"]),
            "the sessions of a person with one a clock 60 s behind still has in force, through \
             the {h} handle: {got:?}"
        );
    }
    let mut other = record("other-2", idp, "carol", None);
    other.expires_at = at(90_000, 0);
    save_at(&*b, other, at(80_000, 0)).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = load(&**s, renewed.digest).await?;
        ensure!(
            got.as_ref() == Some(&renewed),
            "a session saved again with a later expiry, after a save past its first one, \
             through the {h} handle: {got:?}, not {renewed:?}"
        );
    }
    Ok(())
}

/// What the shipped stores do beside the contract, which only lets a store
/// forget (janiform#123): each save forgets up to
/// [`super::FORGOTTEN_PER_SAVE`] sessions at least
/// [`crate::SESSION_KEPT_AFTER_EXPIRY`] past their expiry, the oldest
/// first, through either handle, and nothing else. Two and a half times
/// that many drain in three saves; a session expiring exactly then goes,
/// and one a nanosecond later stays. Each shipped store's tests run it on
/// a fresh store.
#[cfg(test)]
pub(crate) async fn a_save_forgets_the_oldest_expired(
    [a, b]: [Arc<dyn SessionStore>; 2],
) -> Outcome {
    let idp = "https://idp.test";
    let expiring = |name: &str, expires_at| {
        let mut rec = record(name, idp, "alice", None);
        rec.expires_at = expires_at;
        rec
    };
    let now = at(10_000, 0);
    let edge = now - crate::SESSION_KEPT_AFTER_EXPIRY;
    // Saved newest first, so the order they go in is their expiry's.
    let old = super::FORGOTTEN_PER_SAVE * 5 / 2;
    let name = |i: usize| format!("old-{i}");
    for i in (0..old - 1).rev() {
        save(&*a, expiring(&name(i), at(i as u64, 7))).await?;
    }
    save(&*a, expiring(&name(old - 1), edge)).await?;
    let kept = expiring("kept", edge + Duration::from_nanos(1));
    let live = expiring("live", at(20_000, 0));
    save(&*b, kept.clone()).await?;
    save(&*b, live.clone()).await?;
    let mut expected: HashSet<SessionDigest> = (0..old).map(|i| digest(&name(i))).collect();
    expected.extend([kept.digest, live.digest]);
    ensure!(
        sessions_of(&*a, idp, "alice").await? == expected,
        "a save before any session may be forgotten forgot one"
    );
    for (n, s) in [&a, &b, &a].into_iter().enumerate() {
        let new = expiring(&format!("new-{n}"), at(20_000, 0));
        save_at(&**s, new.clone(), now).await?;
        expected.insert(new.digest);
        let from = n * super::FORGOTTEN_PER_SAVE;
        for i in from..old.min(from + super::FORGOTTEN_PER_SAVE) {
            expected.remove(&digest(&name(i)));
        }
        let got = sessions_of(&*b, idp, "alice").await?;
        ensure!(
            got == expected,
            "after save {n}: {} sessions held, not {}; {} forgotten that should be held, {} \
             held that should be forgotten",
            got.len(),
            expected.len(),
            expected.difference(&got).count(),
            got.difference(&expected).count()
        );
    }
    for rec in [&kept, &live] {
        let got = load(&*a, rec.digest).await?;
        ensure!(got.as_ref() == Some(rec), "{got:?}, not {rec:?}");
    }
    // One already past the bound is kept by its own save, and goes with
    // the next.
    let late = expiring("late", at(1, 0));
    save_at(&*a, late.clone(), now).await?;
    let got = load(&*b, late.digest).await?;
    ensure!(got.as_ref() == Some(&late), "its own save forgot it");
    save_at(&*b, live, now).await?;
    let got = load(&*a, late.digest).await?;
    ensure!(got.is_none(), "the next save kept it: {got:?}");
    Ok(())
}

/// A revoked session loads nothing through either handle, and a
/// revocation touches no other session; revoking a digest never saved
/// succeeds (invariant 8).
async fn session_revoked_is_gone([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let gone = record("gone", "https://idp.test", "alice", None);
    let kept = record("kept", "https://idp.test", "alice", None);
    save(&*a, gone.clone()).await?;
    save(&*a, kept.clone()).await?;
    revoke(&*b, gone.digest).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = load(&**s, gone.digest).await?;
        ensure!(
            got.is_none(),
            "a revoked session, through the {h} handle: {got:?}"
        );
    }
    let got = load(&*a, kept.digest).await?;
    ensure!(
        got.as_ref() == Some(&kept),
        "another session of the same person, after one was revoked: {got:?}"
    );
    revoke(&*a, digest("never-saved")).await?;
    let got = load(&*b, kept.digest).await?;
    ensure!(
        got.as_ref() == Some(&kept),
        "a session, after a digest never saved was revoked: {got:?}"
    );
    Ok(())
}

/// Sixteen sessions saved at once through both handles, eight of one
/// person, are each kept under their own digest and loaded exactly.
async fn sessions_are_kept_apart([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let records: Vec<SessionRecord> = (0..16u32)
        .map(|i| {
            let subject = if i % 2 == 0 {
                "alice".to_string()
            } else {
                format!("user-{i}")
            };
            let mut rec = record(&format!("s-{i}"), "https://idp.test", &subject, None);
            rec.expires_at = at(1 + u64::from(i), i);
            rec
        })
        .collect();
    let racing: Vec<BoxFut<'static, Result<(), StoreError>>> = records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let rec = rec.clone();
            Box::pin(async move { s.save(rec, at(0, 0)).await }) as BoxFut<'static, _>
        })
        .collect();
    for got in join_all(racing).await {
        ok("save", got)?;
    }
    for rec in &records {
        let got = load(&*a, rec.digest).await?;
        ensure!(
            got.as_ref() == Some(rec),
            "of sixteen sessions saved at once: {got:?}, not {rec:?}"
        );
    }
    Ok(())
}

/// `sessions_of` answers exactly the digests of a person's sessions,
/// through the other handle: every session of `alice` at her issuer, and
/// none of another subject, of `alice` at another issuer, or of a person
/// whose issuer and subject join to the same string; ids that hold a NUL
/// and non-ASCII text are found as given; a person with no session
/// answers none.
async fn sessions_of_a_person_are_found([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let idp = "https://idp.test";
    for rec in [
        record("alice-1", idp, "alice", None),
        record("alice-2", idp, "alice", Some(at(1, 2))),
        record("bob-1", idp, "bob", None),
        record("alice-elsewhere", "https://other.test", "alice", None),
        record("joined", "https://idp.testa", "lice", None),
        record("odd", "https://idp.test/ノート\0x", "ålice\0☃", None),
    ] {
        save(&*a, rec).await?;
    }
    save(&*b, record("alice-3", idp, "alice", None)).await?;
    let want = digests(&["alice-1", "alice-2", "alice-3"]);
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = sessions_of(&**s, idp, "alice").await?;
        ensure!(
            got == want,
            "alice's sessions, through the {h} handle: {got:?}, not {want:?}"
        );
    }
    let got = sessions_of(&*b, "https://other.test", "alice").await?;
    ensure!(
        got == digests(&["alice-elsewhere"]),
        "alice's sessions at another issuer: {got:?}"
    );
    let got = sessions_of(&*b, "https://idp.test/ノート\0x", "ålice\0☃").await?;
    ensure!(
        got == digests(&["odd"]),
        "the sessions of a person whose ids hold a NUL: {got:?}"
    );
    let got = sessions_of(&*b, idp, "nobody").await?;
    ensure!(
        got.is_empty(),
        "the sessions of a person with none: {got:?}"
    );
    Ok(())
}

/// Each digest `sessions_of` answers revokes that session: revoking
/// one leaves it out of the next answer, and revoking every digest
/// answered ends every session of the person, so none loads and the next
/// answer is empty, while another person's session is untouched
/// (invariant 8).
async fn sessions_of_a_person_end_when_revoked([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let idp = "https://idp.test";
    let bob = record("bob-1", idp, "bob", None);
    for rec in [
        record("alice-1", idp, "alice", None),
        record("alice-2", idp, "alice", None),
        record("alice-3", idp, "alice", None),
        bob.clone(),
    ] {
        save(&*a, rec).await?;
    }
    revoke(&*b, digest("alice-1")).await?;
    let got = sessions_of(&*a, idp, "alice").await?;
    ensure!(
        got == digests(&["alice-2", "alice-3"]),
        "alice's sessions after one was revoked: {got:?}"
    );
    for found in got {
        revoke(&*b, found).await?;
    }
    for name in ["alice-1", "alice-2", "alice-3"] {
        let got = load(&*a, digest(name)).await?;
        ensure!(
            got.is_none(),
            "{name}, after every digest answered for alice was revoked: {got:?}"
        );
    }
    let got = sessions_of(&*a, idp, "alice").await?;
    ensure!(
        got.is_empty(),
        "alice's sessions after each was revoked: {got:?}"
    );
    let got = load(&*b, bob.digest).await?;
    ensure!(
        got.as_ref() == Some(&bob),
        "another person's session, after alice's were ended: {got:?}"
    );
    let got = sessions_of(&*b, idp, "bob").await?;
    ensure!(
        got == digests(&["bob-1"]),
        "another person's sessions, after alice's were ended: {got:?}"
    );
    Ok(())
}

/// A session whose record a second save gave another person is that
/// person's: `sessions_of` answers it for the new person, through either
/// handle, and no longer for the old.
async fn sessions_of_follow_a_replaced_record([a, b]: [Arc<dyn SessionStore>; 2]) -> Outcome {
    let idp = "https://idp.test";
    save(&*a, record("s", idp, "alice", None)).await?;
    save(&*a, record("kept", idp, "alice", None)).await?;
    save(&*b, record("s", "https://other.test", "carol", None)).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = sessions_of(&**s, idp, "alice").await?;
        ensure!(
            got == digests(&["kept"]),
            "alice's sessions, after one was saved again as carol's, through the {h} handle: \
             {got:?}"
        );
        let got = sessions_of(&**s, "https://other.test", "carol").await?;
        ensure!(
            got == digests(&["s"]),
            "carol's sessions, after alice's was saved again as hers, through the {h} handle: \
             {got:?}"
        );
    }
    Ok(())
}

/// After every handle is dropped and the store opened again, on new
/// handles, it loads the session it held, exactly, a session revoked
/// before the restart stays revoked, and the person's lookup answers the
/// one held (invariants 8, 52).
async fn restart([a, b]: [Arc<dyn SessionStore>; 2], reopen: Reopen<dyn SessionStore>) -> Outcome {
    let held = record("held", "https://idp.test", "alice", Some(at(2, 3)));
    let gone = record("gone", "https://idp.test", "alice", None);
    save(&*a, held.clone()).await?;
    save(&*b, gone.clone()).await?;
    revoke(&*a, gone.digest).await?;
    // A reopen answers new handles: one that handed back these would pass
    // the checks below without a restart.
    let given = [Arc::downgrade(&a), Arc::downgrade(&b)];
    let dropped = |when: &str| -> Outcome {
        ensure!(
            given.iter().all(|w| w.upgrade().is_none()),
            "a handle the restart case was given and dropped is still held {when}: a reopen \
             answers new handles onto the same data, not the ones it was given"
        );
        Ok(())
    };
    drop((a, b));
    dropped("before reopen")?;
    let [c, d] = reopen().await.map_err(|e| format!("reopen failed: {e}"))?;
    dropped("after reopen")?;
    let got = load(&*c, held.digest).await?;
    ensure!(
        got.as_ref() == Some(&held),
        "the session after the restart: {got:?}, not {held:?}"
    );
    let got = load(&*d, gone.digest).await?;
    ensure!(
        got.is_none(),
        "a session revoked before the restart, after it: {got:?}"
    );
    let got = sessions_of(&*d, "https://idp.test", "alice").await?;
    ensure!(
        got == digests(&["held"]),
        "the person's sessions after the restart: {got:?}, not the one held"
    );
    Ok(())
}

/// A session `name` of `subject` at the contract's provider, expiring at
/// `until` (`secs` and `nanos` as [`at`] takes them), with an
/// `auth_time`.
fn record_until(name: &str, subject: &str, until: (u64, u32)) -> SessionRecord {
    SessionRecord {
        digest: digest(name),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new("https://idp.test"),
        expires_at: at(until.0, until.1),
        auth_time: Some(at(1, 7)),
    }
}

async fn export(store: &dyn SessionStore, now: SystemTime) -> Result<Vec<SessionRecord>, String> {
    ok("export", store.export(now).await)
}

async fn import(
    store: &dyn SessionStore,
    sessions: Vec<SessionRecord>,
    now: SystemTime,
) -> Result<StoreImport, String> {
    ok("import", store.import(sessions, now).await)
}

/// Fails unless `sessions` are sorted by digest bytes, each digest once.
fn sorted(sessions: &[SessionRecord]) -> Outcome {
    ensure!(
        sessions
            .windows(2)
            .all(|w| w[0].digest.as_bytes() < w[1].digest.as_bytes()),
        "an export's sessions are not sorted by digest bytes: {sessions:?}"
    );
    Ok(())
}

/// An export holds every session live at its `now`, exactly, and none
/// expired, sorted by digest and the same through either handle; imported
/// into an empty store it loads and looks up as the source does, and the
/// target's export is the source's (ADR-0023 D100, D105). A revoked
/// session is left to `session_revoked_is_gone`, so a store whose revoke
/// does nothing fails that case alone.
async fn session_export_imported_answers_as_the_source(
    [a, b]: [Arc<dyn SessionStore>; 2],
    [c, d]: [Arc<dyn SessionStore>; 2],
) -> Outcome {
    let live = [
        record("ex-alice-1", "https://idp.test", "alice", Some(at(2, 3))),
        record("ex-bob", "https://idp.test", "bob\0nul", None),
        record("ex-alice-2", "https://idp.test", "alice", None),
    ];
    let expired = record_until("ex-expired", "alice", (10, 0));
    for (i, rec) in live.iter().chain([&expired]).enumerate() {
        let handle = if i % 2 == 0 { &a } else { &b };
        save(&**handle, rec.clone()).await?;
    }
    let now = at(100, 0);
    let source = export(&*a, now).await?;
    let again = export(&*b, now).await?;
    ensure!(
        source == again,
        "two exports of one state at one now differ: {source:?} and {again:?}"
    );
    sorted(&source)?;
    let mut want = live.to_vec();
    super::sort_sessions(&mut want);
    ensure!(
        source == want,
        "the export at a now before every live session's expiry: {source:?}, not {want:?}"
    );
    let got = import(&*c, source.clone(), now).await?;
    ensure!(
        got == StoreImport::Imported,
        "an import into an empty store answered {got:?}"
    );
    let target = export(&*d, now).await?;
    ensure!(
        target == source,
        "the target's export: {target:?}, not the source's {source:?}"
    );
    for rec in &live {
        let got = load(&*d, rec.digest).await?;
        ensure!(
            got.as_ref() == Some(rec),
            "a session after the import: {got:?}, not {rec:?}"
        );
    }
    let got = load(&*c, expired.digest).await?;
    ensure!(
        got.is_none(),
        "an expired session, which no export holds, loaded after the import: {got:?}"
    );
    let got = sessions_of(&*d, "https://idp.test", "alice").await?;
    ensure!(
        got == digests(&["ex-alice-1", "ex-alice-2"]),
        "alice's sessions after the import: {got:?}"
    );
    Ok(())
}

/// An import into a store holding a live session is `NotEmpty` and changes
/// nothing; once that session has expired, at the import's `now`, the
/// store is empty and takes the import.
async fn session_import_into_a_store_holding_anything_is_not_empty(
    [a, _]: [Arc<dyn SessionStore>; 2],
    [c, d]: [Arc<dyn SessionStore>; 2],
) -> Outcome {
    let theirs = record_until("ne-source", "alice", (7_200, 0));
    save(&*a, theirs.clone()).await?;
    let source = export(&*a, at(100, 0)).await?;
    let held = record_until("ne-held", "carol", (3_600, 5));
    save(&*c, held.clone()).await?;
    let got = import(&*c, source.clone(), at(100, 0)).await?;
    ensure!(
        got == StoreImport::NotEmpty,
        "an import into a store holding a live session answered {got:?}"
    );
    let after = export(&*d, at(100, 0)).await?;
    ensure!(
        after == [held.clone()],
        "the export of a store holding a live session, after a refused import: {after:?}"
    );
    let got = load(&*d, theirs.digest).await?;
    ensure!(
        got.is_none(),
        "the source's session, loaded after a refused import: {got:?}"
    );
    // At the held session's expiry it no longer counts.
    let got = import(&*c, source.clone(), at(3_600, 5)).await?;
    ensure!(
        got == StoreImport::Imported,
        "an import into a store holding only an expired session answered {got:?}"
    );
    let after = export(&*d, at(3_600, 5)).await?;
    ensure!(
        after == source,
        "the store's export after the import: {after:?}, not {source:?}"
    );
    Ok(())
}

/// An import holding two records under one digest fails, and leaves the
/// store empty (invariant 53); the sessions then go in whole.
async fn session_import_failing_part_way_leaves_the_store_empty(
    [a, _]: [Arc<dyn SessionStore>; 2],
    [c, d]: [Arc<dyn SessionStore>; 2],
) -> Outcome {
    for name in ["pw-1", "pw-2", "pw-3"] {
        save(&*a, record(name, "https://idp.test", "dana", None)).await?;
    }
    let now = at(100, 0);
    let source = export(&*a, now).await?;
    ensure!(source.len() == 3, "the source's export: {source:?}");
    let mut bad = source.clone();
    bad.push(SessionRecord {
        subject: SubjectId::new("another"),
        ..source[0].clone()
    });
    let got = c.import(bad, now).await;
    ensure!(
        got.is_err(),
        "an import holding two records under one digest answered {got:?}, not an error"
    );
    let after = export(&*d, now).await?;
    ensure!(
        after.is_empty(),
        "the store's export after a failed import: {after:?}"
    );
    for rec in &source {
        let got = load(&*d, rec.digest).await?;
        ensure!(
            got.is_none(),
            "a session of a failed import, loaded after it: {got:?}"
        );
    }
    let got = import(&*c, source.clone(), now).await?;
    ensure!(
        got == StoreImport::Imported,
        "the sessions whole, into the store the failed import left empty: {got:?}"
    );
    let after = export(&*d, now).await?;
    ensure!(
        after == source,
        "the store's export after the import: {after:?}, not {source:?}"
    );
    Ok(())
}

/// An export holds a session until its expiry and not from then, to the
/// nanosecond, whether or not the store still holds it; a store holding
/// only expired sessions is empty and takes an import.
async fn session_export_holds_no_expired_session(
    [a, b]: [Arc<dyn SessionStore>; 2],
    [c, d]: [Arc<dyn SessionStore>; 2],
) -> Outcome {
    let early = record_until("fg-early", "erin", (50, 7));
    let late = record_until("fg-late", "erin", (150, 0));
    save(&*a, early.clone()).await?;
    save(&*b, late.clone()).await?;
    let mut both = vec![early.clone(), late.clone()];
    super::sort_sessions(&mut both);
    for (now, want, when) in [
        (at(50, 6), both, "a nanosecond before the first expiry"),
        (at(50, 7), vec![late.clone()], "at the first expiry"),
        (at(150, 0), vec![], "at the second expiry"),
    ] {
        let got = export(&*a, now).await?;
        ensure!(got == want, "the export {when}: {got:?}, not {want:?}");
    }
    save(&*c, early.clone()).await?;
    let got = import(&*d, vec![late.clone()], at(60, 0)).await?;
    ensure!(
        got == StoreImport::Imported,
        "an import into a store holding only an expired session answered {got:?}"
    );
    let after = export(&*c, at(60, 0)).await?;
    ensure!(
        after == [late],
        "the store's export after the import: {after:?}"
    );
    Ok(())
}
