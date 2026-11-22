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
//! replaces the first; a revoked session loads nothing through either
//! handle, revoking one not stored succeeds, and a revocation touches no
//! other session (invariant 8); sessions saved at once through both
//! handles are each kept, apart; a lookup by person (`sessions_of`,
//! ADR-0021 D90, card P2) answers exactly that person's digests, by issuer
//! and subject together, ids holding a NUL included, each digest it
//! answers revokes its session, a revoked session is not answered, and a
//! record saved again as another person's is answered for the new person
//! alone; and, for a store that can be opened again, a session, a
//! revocation and the lookup all survive a restart (invariant 52).
//!
//! Mutants these cases are to fail under (ADR-0003), not yet confirmed by
//! a run of `scripts/mutants-contract.sh`, which does not name them, each
//! failing at least the cases named:
//! - `revoke` as a no-op: `session_revoked_is_gone`, and `session_restart`
//!   for a store that runs it (`RevokeDoesNothing` in
//!   `tests/session_store_contract.rs` fails the first and no other);
//! - `save` keeping the first record under a digest:
//!   `session_save_replaces`;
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
use crate::BoxFut;

/// The restart case's stable name.
const RESTART: &str = "session_restart";

/// Runs every case of the `SessionStore` contract against a host's store
/// (ADR-0003). The cases: a digest never saved loads nothing; a saved
/// record is loaded exactly through the other handle (invariant 55); a
/// second save under one digest replaces the first; a revoked session
/// loads nothing and a revocation touches no other (invariant 8);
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

async fn save(store: &dyn SessionStore, rec: SessionRecord) -> Outcome {
    ok("save", store.save(rec).await)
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
            rec.expires_at = at(u64::from(i), i);
            rec
        })
        .collect();
    let racing: Vec<BoxFut<'static, Result<(), StoreError>>> = records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let rec = rec.clone();
            Box::pin(async move { s.save(rec).await }) as BoxFut<'static, _>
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
