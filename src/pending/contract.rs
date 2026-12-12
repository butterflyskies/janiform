//! The `PendingStore` contract a host runs against its own store
//! (ADR-0024 Consequences; ADR-0003, "Storage contracts run against every
//! backend"). Janiform's own tests run it against
//! [`super::MemoryPendingStore`]; a host with another backend calls
//! [`pending_store_contract`] from a test of its own.
//!
//! The cases, each by its stable name, with the rule it holds (ADR-0024):
//! - `pending_cap_per_kind`: at most the cap of live rows of each kind is
//!   held, the next `put` of that kind answers `AtCapacity`, a `put` under
//!   a key held at the cap answers `Exists`, and the two kinds are counted
//!   apart (Q1, Q4);
//! - `pending_refused_never_evicts`: a `put` refused at the cap removes no
//!   live row, each held row is taken as it was put, the refused row is
//!   not held, and a slot a take frees admits the next `put` (Q1);
//! - `pending_put_under_a_held_key_exists`: a `put` under a key a live row
//!   is held under answers `Exists`, and the held row is unchanged; a key
//!   whose row died is free again, and a `put` under it is created (Q4);
//! - `pending_dead_rows_hold_no_slot`: once every row of a full cap has
//!   died, a `put` of that kind is created, for the whole cap again: `put`
//!   removes the dead before it counts (Q1, Q2);
//! - `pending_no_dead_row_after_any_call`: after a call of each kind
//!   (`put` created, refused at the cap and answering `Exists`, and a
//!   `put` of a row under a key of the other kind, refused with an error
//!   or created; `take`, `bind`, `mark_stale`, `unmark_stale` and `remove`
//!   of another row), a
//!   row of either kind that died before it is no longer held, so a take
//!   of it answers `Unknown`, not `Expired` (Q2);
//! - `pending_take_expired_and_unknown`: a take that finds its own row
//!   held and dead answers `Expired`, hands nothing out and removes it; a
//!   key never put, taken or removed answers `Unknown` (Q2);
//! - `pending_no_lifetime_never_held`: a `put` with a lifetime of zero is
//!   created, and the row is dead at its put and never held, so a take of
//!   it answers `Unknown`, not `Expired` (Q2);
//! - `pending_taken_once_as_put`: a row is taken once, through the other
//!   handle, exactly as it was put (ids holding a NUL and non-ASCII text,
//!   a document, no client state), and a second take answers `Unknown`; a
//!   login and an authorization under one bearer value are two rows (Q4);
//! - `pending_bind_answers`: `bind` binds a row bound to no one, keeps one
//!   bound to the person given (both `Bound` with the row as the bind
//!   left it), discards one bound to another person (`Discarded`, and the
//!   row is gone), and answers `Gone` for a key never put, a login, a dead
//!   row and a discarded one (D18a, D44; Q4);
//! - `pending_mark_stale_answers`: `mark_stale` answers `First`, then
//!   `Already` through either handle, `First` again after `unmark_stale`,
//!   and `Gone` for a key never put, a login and a dead row; the row a
//!   bind hands out carries the mark (D53; Q4);
//! - `pending_remove_and_unmark_of_a_missing_row`: `remove` and
//!   `unmark_stale` of a key with no row succeed and change no other row;
//!   `remove` of a held row of either kind removes it (Q4);
//! - `pending_put_race_at_the_cap`: with a kind's cap one short of full,
//!   two `put`s of that kind on the two handles at once: exactly one is
//!   created, the other answers `AtCapacity` (Q1, "the count and the
//!   insert are one atomic step");
//! - `pending_take_race`: two `take`s of one row on the two handles at
//!   once: exactly one answers `Taken` with the row, the other `Unknown`
//!   (Q4; the model's property (a));
//! - `pending_restart`, for a store that can be opened again on its data:
//!   a held row is taken exactly after a restart, its bind and stale mark
//!   kept, and a row taken before it stays taken.
//!
//! The recorded mutants (ADR-0003, tier 1) are stores in
//! `tests/common/pending.rs`, each one rule of the reference store there
//! broken. Each test in `tests/pending_store_contract.rs` pins the cases
//! its store fails to exactly these, so the suite runs them on every
//! `cargo test`:
//! - a take that reads its row in one step and deletes it in another
//!   (`Fault::SplitTake`, the model's `SplitTake`): `pending_take_race`;
//! - a put that counts in one step and inserts in another
//!   (`Fault::SplitCountAndInsert`, the model's `SplitBound`):
//!   `pending_put_race_at_the_cap`;
//! - readers that skip dead rows and nothing that removes them, so the
//!   cap counts every row held (`Fault::SkipDeadRows`, the model's
//!   `SkipDeadRows`): `pending_dead_rows_hold_no_slot` and
//!   `pending_no_dead_row_after_any_call`;
//! - a bind that rebinds a row bound to another person
//!   (`Fault::BindRebinds`, the model's `BindOverwrites`):
//!   `pending_bind_answers`;
//! - a put that answers `Exists` for any row under its key, dead or alive,
//!   judged before it removes the dead, as a unique-key conflict on a plain
//!   `INSERT` does (`Fault::DeadKeyConflicts`):
//!   `pending_put_under_a_held_key_exists`.
//!
//! The interleavings are controlled as in [`crate::grant_store_contract`]:
//! the two calls of a race are polled together on the caller's task, so a
//! store that awaits between its read and its write lets the other call
//! in there; one that answers within one poll is seen in some order,
//! which the contract allows.
//!
//! Names and shape are provisional.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{
    AuthorizationRequest, ClientDocument, PendingAuthorization, PendingBind, PendingKey,
    PendingKind, PendingLogin, PendingMark, PendingPrincipal, PendingPut, PendingRow,
    PendingSecret, PendingStore, PendingStoreError, PendingTake,
};
use crate::grants::contract::{
    join_all, ContractFailure, ContractRun, ContractStores, Reopen, Restart, RESTART_UNSAID,
};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// The restart case's stable name.
const RESTART: &str = "pending_restart";

/// The lifetime of a row a case keeps live: far longer than any run.
const LIVE: Duration = Duration::from_secs(3_600);

/// The lifetime of a row a case lets die (ADR-0024 Q4: the contract passes
/// a short lifetime rather than waiting `LOGIN_TTL`).
const SHORT: Duration = Duration::from_millis(25);

/// How long a case waits for a row put with [`SHORT`] to die.
const DIE: Duration = Duration::from_millis(75);

/// The caps of the store under test, as its host set them (ADR-0024 Q1):
/// the cases fill each and check that the next `put` is refused.
///
/// Open the store for the contract with small caps, and pass the same
/// ones here: each fill costs a call per slot, and the defaults
/// ([`crate::MAX_PENDING_LOGINS`] and [`crate::MAX_PENDING_AUTHORIZATIONS`])
/// would make tens of thousands of calls. Janiform's own tests use 3 and
/// 4. Every case runs with caps of 2 or more; below that, every case but
/// the four that fill a cap holds more rows of a kind than the cap
/// admits, and is named in [`ContractRun::not_run`] instead. The name is
/// provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingContractCaps {
    /// Live pending logins.
    pub logins: usize,
    /// Live pending authorizations.
    pub authorizations: usize,
}

impl PendingContractCaps {
    fn of(self, kind: PendingKind) -> usize {
        match kind {
            PendingKind::Login => self.logins,
            PendingKind::Authorization => self.authorizations,
        }
    }
}

/// Runs every case of the `PendingStore` contract against a host's store
/// (ADR-0024 Consequences; ADR-0003). The cases, by name, with the rule
/// each holds, are in this module's doc; in short: the cap of each kind,
/// refused and never made room for by removing a live row; `Exists` for
/// a held key; dead rows holding no slot, and removed by every call;
/// `Expired` and `Unknown`; a row with no lifetime, created and never
/// held; a row taken once, as it was put; each answer
/// of `bind` and `mark_stale`; `remove` and `unmark_stale` of a missing
/// row; two `put`s at one short of the cap, and two `take`s of one row,
/// on the two handles at once; and, for a store that can be opened again,
/// rows that survive a restart.
///
/// `open` makes a fresh store, holding no row, with the caps given as
/// `caps`, and answers two handles onto it ([`ContractStores`]); each
/// case awaits it once and needs a store of its own. An `open` that fails
/// fails that case with its error, displayed. The restart case,
/// `pending_restart`, runs for a store opened with
/// [`ContractStores::with_reopen`], is named in [`ContractRun::not_run`]
/// for one opened [`ContractStores::without_restart`], and fails one that
/// says neither.
///
/// No call is given a clock reading (Q2), so a case that needs a row to
/// die puts it with a lifetime of 25 ms and waits 75 ms on tokio's timer.
/// Run the contract on a tokio runtime whose timer is not paused, against
/// a store whose clock moves with real time: a store given a
/// [`crate::ManualClock`] that nobody advances keeps every row live and
/// fails the cases that let one die. The store must also hold expiry to
/// sub-second resolution: one that rounds `expires_at` to whole seconds
/// keeps a 25 ms row live for up to a second, and fails the six cases
/// that let a row die. On a backend slow enough that one
/// call takes longer than 25 ms, a row may die before the case's next
/// `put`, which then removes it: the case checks less, and still passes.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn pending_store_contract<F, Fut, E>(
    open: F,
    caps: PendingContractCaps,
) -> Result<ContractRun, Vec<ContractFailure>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<ContractStores<dyn PendingStore>, E>>,
    E: std::fmt::Display,
{
    let mut failures = Vec::new();
    let mut run_ = ContractRun::default();
    for (case, run) in cases() {
        if !room_for(case, caps) {
            run_.not_run.push(case);
            continue;
        }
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
        if let Err(detail) = run(stores, caps).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    if !room_for(RESTART, caps) {
        run_.not_run.push(RESTART);
        return if failures.is_empty() {
            Ok(run_)
        } else {
            Err(failures)
        };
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

/// The cases that fill a cap, which run at any cap.
const FILLS: [&str; 4] = [
    "pending_cap_per_kind",
    "pending_refused_never_evicts",
    "pending_dead_rows_hold_no_slot",
    "pending_put_race_at_the_cap",
];

/// Whether `caps` leave `case` room: every case but those that fill a cap
/// holds two rows of a kind at once, so below a cap of 2 it would fail a
/// store that keeps the cap, and is named among the cases not run
/// instead.
fn room_for(case: &str, caps: PendingContractCaps) -> bool {
    FILLS.contains(&case) || caps.logins.min(caps.authorizations) >= 2
}

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// Two handles onto one fresh store.
type Handles = [Arc<dyn PendingStore>; 2];

/// One case: it is given two handles onto a fresh store, and its caps.
type Case = fn(Handles, PendingContractCaps) -> BoxFut<'static, Outcome>;

/// Every case, by its stable name, in the order run.
fn cases() -> Vec<(&'static str, Case)> {
    vec![
        ("pending_cap_per_kind", |s, c| {
            Box::pin(pending_cap_per_kind(s, c))
        }),
        ("pending_refused_never_evicts", |s, c| {
            Box::pin(pending_refused_never_evicts(s, c))
        }),
        ("pending_put_under_a_held_key_exists", |s, _| {
            Box::pin(pending_put_under_a_held_key_exists(s))
        }),
        ("pending_dead_rows_hold_no_slot", |s, c| {
            Box::pin(pending_dead_rows_hold_no_slot(s, c))
        }),
        ("pending_no_dead_row_after_any_call", |s, c| {
            Box::pin(pending_no_dead_row_after_any_call(s, c))
        }),
        ("pending_take_expired_and_unknown", |s, _| {
            Box::pin(pending_take_expired_and_unknown(s))
        }),
        ("pending_no_lifetime_never_held", |s, _| {
            Box::pin(pending_no_lifetime_never_held(s))
        }),
        ("pending_taken_once_as_put", |s, _| {
            Box::pin(pending_taken_once_as_put(s))
        }),
        ("pending_bind_answers", |s, _| {
            Box::pin(pending_bind_answers(s))
        }),
        ("pending_mark_stale_answers", |s, _| {
            Box::pin(pending_mark_stale_answers(s))
        }),
        ("pending_remove_and_unmark_of_a_missing_row", |s, _| {
            Box::pin(pending_remove_and_unmark_of_a_missing_row(s))
        }),
        ("pending_put_race_at_the_cap", |s, c| {
            Box::pin(pending_put_race_at_the_cap(s, c))
        }),
        ("pending_take_race", |s, _| Box::pin(pending_take_race(s))),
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

fn ok<T>(what: &str, got: Result<T, PendingStoreError>) -> Result<T, String> {
    got.map_err(|e| format!("{what}: the store failed: {e}"))
}

async fn put(
    store: &dyn PendingStore,
    key: PendingKey,
    row: PendingRow,
    lifetime: Duration,
) -> Result<PendingPut, String> {
    ok("put", store.put(key, row, lifetime).await)
}

async fn take(store: &dyn PendingStore, key: PendingKey) -> Result<PendingTake, String> {
    ok("take", store.take(key).await)
}

async fn bind(
    store: &dyn PendingStore,
    key: PendingKey,
    who: PendingPrincipal,
) -> Result<PendingBind, String> {
    ok("bind", store.bind(key, who).await)
}

async fn mark(store: &dyn PendingStore, key: PendingKey) -> Result<PendingMark, String> {
    ok("mark_stale", store.mark_stale(key).await)
}

async fn unmark(store: &dyn PendingStore, key: PendingKey) -> Outcome {
    ok("unmark_stale", store.unmark_stale(key).await)
}

async fn remove(store: &dyn PendingStore, key: PendingKey) -> Outcome {
    ok("remove", store.remove(key).await)
}

/// Puts `row` under `key`, live for `lifetime`, and fails the case unless
/// it is created.
async fn created(
    store: &dyn PendingStore,
    key: PendingKey,
    row: PendingRow,
    lifetime: Duration,
    what: &str,
) -> Outcome {
    let got = put(store, key, row, lifetime).await?;
    ensure!(got == PendingPut::Created, "put of {what}: {got:?}");
    Ok(())
}

/// Fails the case unless a take of `key` hands out exactly `want`.
async fn taken_as(
    store: &dyn PendingStore,
    key: PendingKey,
    want: &PendingRow,
    what: &str,
) -> Outcome {
    let got = take(store, key).await?;
    ensure!(
        got == PendingTake::Taken(want.clone()),
        "take of {what}: {got:?}, not the row as it was put"
    );
    Ok(())
}

/// Fails the case unless a take of `key` answers `Unknown`.
async fn unknown(store: &dyn PendingStore, key: PendingKey, what: &str) -> Outcome {
    let got = take(store, key).await?;
    ensure!(
        got == PendingTake::Unknown,
        "take of {what}: {got:?}, not Unknown"
    );
    Ok(())
}

/// Waits until a row put before it with [`SHORT`] is dead.
async fn let_die() {
    tokio::time::sleep(DIE).await;
}

fn login_key(name: &str) -> PendingKey {
    PendingKey::of(PendingKind::Login, name)
}

fn authorization_key(name: &str) -> PendingKey {
    PendingKey::of(PendingKind::Authorization, name)
}

/// The key of the row `name` of `kind`.
fn key(kind: PendingKind, name: &str) -> PendingKey {
    PendingKey::of(kind, name)
}

/// A pending login, its secrets named after `name`.
fn login(name: &str) -> PendingRow {
    PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new(format!("nonce-{name}")),
        verifier: PendingSecret::new(format!("verifier-{name}")),
        authorization: None,
    })
}

/// A pending authorization for the client `name`, bound to no one.
fn authorization(name: &str) -> PendingAuthorization {
    PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new(format!("client-{name}")),
            redirect_uri: "https://client.test/cb".into(),
            client_state: Some(format!("state-{name}")),
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into(), "notes:write".into()],
        },
        server_issuer: format!("https://app.test/{name}"),
        // A fraction of a second, so a store that keeps less than the
        // nanosecond hands back another row.
        created: SystemTime::UNIX_EPOCH + Duration::new(1_900_000_000, 123_456_789),
        principal: None,
        stale: false,
        document: None,
    }
}

/// A row of `kind` named `name`.
fn row(kind: PendingKind, name: &str) -> PendingRow {
    match kind {
        PendingKind::Login => login(name),
        PendingKind::Authorization => PendingRow::Authorization(authorization(name)),
    }
}

/// The person `subject` at the provider `https://idp.test`.
fn person(subject: &str) -> PendingPrincipal {
    PendingPrincipal {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(subject),
    }
}

/// The name of a kind, for a failure's detail.
fn kind_name(kind: PendingKind) -> &'static str {
    match kind {
        PendingKind::Login => "login",
        PendingKind::Authorization => "authorization",
    }
}

const KINDS: [PendingKind; 2] = [PendingKind::Login, PendingKind::Authorization];

/// Fills the cap of `kind` with live rows `{prefix}-0` and on, through
/// both handles in turn, each created.
async fn fill(
    [a, b]: &Handles,
    kind: PendingKind,
    n: usize,
    prefix: &str,
    lifetime: Duration,
) -> Outcome {
    for i in 0..n {
        let s = if i % 2 == 0 { a } else { b };
        let name = format!("{prefix}-{i}");
        let what = format!("{} {name}, below the cap", kind_name(kind));
        created(&**s, key(kind, &name), row(kind, &name), lifetime, &what).await?;
    }
    Ok(())
}

/// At most the cap of live rows of each kind is held: the next put of
/// that kind, through either handle, answers `AtCapacity`, while a put of
/// the other kind is still created (Q1). A put under a key held at the
/// cap answers `Exists`: the key is checked before the cap (Q4).
async fn pending_cap_per_kind(stores: Handles, caps: PendingContractCaps) -> Outcome {
    let [a, b] = &stores;
    fill(&stores, PendingKind::Login, caps.logins, "l", LIVE).await?;
    for (h, s) in [("first", a), ("second", b)] {
        let got = put(&**s, login_key("over"), login("over"), LIVE).await?;
        ensure!(
            got == PendingPut::AtCapacity,
            "a login put through the {h} handle with the login cap of {} held: {got:?}",
            caps.logins
        );
        if caps.logins > 0 {
            let got = put(&**s, login_key("l-0"), login("again"), LIVE).await?;
            ensure!(
                got == PendingPut::Exists,
                "a login put through the {h} handle under a key held at the login cap of {}: \
                 {got:?}",
                caps.logins
            );
        }
    }
    fill(
        &stores,
        PendingKind::Authorization,
        caps.authorizations,
        "a",
        LIVE,
    )
    .await?;
    for (h, s) in [("first", a), ("second", b)] {
        let got = put(
            &**s,
            authorization_key("over"),
            row(PendingKind::Authorization, "over"),
            LIVE,
        )
        .await?;
        ensure!(
            got == PendingPut::AtCapacity,
            "an authorization put through the {h} handle with the authorization cap of {} \
             held: {got:?}",
            caps.authorizations
        );
        if caps.authorizations > 0 {
            let got = put(
                &**s,
                authorization_key("a-0"),
                row(PendingKind::Authorization, "again"),
                LIVE,
            )
            .await?;
            ensure!(
                got == PendingPut::Exists,
                "an authorization put through the {h} handle under a key held at the \
                 authorization cap of {}: {got:?}",
                caps.authorizations
            );
        }
    }
    Ok(())
}

/// A put refused at the cap removes no live row: each row held is taken
/// as it was put, the refused one is not held, and once a take frees a
/// slot the next put is created (Q1).
async fn pending_refused_never_evicts(stores: Handles, caps: PendingContractCaps) -> Outcome {
    let [a, b] = &stores;
    for kind in KINDS {
        let k = kind_name(kind);
        let n = caps.of(kind);
        fill(&stores, kind, n, "held", LIVE).await?;
        let got = put(&**b, key(kind, "refused"), row(kind, "refused"), LIVE).await?;
        ensure!(
            got == PendingPut::AtCapacity,
            "a {k} put with the cap of {n} held: {got:?}"
        );
        for i in 0..n {
            let name = format!("held-{i}");
            let what = format!("the {k} {name}, held when a put was refused");
            taken_as(&**a, key(kind, &name), &row(kind, &name), &what).await?;
        }
        unknown(
            &**a,
            key(kind, "refused"),
            &format!("the {k} refused at the cap"),
        )
        .await?;
        if n > 0 {
            let what = format!("a {k} after a take freed a slot at the cap");
            created(&**b, key(kind, "after"), row(kind, "after"), LIVE, &what).await?;
        }
    }
    Ok(())
}

/// A put under a key a live row is held under answers `Exists`, through
/// either handle, and the row held is unchanged: its principal and stale
/// mark included. A key whose row died is not held: a put under it is
/// created, and the new row is the one taken (Q4).
async fn pending_put_under_a_held_key_exists([a, b]: Handles) -> Outcome {
    let first = login("first");
    created(&*a, login_key("k"), first.clone(), LIVE, "a login").await?;
    let got = put(&*b, login_key("k"), login("second"), LIVE).await?;
    ensure!(
        got == PendingPut::Exists,
        "a second login put under a held key: {got:?}"
    );
    taken_as(&*a, login_key("k"), &first, "a login put under twice").await?;

    created(
        &*a,
        login_key("dead"),
        login("dying"),
        SHORT,
        "a login to die",
    )
    .await?;
    let_die().await;
    let fresh = login("fresh");
    let got = put(&*b, login_key("dead"), fresh.clone(), LIVE).await?;
    ensure!(
        got == PendingPut::Created,
        "a login put under the key of a login that died: {got:?}"
    );
    taken_as(
        &*a,
        login_key("dead"),
        &fresh,
        "a login put under a dead row's key",
    )
    .await?;

    let mut held = authorization("held");
    created(
        &*a,
        authorization_key("k"),
        PendingRow::Authorization(held.clone()),
        LIVE,
        "an authorization",
    )
    .await?;
    let got = bind(&*a, authorization_key("k"), person("alice")).await?;
    ensure!(
        matches!(got, PendingBind::Bound(_)),
        "a bind of an authorization bound to no one: {got:?}"
    );
    let got = mark(&*b, authorization_key("k")).await?;
    ensure!(
        got == PendingMark::First,
        "the first mark of an authorization: {got:?}"
    );
    let got = put(
        &*b,
        authorization_key("k"),
        PendingRow::Authorization(authorization("replacement")),
        LIVE,
    )
    .await?;
    ensure!(
        got == PendingPut::Exists,
        "a second authorization put under a held key: {got:?}"
    );
    held.principal = Some(person("alice"));
    held.stale = true;
    taken_as(
        &*a,
        authorization_key("k"),
        &PendingRow::Authorization(held),
        "a bound, marked authorization put under twice",
    )
    .await
}

/// Once every row of a full cap has died, a put of that kind is created,
/// for the whole cap again, and the next is refused: a dead row holds no
/// slot (Q1, Q2).
async fn pending_dead_rows_hold_no_slot(stores: Handles, caps: PendingContractCaps) -> Outcome {
    let [a, b] = &stores;
    for kind in KINDS {
        fill(&stores, kind, caps.of(kind), "dying", SHORT).await?;
    }
    let_die().await;
    for kind in KINDS {
        let k = kind_name(kind);
        let n = caps.of(kind);
        for i in 0..n {
            let name = format!("fresh-{i}");
            let got = put(&**b, key(kind, &name), row(kind, &name), LIVE).await?;
            ensure!(
                got == PendingPut::Created,
                "{k} {i} of {n}, put once the cap's rows were all dead: {got:?}"
            );
        }
        let got = put(&**a, key(kind, "over"), row(kind, "over"), LIVE).await?;
        ensure!(
            got == PendingPut::AtCapacity,
            "a {k} put with the cap of {n} held again by live rows: {got:?}"
        );
    }
    Ok(())
}

/// The calls `pending_no_dead_row_after_any_call` makes, one each.
#[derive(Debug, Clone, Copy)]
enum Call {
    PutCreated,
    PutExists,
    Take,
    Bind,
    MarkStale,
    UnmarkStale,
    Remove,
    /// A login put under an authorization's key, which a store may refuse
    /// with an error or create.
    PutOtherKind,
    PutAtCapacity,
}

/// After a call of each kind, made through the other handle on a row of
/// its own, a row of either kind that died before it is no longer held:
/// a take of it answers `Unknown`, not `Expired` (Q2). A put of a row
/// under a key of the other kind removes the dead whether the store
/// refuses it with an error or creates it. The put refused at the cap
/// comes last, with the authorization cap filled by live rows, and lets
/// a login die alone.
async fn pending_no_dead_row_after_any_call(stores: Handles, caps: PendingContractCaps) -> Outcome {
    let [a, b] = &stores;
    for (i, call) in [
        Call::PutCreated,
        Call::PutExists,
        Call::Take,
        Call::Bind,
        Call::MarkStale,
        Call::UnmarkStale,
        Call::Remove,
        Call::PutOtherKind,
        Call::PutAtCapacity,
    ]
    .into_iter()
    .enumerate()
    {
        let target = format!("target-{i}");
        let target_key = authorization_key(&target);
        match call {
            Call::PutCreated | Call::Take | Call::PutOtherKind => {}
            Call::PutAtCapacity => {
                // Fill the authorization cap with live rows, whatever the
                // earlier calls left held.
                let mut j = 0;
                loop {
                    let name = format!("fill-{j}");
                    let got = put(
                        &**a,
                        authorization_key(&name),
                        row(PendingKind::Authorization, &name),
                        LIVE,
                    )
                    .await?;
                    if got == PendingPut::AtCapacity {
                        break;
                    }
                    ensure!(
                        got == PendingPut::Created && j <= caps.authorizations,
                        "authorization {j}, put to fill a cap of {}: {got:?}",
                        caps.authorizations
                    );
                    j += 1;
                }
            }
            _ => {
                let what = format!("the authorization {target}");
                created(
                    &**a,
                    target_key,
                    row(PendingKind::Authorization, &target),
                    LIVE,
                    &what,
                )
                .await?;
            }
        }
        let dying_login = login_key(&format!("dying-{i}"));
        created(&**a, dying_login, login("dying"), SHORT, "a login to die").await?;
        let dying_authorization = authorization_key(&format!("dying-{i}"));
        let lets_one_die = !matches!(call, Call::PutAtCapacity);
        if lets_one_die {
            created(
                &**a,
                dying_authorization,
                row(PendingKind::Authorization, "dying"),
                SHORT,
                "an authorization to die",
            )
            .await?;
        }
        let_die().await;
        let s = &**b;
        let answered = match call {
            Call::PutCreated => {
                let got = put(
                    s,
                    target_key,
                    row(PendingKind::Authorization, &target),
                    LIVE,
                )
                .await?;
                (got == PendingPut::Created)
                    .then_some(())
                    .ok_or(format!("{got:?}"))
            }
            Call::PutExists => {
                let got = put(
                    s,
                    target_key,
                    row(PendingKind::Authorization, "again"),
                    LIVE,
                )
                .await?;
                (got == PendingPut::Exists)
                    .then_some(())
                    .ok_or(format!("{got:?}"))
            }
            Call::PutAtCapacity => {
                let got = put(
                    s,
                    target_key,
                    row(PendingKind::Authorization, &target),
                    LIVE,
                )
                .await?;
                (got == PendingPut::AtCapacity)
                    .then_some(())
                    .ok_or(format!("{got:?}"))
            }
            Call::Take => {
                let got = take(s, authorization_key("never-put")).await?;
                (got == PendingTake::Unknown)
                    .then_some(())
                    .ok_or(format!("{got:?}"))
            }
            Call::Bind => {
                let got = bind(s, target_key, person("alice")).await?;
                matches!(got, PendingBind::Bound(_))
                    .then_some(())
                    .ok_or(format!("{got:?}"))
            }
            Call::MarkStale => {
                let got = mark(s, target_key).await?;
                (got == PendingMark::First)
                    .then_some(())
                    .ok_or(format!("{got:?}"))
            }
            Call::UnmarkStale => unmark(s, target_key).await.map_err(|e| e.to_string()),
            Call::Remove => remove(s, target_key).await.map_err(|e| e.to_string()),
            Call::PutOtherKind => match s.put(target_key, login(&target), LIVE).await {
                Err(_) | Ok(PendingPut::Created) => Ok(()),
                Ok(got) => Err(format!("{got:?}")),
            },
        };
        if let Err(got) = answered {
            return Err(format!(
                "the {call:?} call on a live row of its own answered {got}"
            ));
        }
        let got = take(&**a, dying_login).await?;
        ensure!(
            got == PendingTake::Unknown,
            "a login dead before a {call:?} call, taken after it: {got:?}, not Unknown: the \
             call left it held"
        );
        if lets_one_die {
            let got = take(&**a, dying_authorization).await?;
            ensure!(
                got == PendingTake::Unknown,
                "an authorization dead before a {call:?} call, taken after it: {got:?}, not \
                 Unknown: the call left it held"
            );
            // The next call's rows then fit under a cap of 2.
            remove(&**a, target_key).await?;
        }
    }
    Ok(())
}

/// A take that finds its own row held and dead answers `Expired`, hands
/// nothing out, and removes it; a key never put, one taken, and one
/// removed answer `Unknown` (Q2).
async fn pending_take_expired_and_unknown([a, b]: Handles) -> Outcome {
    for kind in KINDS {
        let k = kind_name(kind);
        created(
            &*a,
            key(kind, "dying"),
            row(kind, "dying"),
            SHORT,
            &format!("a {k} to die"),
        )
        .await?;
        let_die().await;
        let got = take(&*b, key(kind, "dying")).await?;
        ensure!(
            got == PendingTake::Expired,
            "the first call after a {k} died, a take of it: {got:?}, not Expired"
        );
        unknown(
            &*a,
            key(kind, "dying"),
            &format!("a dead {k} a take answered Expired for"),
        )
        .await?;
        unknown(&*b, key(kind, "never-put"), &format!("a {k} never put")).await?;
        created(
            &*a,
            key(kind, "removed"),
            row(kind, "removed"),
            LIVE,
            &format!("a {k}"),
        )
        .await?;
        remove(&*b, key(kind, "removed")).await?;
        unknown(&*a, key(kind, "removed"), &format!("a removed {k}")).await?;
    }
    Ok(())
}

/// A put with a lifetime of zero is created, and its row, dead at the
/// put, is never held: a take of it through the other handle answers
/// `Unknown`, where a dead row still held answers `Expired` (Q2).
async fn pending_no_lifetime_never_held([a, b]: Handles) -> Outcome {
    for kind in KINDS {
        let k = kind_name(kind);
        let got = put(&*a, key(kind, "brief"), row(kind, "brief"), Duration::ZERO).await?;
        ensure!(
            got == PendingPut::Created,
            "a {k} put with no lifetime: {got:?}"
        );
        let got = take(&*b, key(kind, "brief")).await?;
        ensure!(
            got == PendingTake::Unknown,
            "a take of a {k} put with no lifetime: {got:?}, not Unknown: the put held a dead \
             row"
        );
    }
    Ok(())
}

/// A row is taken once, through the other handle, exactly as it was put,
/// and a second take through either handle answers `Unknown`; a login and
/// an authorization under one bearer value are two rows (Q4).
async fn pending_taken_once_as_put([a, b]: Handles) -> Outcome {
    let started = PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new("nönce\0☃"),
        verifier: PendingSecret::new("v".repeat(128)),
        authorization: Some(authorization_key("shared")),
    });
    let mut odd = authorization("odd");
    odd.request.client_id = ClientId::new("cliënt\0ノート");
    odd.request.client_state = None;
    odd.request.scope = vec!["b".into(), "a".into(), "a:b".into()];
    odd.principal = Some(PendingPrincipal {
        issuer: IssuerId::new("https://idp.test/ノート\0x"),
        subject: SubjectId::new("ålice\0☃"),
    });
    odd.document = Some(ClientDocument {
        client_name: "Ünïcode client\0".into(),
        redirect_uris: vec![
            "https://client.test/cb".into(),
            "http://127.0.0.1:9/cb".into(),
        ],
        refresh_token: true,
    });
    let rows = [
        (login_key("shared"), started),
        (
            authorization_key("shared"),
            PendingRow::Authorization(authorization("shared")),
        ),
        (authorization_key("odd"), PendingRow::Authorization(odd)),
    ];
    for (k, r) in &rows {
        created(&*a, *k, r.clone(), LIVE, "a row").await?;
    }
    for (k, r) in &rows {
        let what = format!("a {} through the other handle", kind_name(k.kind()));
        taken_as(&*b, *k, r, &what).await?;
        for (h, s) in [("first", &a), ("second", &b)] {
            let what = format!(
                "a {} taken once, through the {h} handle",
                kind_name(k.kind())
            );
            unknown(&**s, *k, &what).await?;
        }
    }
    Ok(())
}

/// `bind` binds a pending authorization bound to no one and keeps one
/// bound to the person given, both `Bound` with the row as the bind left
/// it; discards one bound to another person; and answers `Gone` for a
/// key never put, a login, a dead row and a discarded one (D18a, D44).
async fn pending_bind_answers([a, b]: Handles) -> Outcome {
    let k = authorization_key("signed-out");
    let started = authorization("signed-out");
    created(
        &*a,
        k,
        PendingRow::Authorization(started.clone()),
        LIVE,
        "an authorization",
    )
    .await?;
    let mut bound = started.clone();
    bound.principal = Some(person("alice"));
    let got = bind(&*b, k, person("alice")).await?;
    ensure!(
        got == PendingBind::Bound(bound.clone()),
        "a bind of an authorization bound to no one: {got:?}"
    );
    let got = bind(&*a, k, person("alice")).await?;
    ensure!(
        got == PendingBind::Bound(bound.clone()),
        "a bind to the person it is bound to: {got:?}"
    );
    let got = bind(&*b, k, person("bob")).await?;
    ensure!(
        got == PendingBind::Discarded,
        "a bind to another person than the one it is bound to: {got:?}"
    );
    unknown(&*a, k, "an authorization a bind discarded").await?;
    let got = bind(&*a, k, person("alice")).await?;
    ensure!(
        got == PendingBind::Gone,
        "a bind of an authorization a bind discarded: {got:?}"
    );

    // Started under a session: bound at its put.
    let k = authorization_key("signed-in");
    let mut under = authorization("signed-in");
    under.principal = Some(person("carol"));
    created(
        &*a,
        k,
        PendingRow::Authorization(under.clone()),
        LIVE,
        "a bound authorization",
    )
    .await?;
    let got = bind(&*b, k, person("carol")).await?;
    ensure!(
        got == PendingBind::Bound(under),
        "a bind to the person an authorization was put bound to: {got:?}"
    );
    let other = PendingPrincipal {
        issuer: IssuerId::new("https://other.test"),
        subject: SubjectId::new("carol"),
    };
    let got = bind(&*a, k, other).await?;
    ensure!(
        got == PendingBind::Discarded,
        "a bind to the same subject at another issuer: {got:?}"
    );
    unknown(
        &*b,
        k,
        "an authorization a bind at another issuer discarded",
    )
    .await?;

    let got = bind(&*a, authorization_key("never-put"), person("alice")).await?;
    ensure!(
        got == PendingBind::Gone,
        "a bind of a key never put: {got:?}"
    );
    created(&*a, login_key("login"), login("login"), LIVE, "a login").await?;
    let got = bind(&*b, login_key("login"), person("alice")).await?;
    ensure!(got == PendingBind::Gone, "a bind of a login: {got:?}");
    taken_as(
        &*a,
        login_key("login"),
        &login("login"),
        "a login a bind was asked of",
    )
    .await?;
    created(
        &*a,
        authorization_key("dying"),
        PendingRow::Authorization(authorization("dying")),
        SHORT,
        "an authorization to die",
    )
    .await?;
    let_die().await;
    let got = bind(&*b, authorization_key("dying"), person("alice")).await?;
    ensure!(
        got == PendingBind::Gone,
        "a bind of a dead authorization: {got:?}"
    );
    Ok(())
}

/// `mark_stale` answers `First` for a clear mark, then `Already` through
/// either handle, and `First` again once `unmark_stale` has cleared it;
/// `Gone` for a key never put, a login and a dead row. The row a bind
/// hands out carries the mark (D53).
async fn pending_mark_stale_answers([a, b]: Handles) -> Outcome {
    let k = authorization_key("p");
    let held = authorization("p");
    created(
        &*a,
        k,
        PendingRow::Authorization(held.clone()),
        LIVE,
        "an authorization",
    )
    .await?;
    let got = mark(&*b, k).await?;
    ensure!(got == PendingMark::First, "the first mark: {got:?}");
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = mark(&**s, k).await?;
        ensure!(
            got == PendingMark::Already,
            "a mark already set, through the {h} handle: {got:?}"
        );
    }
    let mut marked = held.clone();
    marked.principal = Some(person("alice"));
    marked.stale = true;
    let got = bind(&*a, k, person("alice")).await?;
    ensure!(
        got == PendingBind::Bound(marked),
        "a bind of a marked authorization: {got:?}"
    );
    unmark(&*b, k).await?;
    let got = mark(&*a, k).await?;
    ensure!(
        got == PendingMark::First,
        "a mark after unmark_stale: {got:?}"
    );
    let got = mark(&*a, authorization_key("never-put")).await?;
    ensure!(
        got == PendingMark::Gone,
        "a mark of a key never put: {got:?}"
    );
    created(&*a, login_key("login"), login("login"), LIVE, "a login").await?;
    let got = mark(&*b, login_key("login")).await?;
    ensure!(got == PendingMark::Gone, "a mark of a login: {got:?}");
    created(
        &*a,
        authorization_key("dying"),
        PendingRow::Authorization(authorization("dying")),
        SHORT,
        "an authorization to die",
    )
    .await?;
    let_die().await;
    let got = mark(&*b, authorization_key("dying")).await?;
    ensure!(
        got == PendingMark::Gone,
        "a mark of a dead authorization: {got:?}"
    );
    Ok(())
}

/// `remove` and `unmark_stale` of a key with no row succeed and change no
/// other row; `remove` of a held row of either kind removes it, and
/// leaves the row of the other kind under the same bearer value (Q4).
async fn pending_remove_and_unmark_of_a_missing_row([a, b]: Handles) -> Outcome {
    let mut kept = authorization("kept");
    created(
        &*a,
        authorization_key("kept"),
        PendingRow::Authorization(kept.clone()),
        LIVE,
        "an authorization",
    )
    .await?;
    let got = mark(&*a, authorization_key("kept")).await?;
    ensure!(got == PendingMark::First, "the first mark: {got:?}");
    kept.stale = true;
    created(&*a, login_key("kept"), login("kept"), LIVE, "a login").await?;
    for kind in KINDS {
        remove(&*b, key(kind, "missing")).await?;
    }
    unmark(&*b, authorization_key("missing")).await?;
    unmark(&*b, login_key("kept")).await?;
    taken_as(
        &*a,
        login_key("kept"),
        &login("kept"),
        "a login, after removes and unmarks of other keys",
    )
    .await?;
    taken_as(
        &*a,
        authorization_key("kept"),
        &PendingRow::Authorization(kept),
        "a marked authorization, after removes and unmarks of other keys",
    )
    .await?;

    for kind in KINDS {
        let k = kind_name(kind);
        for kind_ in KINDS {
            created(&*a, key(kind_, "gone"), row(kind_, "gone"), LIVE, "a row").await?;
        }
        remove(&*b, key(kind, "gone")).await?;
        unknown(&*a, key(kind, "gone"), &format!("a removed {k}")).await?;
        let other = match kind {
            PendingKind::Login => PendingKind::Authorization,
            PendingKind::Authorization => PendingKind::Login,
        };
        let what = format!(
            "the {} under the bearer value of a removed {k}",
            kind_name(other)
        );
        taken_as(&*a, key(other, "gone"), &row(other, "gone"), &what).await?;
    }
    Ok(())
}

/// With each kind's cap one short of full, two puts of that kind, on the
/// two handles at once, polled together: exactly one is created and the
/// other answers `AtCapacity`, and a put after them is refused (Q1: the
/// count and the insert are one step). The logins race with the first
/// handle's put polled first, the authorizations with the second's.
async fn pending_put_race_at_the_cap(stores: Handles, caps: PendingContractCaps) -> Outcome {
    for (order, kind) in KINDS.into_iter().enumerate() {
        let k = kind_name(kind);
        let n = caps.of(kind);
        let pre = n.saturating_sub(1);
        fill(&stores, kind, pre, "pre", LIVE).await?;
        let racing: Vec<BoxFut<'static, Result<PendingPut, PendingStoreError>>> = (0..2)
            .map(|i| {
                let s = stores[(i + order) % 2].clone();
                let name = format!("racer-{i}");
                Box::pin(async move { s.put(key(kind, &name), row(kind, &name), LIVE).await })
                    as BoxFut<'static, _>
            })
            .collect();
        let mut answers = Vec::new();
        for got in join_all(racing).await {
            answers.push(ok("put", got)?);
        }
        let created_ = answers
            .iter()
            .filter(|a| **a == PendingPut::Created)
            .count();
        let refused = answers
            .iter()
            .filter(|a| **a == PendingPut::AtCapacity)
            .count();
        let room = n - pre;
        ensure!(
            created_ == room && refused == 2 - room,
            "two {k} puts at once, with room for {room} under a cap of {n}: {answers:?}"
        );
        let got = put(&*stores[1], key(kind, "after"), row(kind, "after"), LIVE).await?;
        ensure!(
            got == PendingPut::AtCapacity,
            "a {k} put after the race, the cap of {n} full: {got:?}"
        );
    }
    Ok(())
}

/// Two takes of one row, on the two handles at once, polled together:
/// exactly one answers `Taken` with the row as it was put, the other
/// `Unknown` (Q4; the model's property (a)). The login is raced with the
/// first handle's take polled first, the authorization with the second's.
async fn pending_take_race(stores: Handles) -> Outcome {
    for (order, kind) in KINDS.into_iter().enumerate() {
        let k = kind_name(kind);
        let r = row(kind, "raced");
        created(
            &*stores[0],
            key(kind, "raced"),
            r.clone(),
            LIVE,
            &format!("a {k}"),
        )
        .await?;
        let racing: Vec<BoxFut<'static, Result<PendingTake, PendingStoreError>>> = (0..2)
            .map(|i| {
                let s = stores[(i + order) % 2].clone();
                Box::pin(async move { s.take(key(kind, "raced")).await }) as BoxFut<'static, _>
            })
            .collect();
        let mut answers = Vec::new();
        for got in join_all(racing).await {
            answers.push(ok("take", got)?);
        }
        let taken = answers
            .iter()
            .filter(|a| **a == PendingTake::Taken(r.clone()))
            .count();
        let refused = answers
            .iter()
            .filter(|a| **a == PendingTake::Unknown)
            .count();
        ensure!(
            taken == 1 && refused == 1,
            "two takes at once of one {k}: {answers:?}, not one Taken and one Unknown"
        );
    }
    Ok(())
}

/// After every handle is dropped and the store opened again, on new
/// handles, a held login is taken exactly, a held authorization keeps its
/// bind and stale mark, its key still answers `Exists`, and a row taken
/// before the restart stays taken.
async fn restart([a, b]: Handles, reopen: Reopen<dyn PendingStore>) -> Outcome {
    let held_login = login("held");
    created(&*a, login_key("held"), held_login.clone(), LIVE, "a login").await?;
    let mut held = authorization("held");
    created(
        &*b,
        authorization_key("held"),
        PendingRow::Authorization(held.clone()),
        LIVE,
        "an authorization",
    )
    .await?;
    let got = bind(&*a, authorization_key("held"), person("alice")).await?;
    ensure!(
        matches!(got, PendingBind::Bound(_)),
        "a bind before the restart: {got:?}"
    );
    let got = mark(&*b, authorization_key("held")).await?;
    ensure!(
        got == PendingMark::First,
        "a mark before the restart: {got:?}"
    );
    held.principal = Some(person("alice"));
    held.stale = true;
    created(&*a, login_key("taken"), login("taken"), LIVE, "a login").await?;
    taken_as(
        &*b,
        login_key("taken"),
        &login("taken"),
        "a login before the restart",
    )
    .await?;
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
    let got = put(
        &*c,
        authorization_key("held"),
        row(PendingKind::Authorization, "again"),
        LIVE,
    )
    .await?;
    ensure!(
        got == PendingPut::Exists,
        "a put under an authorization's key after the restart: {got:?}"
    );
    let got = mark(&*d, authorization_key("held")).await?;
    ensure!(
        got == PendingMark::Already,
        "a mark set before the restart, after it: {got:?}"
    );
    let got = bind(&*c, authorization_key("held"), person("alice")).await?;
    ensure!(
        got == PendingBind::Bound(held),
        "a bind to the person bound before the restart, after it: {got:?}"
    );
    taken_as(
        &*d,
        login_key("held"),
        &held_login,
        "a login after the restart",
    )
    .await?;
    unknown(
        &*c,
        login_key("taken"),
        "a login taken before the restart, after it",
    )
    .await
}
