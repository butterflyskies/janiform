//! [`PostgresWorkspaceStore`]: workspaces, their members and who may join
//! them on Postgres (ADR-0030), in schema version 8's tables. A call that
//! changes something is one Read Committed transaction ([`Mode::Write`]), and
//! so is a read that leaves out what has ended. Every other read answers from
//! one snapshot ([`Mode::Snapshot`]).
//!
//! Every answer, and the order of the refusals, is
//! [`crate::MemoryWorkspaceStore`]'s, but for what a read can miss, said last
//! here. What makes each call one step across connections is this:
//!
//! - **One workspace, one lock.** A change to a workspace first takes the
//!   advisory lock on it ([`Call::lock`]) and holds it until it ends. Under Read
//!   Committed each statement sees what was committed before it began, so
//!   every check after the lock sees all that the last holder did. The title
//!   is read by the next statement: a workspace with none was deleted, perhaps
//!   while this call waited. `create` takes no such lock, since no other call
//!   can see the workspace before it commits.
//! - **One person, one lock, for offers.** Only two calls use an offer:
//!   `accept_offer` spends one, and a `make_offer` can replace one. Both take an
//!   advisory lock on the person before their workspace's ([`LOCK_PERSON`]), and
//!   `offers_to` takes the same one shared ([`SHARE_PERSON`]). So while it reads,
//!   no offer to that person is added or used. The other changes to an offer
//!   don't take it: they only end one.
//! - **One person, one lock, for events.** A move of a person's generation, or
//!   of everyone's, first makes sure that its row is there and then locks it
//!   ([`Call::lock_generation`]). These are two statements, because one can't
//!   see a row that another call has inserted since it began. A receipt is for
//!   a target, so two calls with one receipt always meet at this lock, and
//!   neither looks for the receipt before it.
//! - **The clock is read late.** A change reads it after every row whose end it
//!   looks at is locked, and a read after it has every such row ([`Call::now`]).
//!   A call that read it before a wait would judge by a time that is past, and
//!   would write an end counted from it. It is `clock_timestamp()`, because
//!   `now()` is when the transaction began.
//! - **An invitation or an offer is found, its workspace is locked, and it is
//!   read again.** Whatever ended it while the call waited for the workspace
//!   is seen by the second read.
//! - **A row counts by its end,** and not by whether it is still in the table.
//!   Ended rows are swept by each `invite` or `make_offer` that succeeds and by
//!   each move of a generation, as the last thing it does, up to a bound
//!   ([`SWEPT_PER_CALL`]). A row that another call holds is skipped. So a sweep
//!   waits for nothing, and a call that has swept waits for nothing after it.
//! - **A row is swept under its workspace's lock,** shared. An `invitation` that
//!   finds no row has no workspace to wait for, so a row may go only when no
//!   change to its workspace is under way. A sweep therefore clears one
//!   workspace, that of the oldest ended row, and nothing if a change to it is
//!   under way ([`Call::sweep_workspace`]). A receipt is of no workspace, and no
//!   read looks at one.
//! - **A refusal leaves nothing.** A change that refuses, or answers that there
//!   was nothing to change, rolls back whole ([`End::RollBack`]). `make_offer`
//!   can then delete the offer it replaces before the insert that decides
//!   whether the new id is free.
//! - **The insert decides whether an id, a digest or a name is free,** since
//!   no lock covers two workspaces. A second insert of one waits for the first
//!   to end. An `invite` or a `make_offer` also looks for one that waits under
//!   the same id, before it deletes anything.
//!
//! **What waits for what.** A call waits for its locks in this order. A call that
//! waits for one therefore holds none that comes after it, and two calls can't
//! each wait for the other. There are two exceptions, said below.
//!
//! 1. A person's, or everyone's. For offers, `make_offer`, `accept_offer` and
//!    `offers_to` take it. For events, it is the only one before a receipt's row.
//! 2. A workspace's. No call waits for two.
//! 3. The rows of invitations, offers and receipts, in the order of their keys.
//!    One can be held by a sweep, which is the last thing its call does, or by
//!    another workspace's call that was given the same id or digest.
//! 4. The insert of an id, a digest or a name. It waits only for a call that has
//!    taken or freed the same one, and that call takes no lock of these kinds
//!    after it but the rows of offers that a `delete` still has to come to.
//!
//! The exceptions, and why each is safe:
//!
//! - A sweep locks a row before it tries that row's workspace, which can be a
//!   second one for its call. It waits for neither: it skips a row that is held,
//!   and if the workspace isn't free it sweeps nothing.
//! - `delete` locks the offers of its workspace in no order, and after it has
//!   freed the ids and digests of the invitations. Only a sweep, which waits for
//!   nothing, and a `make_offer` elsewhere can hold one of those offers. The
//!   `make_offer` wants only the one with its own id, so it never waits for
//!   another of them, and it wants no invitation. An `invite` elsewhere can want
//!   two of the invitations, by its digest and by its id, so `delete` first locks
//!   those in the order of their keys.
//!
//! **What a host that gives an id or digest twice can see.** `invite` and
//! `make_offer` read the clock before an insert that can wait for the other
//! call's. If that call rolls back, the new row's lifetime is counted from
//! before the wait, so it ends early by as much, and never late. If it commits
//! a row that has already ended, the answer is still `Exists`, and the same
//! call made again finds the ended row and replaces it.
//!
//! Such a call also deletes the ended row that it replaces, which can be another
//! workspace's, without that one's lock. An `invitation` that then finds no row
//! can leave it out while a change to that workspace, judged before the row's
//! end, is still under way.
//!
//! **What a read sees.** `access`, `history` and `freshness` look at no end.
//! Each answers from the snapshot that its first statement takes. It takes no
//! lock and reads no clock, so it waits for no call and no call waits for it. A
//! change is judged at the time it reads, and commits a little later. These
//! three can miss one that is between the two.
//!
//! `roster`, `invitation` and `offers_to` leave out what has ended. Each first
//! takes a lock, shared, and reads the clock after every row whose end it looks
//! at. Without the lock, a read just after an offer's end could show neither the
//! offer nor its guest, and an accept that was judged just before the end could
//! then succeed.
//!
//! `roster` and `invitation` take the lock of the one workspace they read from
//! ([`Call::share`]). When they read the clock no change to it is under way:
//! every one has committed, and is seen, or will read a later clock. Nothing they
//! look at under the lock can change, but that an ended row can be deleted.
//!
//! `offers_to` takes the lock of the person and of no workspace, however many
//! have an offer to them. That is enough, because no offer to them is being used
//! while it is held. If a sweep has deleted an offer's row, it held the offer's
//! workspace, so no accept was under way then either. But the workspaces can
//! change while it reads. So one statement reads the offers and all that decides
//! whether each is open ([`OFFERS_TO`]). With two statements, the list could show
//! an offer that was open at no moment. The clock is read before that statement
//! and after it. If an offer on the list ended between the two, the statement is
//! run again: an offer X can be withdrawn after the rows are read, and then an
//! offer Y end, and X without Y was never the list. It is also run again if the
//! second reading is before the first. If the clock is set back and forward again
//! between the two, neither reading shows it, and the list can then be that of no
//! moment.
//!
//! It waits for no other change, such as a withdrawal, a decline or a delete.
//! Until that has committed, the list shows the offer as it was.
//!
//! Reads hold these locks side by side. Postgres queues the calls that wait, so
//! a change waits for the reads that came before it, and those that come after
//! wait for the change. An `offers_to` keeps a new offer to its person waiting,
//! and their accept of one, and no other call. Each wait has the lock timeout as
//! its bound.
//!
//! What such a read says of one workspace says nothing of another. A roster of W
//! can show that an end has passed while a change to V, judged before that end,
//! can't be seen yet.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::{PgConnection, Postgres};

use crate::audit::Actor;
use crate::clock::Clock;
use crate::principal::{IssuerId, SubjectId};
use crate::sql_encode::workspaces::{self as encode, Key};
use crate::sql_encode::{join, limit, split, uncount};
use crate::workspaces::*;
use crate::BoxFut;

use super::{col, Db, Fail, Mode, PostgresError};

/// A [`WorkspaceStore`] on Postgres, made by
/// [`super::PostgresConfig::workspace_store`], on a pool of its own (ADR-0030
/// D127). It needs the features `postgres` and `workspaces`.
///
/// Its clock is the database's, so every instance of the host reads one
/// clock. A host cannot set another.
///
/// [`WorkspaceStore::roster`] and [`WorkspaceStore::invitation`] wait for a change
/// under way in the workspace they read from, and a change to it waits for them.
/// [`WorkspaceStore::offers_to`] waits only for a new offer to the same person and
/// for their accept of one, and these wait for it. It shows an offer as it was
/// while a withdrawal, a decline or a delete of it has not committed. A call that
/// waits past the lock timeout ([`super::PostgresConfig::with_lock_timeout`]) is an
/// error.
///
/// An invitation, an offer or a receipt that has run out counts for nothing
/// from that instant, and its row is deleted later, by best effort. Each
/// [`WorkspaceStore::invite`] that succeeds deletes ended invitations, and each
/// [`WorkspaceStore::make_offer`] that succeeds ended offers, of one workspace:
/// the one that has the oldest. If a change to that workspace is under way, it
/// deletes none. Each move of a generation deletes ended receipts. A call
/// deletes at most 100, the oldest first and none that another call holds, in
/// addition to any row that it replaces. So a row can outlast many such calls,
/// and if none comes, it stays.
pub struct PostgresWorkspaceStore {
    // Every field is private to this module, so only `new` and the
    // `#[cfg(test)]` `with_clock` can build one, and only `with_clock`
    // sets the clock.
    db: Db,
    /// `None`, the database's clock, but in janiform's own tests.
    clock: Option<Arc<dyn Clock>>,
}

impl PostgresWorkspaceStore {
    /// The store on `db`, on the database's clock.
    pub(super) fn new(db: Db) -> Self {
        Self { db, clock: None }
    }

    /// The store on `db`, reading `clock` in place of the database's, so a
    /// test puts a call at an exact instant without sleeping. Compiled into
    /// janiform's own tests only: a deployment cannot set it.
    #[cfg(test)]
    pub(super) fn with_clock(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            clock: Some(clock),
        }
    }
}

/// Shows nothing of what is held.
impl std::fmt::Debug for PostgresWorkspaceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresWorkspaceStore")
            .finish_non_exhaustive()
    }
}

fn workspace_error(e: PostgresError) -> WorkspaceStoreError {
    WorkspaceStoreError::Backend(Box::new(e))
}

/// How a call that did not fail ends its transaction.
#[derive(Debug)]
pub(super) enum End<T> {
    /// It made its change, which is committed with this answer.
    Commit(T),
    /// It refused, or found nothing to change: all it did is rolled back.
    RollBack(T),
}

use End::{Commit, RollBack};

type Ended<T> = Result<End<T>, Fail>;

/// Runs `$body`, a method of the [`Call`] `$call`, in one transaction of
/// `$store` for the operation `$op`, and ends it as the [`End`] says. The body
/// is run again whole if Postgres ends it with a serialization failure or a
/// deadlock.
macro_rules! change {
    ($store:expr, $op:literal, |$call:ident| $body:expr) => {{
        let (db, clock) = (&$store.db, $store.clock.as_deref());
        db.transact($op, Mode::Write, move |mut tx| async move {
            let answered = {
                let mut $call = Call {
                    c: &mut tx,
                    db,
                    clock,
                };
                match $body.await {
                    Ok(Commit(answer)) => Ok(answer),
                    Ok(RollBack(answer)) => $call.roll_back().await.map(|()| answer),
                    Err(fail) => Err(fail),
                }
            };
            (tx, answered)
        })
        .await
        .map_err(workspace_error)
    }};
}

/// Runs `$body`, a method of the [`Call`] `$call` that only reads, in one
/// transaction of `$mode`. In a `Snapshot` all of its statements see the same
/// instant. One that waits for a lock first is a `Write`, since a snapshot would
/// be from before the wait.
macro_rules! read {
    ($store:expr, $mode:ident, $op:literal, |$call:ident| $body:expr) => {{
        let (db, clock) = (&$store.db, $store.clock.as_deref());
        db.transact($op, Mode::$mode, move |mut tx| async move {
            let answered = {
                let mut $call = Call {
                    c: &mut tx,
                    db,
                    clock,
                };
                $body.await
            };
            (tx, answered)
        })
        .await
        .map_err(workspace_error)
    }};
}

impl WorkspaceStore for PostgresWorkspaceStore {
    fn create(
        &self,
        new: NewWorkspace,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceCreate, WorkspaceStoreError>> {
        Box::pin(async move {
            let (new, by) = (&new, &WorkspaceActor::from(&by));
            change!(self, "create", |call| call.create(new, by))
        })
    }

    fn delete(
        &self,
        workspace: WorkspaceId,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceDelete, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            change!(self, "delete", |call| call.delete(at, by))
        })
    }

    fn add_member(
        &self,
        workspace: WorkspaceId,
        member: WorkspaceMember,
        host: &'static str,
    ) -> BoxFut<'_, Result<MemberAdd, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, member) = (encode::workspace_key(&workspace), &member);
            let by = &WorkspaceActor::Host(host.to_owned());
            change!(self, "add_member", |call| call.add(at, member, by))
        })
    }

    fn set_grant(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        grant: WorkspaceGrant,
        by: Actor,
    ) -> BoxFut<'_, Result<GrantSet, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let (who, grant) = (&who, &grant);
            change!(self, "set_grant", |call| call.set_grant(at, who, grant, by))
        })
    }

    fn remove_member(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberRemove, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let who = &who;
            change!(self, "remove_member", |call| call.remove(at, who, by))
        })
    }

    fn set_rule(
        &self,
        workspace: WorkspaceId,
        rule: WorkspaceRule,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleSet, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let rule = &rule;
            change!(self, "set_rule", |call| call.set_rule(at, rule, by))
        })
    }

    fn remove_rule(
        &self,
        workspace: WorkspaceId,
        attribute: AttributeName,
        value: AttributeValue,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleRemove, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let rule = encode::rule_key(&attribute, &value);
            change!(self, "remove_rule", |call| call.remove_rule(at, rule, by))
        })
    }

    fn block(
        &self,
        workspace: WorkspaceId,
        block: WorkspaceBlock,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberBlock, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let block = &block;
            change!(self, "block", |call| call.block(at, block, by))
        })
    }

    fn unblock(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberUnblock, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let who = &who;
            change!(self, "unblock", |call| call.unblock(at, who, by))
        })
    }

    fn invite(
        &self,
        new: NewInvitation,
        by: Actor,
    ) -> BoxFut<'_, Result<InvitationPut, WorkspaceStoreError>> {
        Box::pin(async move {
            let (new, by) = (&new, &(&by).into());
            change!(self, "invite", |call| call.invite(new, by))
        })
    }

    fn invitation(
        &self,
        digest: InvitationDigest,
    ) -> BoxFut<'_, Result<Option<(Workspace, WorkspaceInvitation)>, WorkspaceStoreError>> {
        Box::pin(async move { read!(self, Write, "invitation", |call| call.invitation(digest)) })
    }

    fn accept_invitation(
        &self,
        digest: InvitationDigest,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>> {
        Box::pin(async move {
            let who = &who;
            change!(self, "accept_invitation", |call| call
                .accept_invitation(digest, who))
        })
    }

    fn withdraw_invitation(
        &self,
        workspace: WorkspaceId,
        id: InvitationId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let id = &id;
            change!(self, "withdraw_invitation", |call| call
                .withdraw_invitation(at, id, by))
        })
    }

    fn make_offer(
        &self,
        new: NewOffer,
        by: Actor,
    ) -> BoxFut<'_, Result<OfferPut, WorkspaceStoreError>> {
        Box::pin(async move {
            let (new, by) = (&new, &(&by).into());
            change!(self, "make_offer", |call| call.make_offer(new, by))
        })
    }

    fn offers_to(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Vec<(Workspace, WorkspaceOffer)>, WorkspaceStoreError>> {
        Box::pin(async move {
            let who = encode::person_key(&who);
            read!(self, Write, "offers_to", |call| call.offers_to(who))
        })
    }

    fn accept_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
        kind: MemberKind,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>> {
        Box::pin(async move {
            let (id, who) = (&id, &who);
            change!(self, "accept_offer", |call| call
                .accept_offer(id, who, kind))
        })
    }

    fn decline_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        Box::pin(async move {
            let (id, who) = (&id, &who);
            change!(self, "decline_offer", |call| call.decline_offer(id, who))
        })
    }

    fn withdraw_offer(
        &self,
        workspace: WorkspaceId,
        id: OfferId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, by) = (encode::workspace_key(&workspace), &(&by).into());
            let id = &id;
            change!(self, "withdraw_offer", |call| call
                .withdraw_offer(at, id, by))
        })
    }

    fn show_in_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<SearchShow, WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, who) = (encode::workspace_key(&workspace), encode::person_key(&who));
            change!(self, "show_in_searches", |call| call.show(at, who))
        })
    }

    fn hide_from_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>> {
        Box::pin(async move {
            let (at, who) = (encode::workspace_key(&workspace), encode::person_key(&who));
            change!(self, "hide_from_searches", |call| call.hide(at, who))
        })
    }

    fn access(
        &self,
        name: WorkspaceName,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceAccess, WorkspaceStoreError>> {
        Box::pin(async move {
            let (name, who) = (&name, encode::person_key(&who));
            read!(self, Snapshot, "access", |call| call.access(name, who))
        })
    }

    fn roster(
        &self,
        workspace: WorkspaceId,
    ) -> BoxFut<'_, Result<Option<WorkspaceRoster>, WorkspaceStoreError>> {
        Box::pin(async move {
            let at = encode::workspace_key(&workspace);
            read!(self, Write, "roster", |call| call.roster(at))
        })
    }

    fn history(
        &self,
        workspace: WorkspaceId,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<WorkspaceHistoryRow>, WorkspaceStoreError>> {
        Box::pin(async move {
            let at = encode::workspace_key(&workspace);
            read!(self, Snapshot, "history", |call| call
                .history(at, before, limit))
        })
    }

    fn freshness(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<AttributeFreshness, WorkspaceStoreError>> {
        Box::pin(async move {
            let who = encode::person_key(&who);
            read!(self, Snapshot, "freshness", |call| call.freshness(who))
        })
    }

    fn move_generation(
        &self,
        who: WorkspacePerson,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>> {
        Box::pin(async move {
            let (target, event) = (Target::Person(&who), event.as_ref());
            change!(self, "move_generation", |call| call.on_event(target, event))
        })
    }

    fn move_everyones_generation(
        &self,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>> {
        Box::pin(async move {
            let event = event.as_ref();
            change!(self, "move_everyones_generation", |call| call
                .on_event(Target::Everyone, event))
        })
    }

    fn raise_floors(
        &self,
        who: WorkspacePerson,
        names: BTreeSet<AttributeName>,
        revision: u64,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>> {
        Box::pin(async move {
            let (who, names) = (&who, &names);
            change!(self, "raise_floors", |call| call
                .raise_floors(who, names, revision))
        })
    }
}

// ----- Columns -----

fn utf8(bytes: Vec<u8>) -> Result<String, Fail> {
    String::from_utf8(bytes).map_err(|_| Fail::Decode("a text that is not UTF-8"))
}

/// Column `i` of `row`, a text kept as its UTF-8 bytes.
fn text(row: &PgRow, i: usize) -> Result<String, Fail> {
    utf8(col(row, i)?)
}

/// The person in columns `i` and `i + 1` of `row`.
fn person(row: &PgRow, i: usize) -> Result<WorkspacePerson, Fail> {
    Ok(WorkspacePerson {
        issuer: IssuerId::new(text(row, i)?),
        subject: SubjectId::new(text(row, i + 1)?),
    })
}

/// The grant in columns `i` and `i + 1` of `row`: `roles` and `manage`.
fn grant(row: &PgRow, i: usize) -> Result<WorkspaceGrant, Fail> {
    Ok(WorkspaceGrant {
        roles: encode::roles_of(col(row, i)?)?,
        manage: col(row, i + 1)?,
    })
}

/// The instant in columns `i` and `i + 1` of `row`.
fn instant(row: &PgRow, i: usize) -> Result<SystemTime, Fail> {
    Ok(join(col(row, i)?, col(row, i + 1)?)?)
}

/// The digest in column `i` of `row`.
fn digest(row: &PgRow, i: usize) -> Result<Key, Fail> {
    col::<&[u8]>(row, i)?
        .try_into()
        .map_err(|_| Fail::Decode("a digest that is not 32 bytes"))
}

/// The instant `lifetime` after `now`, as an `expires_s` and `expires_ns`.
fn end_of(now: SystemTime, lifetime: Duration) -> Result<(i64, i32), Fail> {
    let end = now
        .checked_add(lifetime)
        .ok_or(Fail::Decode("a lifetime past the clock's range"))?;
    Ok(split(end)?)
}

/// The columns [`workspace_of`] reads.
macro_rules! workspaces {
    ($rest:literal) => {
        concat!("SELECT id_h, id, name, title FROM $S.workspaces ", $rest)
    };
}

/// The workspace in the four columns from `i` of `row`, and its key, or `None`
/// for one that was deleted, whose row has no title.
fn workspace_of(row: &PgRow, i: usize) -> Result<Option<(Key, Workspace)>, Fail> {
    let Some(title) = col::<Option<Vec<u8>>>(row, i + 3)? else {
        return Ok(None);
    };
    let name: String = col(row, i + 2)?;
    let workspace = Workspace {
        id: WorkspaceId::new(text(row, i + 1)?),
        name: WorkspaceName::new(name).map_err(|_| Fail::Decode("a workspace's name"))?,
        title: utf8(title)?,
    };
    Ok(Some((digest(row, i)?, workspace)))
}

/// The columns [`member_of`] reads.
macro_rules! members {
    ($rest:literal) => {
        concat!(
            "SELECT issuer, subject, kind, roles, manage, label FROM $S.workspace_members ",
            $rest
        )
    };
}

fn member_of(row: &PgRow) -> Result<WorkspaceMember, Fail> {
    Ok(WorkspaceMember {
        who: person(row, 0)?,
        kind: encode::kind_of(col::<i16>(row, 2)?.into())?,
        grant: grant(row, 3)?,
        label: text(row, 5)?,
    })
}

/// Those who can manage the workspace `$1`, or the one that `$at` names: a
/// person, by their own grant, and not blocked (ADR-0030 D134).
macro_rules! managers {
    ($rest:literal) => {
        managers!("$1", $rest)
    };
    ($at:literal, $rest:literal) => {
        concat!(
            "SELECT m.person_h FROM $S.workspace_members m WHERE m.workspace_h = ",
            $at,
            " AND m.kind = 0 AND m.manage \
             AND NOT EXISTS (SELECT 1 FROM $S.workspace_blocks b \
             WHERE b.workspace_h = m.workspace_h AND b.person_h = m.person_h) ",
            $rest
        )
    };
}

/// The columns [`rule_of`] reads.
macro_rules! rules {
    ($rest:literal) => {
        concat!(
            "SELECT attribute, value, roles FROM $S.workspace_rules ",
            $rest
        )
    };
}

fn rule_of(row: &PgRow) -> Result<WorkspaceRule, Fail> {
    Ok(WorkspaceRule {
        attribute: AttributeName::new(text(row, 0)?),
        value: encode::value_of(col(row, 1)?)?,
        grant: WorkspaceGrant {
            roles: encode::roles_of(col(row, 2)?)?,
            manage: false,
        },
    })
}

/// The columns [`invitation_of`] reads, and the key of the workspace.
macro_rules! invitations {
    ($rest:literal) => {
        concat!(
            "SELECT id, roles, manage, label, actor, made_s, made_ns, expires_s, expires_ns, \
             workspace_h FROM $S.workspace_invitations ",
            $rest
        )
    };
}

/// An invitation of the workspace `of`.
fn invitation_of(row: &PgRow, of: &WorkspaceId) -> Result<WorkspaceInvitation, Fail> {
    Ok(WorkspaceInvitation {
        workspace: of.clone(),
        id: InvitationId::new(text(row, 0)?),
        grant: grant(row, 1)?,
        label: text(row, 3)?,
        made_by: encode::actor_of(col(row, 4)?)?,
        made_at: instant(row, 5)?,
        expires_at: instant(row, 7)?,
    })
}

/// The columns [`offer_of`] reads, the key of the workspace, and then `$more`.
macro_rules! offers {
    ($rest:literal) => {
        offers!("", $rest)
    };
    ($more:expr, $rest:literal) => {
        concat!(
            "SELECT o.id, o.issuer, o.subject, o.roles, o.manage, o.label, o.message, o.actor, \
             o.made_s, o.made_ns, o.expires_s, o.expires_ns, o.workspace_h",
            $more,
            " FROM $S.workspace_offers o ",
            $rest
        )
    };
}

/// The offers to the person `$1` in every workspace where they are no member and
/// not blocked, those that have ended too. After an offer's columns come its
/// workspace's, and the keys of all who can manage it. Whether its maker is one
/// of them is left to the caller, since the maker's key is not in the row.
const OFFERS_TO: &str = offers!(
    concat!(
        ", w.id_h, w.id, w.name, w.title, ARRAY(",
        managers!("o.workspace_h", ""),
        ")"
    ),
    "JOIN $S.workspaces w ON w.id_h = o.workspace_h WHERE o.person_h = $1 \
     AND NOT EXISTS (SELECT 1 FROM $S.workspace_blocks b \
     WHERE b.workspace_h = o.workspace_h AND b.person_h = o.person_h) \
     AND NOT EXISTS (SELECT 1 FROM $S.workspace_members m \
     WHERE m.workspace_h = o.workspace_h AND m.person_h = o.person_h)"
);

/// An offer of a place in the workspace `of`.
fn offer_of(row: &PgRow, of: &WorkspaceId) -> Result<WorkspaceOffer, Fail> {
    let message = col::<Option<Vec<u8>>>(row, 6)?.map(utf8).transpose()?;
    Ok(WorkspaceOffer {
        workspace: of.clone(),
        id: OfferId::new(text(row, 0)?),
        to: person(row, 1)?,
        grant: grant(row, 3)?,
        label: text(row, 5)?,
        message,
        made_by: encode::actor_of(col(row, 7)?)?,
        made_at: instant(row, 8)?,
        expires_at: instant(row, 10)?,
    })
}

/// The key of the advisory lock on the workspace `at`. The grant store and
/// `migrate` take their locks in the same space of one `bigint`, and the prefix
/// keeps this one apart from theirs.
fn workspace_lock(db: &Db, at: Key) -> i64 {
    db.schema.lock(&[&b"workspace\0"[..], &at].concat())
}

/// The two keys of the advisory lock on the person `who`, for offers: the
/// halves of 64 bits like those of [`workspace_lock`]. Postgres keeps the locks
/// of two `integer`s apart from those of one `bigint`, so no person's is ever
/// also a workspace's. If one could be, two calls could take the same two locks
/// in opposite orders.
fn person_lock(db: &Db, who: Key) -> [i32; 2] {
    let bits = db.schema.lock(&[&b"person\0"[..], &who].concat());
    let [a, b, c, d, e, f, g, h] = bits.to_be_bytes();
    [[a, b, c, d], [e, f, g, h]].map(i32::from_be_bytes)
}

/// `sql`, whose every value is a digest: `$1` is the first of `keys`, and so
/// on.
fn keyed<'q>(db: &Db, sql: &str, keys: &[Key]) -> Query<'q, Postgres, PgArguments> {
    keys.iter()
        .fold(sqlx::query(db.sql(sql)), |query, key| query.bind(*key))
}

/// The most rows one sweep deletes, the oldest first, so that a call that finds
/// very many ended rows doesn't have to delete them all within its statement
/// timeout.
pub(super) const SWEPT_PER_CALL: i64 = 100;

/// Deletes the receipts whose end is at or before (`$1`, `$2`), through the
/// index on it, but those another call holds.
pub(super) const SWEEP_RECEIPTS: &str = "DELETE FROM $S.event_receipts WHERE receipt_h IN \
     (SELECT receipt_h FROM $S.event_receipts WHERE (expires_s, expires_ns) <= ($1, $2) \
     ORDER BY expires_s, expires_ns LIMIT $3 FOR UPDATE SKIP LOCKED)";

/// The two statements that sweep a table of what workspaces have.
#[derive(Clone, Copy)]
pub(super) struct Sweep {
    /// Finds the workspace of the row that ended first, of those that ended at
    /// or before (`$1`, `$2`), and locks that row. A second call at the same time
    /// then finds another one, where both would clear the same.
    pub(super) oldest: &'static str,
    /// Deletes the rows of the workspace `$3` that ended by then, `$4` at most.
    /// `ARRAY` has Postgres find them once: a join could find them again for each
    /// row it looks at, and `SKIP LOCKED` would then go past the bound.
    pub(super) clear: &'static str,
}

macro_rules! sweep {
    ($table:literal, $key:literal) => {
        Sweep {
            oldest: concat!(
                "SELECT workspace_h FROM $S.",
                $table,
                " WHERE (expires_s, expires_ns) <= ($1, $2) \
                 ORDER BY expires_s, expires_ns LIMIT 1 FOR UPDATE SKIP LOCKED"
            ),
            clear: concat!(
                "DELETE FROM $S.",
                $table,
                " WHERE ",
                $key,
                " = ANY (ARRAY(SELECT ",
                $key,
                " FROM $S.",
                $table,
                " WHERE workspace_h = $3 AND (expires_s, expires_ns) <= ($1, $2) \
                 ORDER BY expires_s, expires_ns LIMIT $4 FOR UPDATE SKIP LOCKED))"
            ),
        }
    };
}

pub(super) const SWEEP_INVITATIONS: Sweep = sweep!("workspace_invitations", "digest");
pub(super) const SWEEP_OFFERS: Sweep = sweep!("workspace_offers", "id_h");

/// Whose generation a call moves.
#[derive(Clone, Copy)]
pub(super) enum Target<'a> {
    Person(&'a WorkspacePerson),
    Everyone,
}

/// One call, on the connection its transaction is open on.
pub(super) struct Call<'a> {
    pub(super) c: &'a mut PgConnection,
    pub(super) db: &'a Db,
    /// `None`, the database's clock, but in janiform's own tests.
    pub(super) clock: Option<&'a dyn Clock>,
}

impl Call<'_> {
    /// Undoes all the call did and lets go of its locks. [`Db::transact`]
    /// commits what a call that answers leaves, so an empty transaction takes
    /// this one's place.
    async fn roll_back(&mut self) -> Result<(), Fail> {
        sqlx::raw_sql("ROLLBACK AND CHAIN")
            .execute(&mut *self.c)
            .await?;
        Ok(())
    }

    /// The call's clock: a test's, or the database's at this statement.
    ///
    /// A change reads it once, after it has locked every row whose end it looks
    /// at. A read of one workspace reads it once, after it has read them, and
    /// [`Call::offers_to`] before and after it reads them. The epoch is `numeric`,
    /// which holds the microseconds exactly.
    pub(super) async fn now(&mut self) -> Result<SystemTime, Fail> {
        if let Some(clock) = self.clock {
            return Ok(clock.now());
        }
        let (s, ns): (i64, i32) = sqlx::query_as(
            "SELECT pg_catalog.floor(e)::bigint, \
             ((e - pg_catalog.floor(e)) * 1000000000)::integer \
             FROM (SELECT EXTRACT(epoch FROM pg_catalog.clock_timestamp()) AS e) AS t",
        )
        .fetch_one(&mut *self.c)
        .await?;
        Ok(join(s, ns)?)
    }

    // ----- Statements whose every value is a digest -----

    async fn one(&mut self, sql: &str, keys: &[Key]) -> Result<Option<PgRow>, Fail> {
        let query = keyed(self.db, sql, keys);
        Ok(query.fetch_optional(&mut *self.c).await?)
    }

    async fn all(&mut self, sql: &str, keys: &[Key]) -> Result<Vec<PgRow>, Fail> {
        Ok(keyed(self.db, sql, keys).fetch_all(&mut *self.c).await?)
    }

    /// Whether `sql` finds a row.
    async fn any(&mut self, sql: &str, keys: &[Key]) -> Result<bool, Fail> {
        Ok(self.one(sql, keys).await?.is_some())
    }

    /// How many rows `sql` changed.
    async fn run(&mut self, sql: &str, keys: &[Key]) -> Result<u64, Fail> {
        let done = keyed(self.db, sql, keys).execute(&mut *self.c).await?;
        Ok(done.rows_affected())
    }

    // ----- What is held -----

    /// Locks the workspace `at` until the call ends, and answers it as it is
    /// once locked: `None` if there is none, or if it was deleted, also while
    /// this waited. Every other call that changes the workspace takes this
    /// lock first, so what the statements after it read stays true.
    ///
    /// The lock is a statement of its own. One that also read the title would
    /// read it as it was before the wait.
    pub(super) async fn lock(&mut self, at: Key) -> Result<Option<Workspace>, Fail> {
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(workspace_lock(self.db, at))
            .execute(&mut *self.c)
            .await?;
        self.live(at).await
    }

    /// Waits for every change under way in the workspace `at`, and keeps the next
    /// ones waiting until the call ends. Other reads can hold the same lock
    /// beside it.
    async fn share(&mut self, at: Key) -> Result<(), Fail> {
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock_shared($1)")
            .bind(workspace_lock(self.db, at))
            .execute(&mut *self.c)
            .await?;
        Ok(())
    }

    /// Takes the lock on the person `who` until the call ends, with `sql`, which
    /// is [`LOCK_PERSON`] or [`SHARE_PERSON`]. It comes before any workspace's.
    async fn take_person(&mut self, sql: &'static str, who: Key) -> Result<(), Fail> {
        let [high, low] = person_lock(self.db, who);
        sqlx::query(sql)
            .bind(high)
            .bind(low)
            .execute(&mut *self.c)
            .await?;
        Ok(())
    }

    /// The workspace `at`: `None` if there is none, or if it was deleted.
    async fn live(&mut self, at: Key) -> Result<Option<Workspace>, Fail> {
        let sql = workspaces!("WHERE id_h = $1");
        let Some(row) = self.one(sql, &[at]).await? else {
            return Ok(None);
        };
        Ok(workspace_of(&row, 0)?.map(|(_, workspace)| workspace))
    }

    async fn blocked(&mut self, at: Key, who: Key) -> Result<bool, Fail> {
        let sql = "SELECT 1 FROM $S.workspace_blocks WHERE workspace_h = $1 AND person_h = $2";
        self.any(sql, &[at, who]).await
    }

    async fn member(&mut self, at: Key, who: Key) -> Result<Option<WorkspaceMember>, Fail> {
        let sql = members!("WHERE workspace_h = $1 AND person_h = $2");
        let row = self.one(sql, &[at, who]).await?;
        row.as_ref().map(member_of).transpose()
    }

    /// Whether `who` can manage the workspace and nobody else can.
    async fn is_last_manager(&mut self, at: Key, who: Key) -> Result<bool, Fail> {
        // Two are enough to know that there is another.
        match &self.all(managers!("LIMIT 2"), &[at]).await?[..] {
            [only] => Ok(digest(only, 0)? == who),
            _ => Ok(false),
        }
    }

    /// Whether `by` may let others in: the host, or someone who can manage.
    async fn may_let_in(&mut self, at: Key, by: &WorkspaceActor) -> Result<bool, Fail> {
        match by {
            WorkspaceActor::Host(_) => Ok(true),
            WorkspaceActor::Person(who) => {
                let sql = managers!("AND m.person_h = $2");
                self.any(sql, &[at, encode::person_key(who)]).await
            }
        }
    }

    async fn rule(&mut self, at: Key, rule: Key) -> Result<Option<WorkspaceRule>, Fail> {
        let sql = rules!("WHERE workspace_h = $1 AND rule_h = $2");
        let row = self.one(sql, &[at, rule]).await?;
        row.as_ref().map(rule_of).transpose()
    }

    async fn rules_of(&mut self, at: Key) -> Result<Vec<WorkspaceRule>, Fail> {
        let rows = self.all(rules!("WHERE workspace_h = $1"), &[at]).await?;
        rows.iter().map(rule_of).collect()
    }

    // ----- What a change writes -----

    /// Adds `change` to the history of the workspace, numbered after its last
    /// row. The caller holds the workspace's lock, so no other call takes the
    /// same number.
    async fn record(
        &mut self,
        at: Key,
        by: &WorkspaceActor,
        change: &WorkspaceChange,
        now: SystemTime,
    ) -> Result<(), Fail> {
        let when = split(now)?;
        sqlx::query(self.db.sql(
            "INSERT INTO $S.workspace_history (workspace_h, seq, at_s, at_ns, actor, change) \
             SELECT $1, coalesce(max(seq), 0) + 1, $2, $3, $4, $5 \
             FROM $S.workspace_history WHERE workspace_h = $1",
        ))
        .bind(at)
        .bind(when.0)
        .bind(when.1)
        .bind(encode::actor_text(by))
        .bind(encode::change_text(change))
        .execute(&mut *self.c)
        .await?;
        Ok(())
    }

    async fn insert_member(&mut self, at: Key, member: &WorkspaceMember) -> Result<(), Fail> {
        let kind = i16::try_from(encode::kind_column(member.kind)).expect("a kind is 0 or 1");
        sqlx::query(self.db.sql(
            "INSERT INTO $S.workspace_members \
             (workspace_h, person_h, issuer, subject, kind, roles, manage, label) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        ))
        .bind(at)
        .bind(encode::person_key(&member.who))
        .bind(member.who.issuer.as_str().as_bytes())
        .bind(member.who.subject.as_str().as_bytes())
        .bind(kind)
        .bind(encode::roles_text(&member.grant.roles))
        .bind(member.grant.manage)
        .bind(member.label.as_bytes())
        .execute(&mut *self.c)
        .await?;
        Ok(())
    }

    /// Holds a person's yes. One already held stays.
    async fn insert_yes(&mut self, at: Key, who: Key) -> Result<(), Fail> {
        let sql = "INSERT INTO $S.workspace_yeses (workspace_h, person_h) VALUES ($1, $2) \
                   ON CONFLICT (workspace_h, person_h) DO NOTHING";
        self.run(sql, &[at, who]).await?;
        Ok(())
    }

    /// Ends the yes of everyone whom nothing could let in any more: they are
    /// blocked, or they are no member and there is no rule (ADR-0030 D138).
    async fn end_lost_yeses(&mut self, at: Key) -> Result<(), Fail> {
        let sql = "DELETE FROM $S.workspace_yeses y WHERE y.workspace_h = $1 AND ( \
                   EXISTS (SELECT 1 FROM $S.workspace_blocks b \
                   WHERE b.workspace_h = $1 AND b.person_h = y.person_h) \
                   OR (NOT EXISTS (SELECT 1 FROM $S.workspace_rules r WHERE r.workspace_h = $1) \
                   AND NOT EXISTS (SELECT 1 FROM $S.workspace_members m \
                   WHERE m.workspace_h = $1 AND m.person_h = y.person_h)))";
        self.run(sql, &[at]).await?;
        Ok(())
    }

    /// Deletes receipts that have ended at `now`. It is the last statement of
    /// its call: it skips every row it would have to wait for, and the call
    /// waits for nothing while it holds the rows swept.
    pub(super) async fn sweep_receipts(&mut self, now: SystemTime) -> Result<(), Fail> {
        let at = split(now)?;
        sqlx::query(self.db.sql(SWEEP_RECEIPTS))
            .bind(at.0)
            .bind(at.1)
            .bind(SWEPT_PER_CALL)
            .execute(&mut *self.c)
            .await?;
        Ok(())
    }

    /// Deletes what has ended at `now` in the workspace that has the oldest such
    /// row, and nothing if a change to that workspace is under way. It is the
    /// last thing its call does, and like [`Call::sweep_receipts`] it waits for
    /// nothing.
    ///
    /// Once the lock is held, every change that was judged before `now` has
    /// committed, and those that come are judged later. So a read that doesn't
    /// find a row deleted here misses no change that used it.
    async fn sweep_workspace(&mut self, sweep: Sweep, now: SystemTime) -> Result<(), Fail> {
        let when = split(now)?;
        let oldest = sqlx::query(self.db.sql(sweep.oldest))
            .bind(when.0)
            .bind(when.1)
            .fetch_optional(&mut *self.c)
            .await?;
        let Some(row) = oldest else {
            return Ok(());
        };
        let at = digest(&row, 0)?;
        let free = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_xact_lock_shared($1)")
            .bind(workspace_lock(self.db, at))
            .fetch_one(&mut *self.c)
            .await?;
        if free {
            sqlx::query(self.db.sql(sweep.clear))
                .bind(when.0)
                .bind(when.1)
                .bind(at)
                .bind(SWEPT_PER_CALL)
                .execute(&mut *self.c)
                .await?;
        }
        Ok(())
    }

    // ----- The calls, in the trait's order -----

    /// The insert decides whether the id and the name are free: a second one
    /// waits for the first to end, and then adds nothing if that committed. No
    /// row of `workspaces` is ever deleted, so what stopped the insert is
    /// there for the lookup after it.
    pub(super) async fn create(
        &mut self,
        new: &NewWorkspace,
        by: &WorkspaceActor,
    ) -> Ended<WorkspaceCreate> {
        let NewWorkspace {
            workspace,
            manager,
            roles,
            label,
        } = new;
        let own = match by {
            WorkspaceActor::Person(who) if who != manager => {
                return Ok(RollBack(WorkspaceCreate::NotTheActor))
            }
            WorkspaceActor::Person(_) => true,
            WorkspaceActor::Host(_) => false,
        };
        let at = encode::workspace_key(&workspace.id);
        let made = sqlx::query(self.db.sql(
            "INSERT INTO $S.workspaces (id_h, id, name, title) VALUES ($1, $2, $3, $4) \
             ON CONFLICT DO NOTHING",
        ))
        .bind(at)
        .bind(workspace.id.as_str().as_bytes())
        .bind(workspace.name.as_str())
        .bind(workspace.title.as_bytes())
        .execute(&mut *self.c)
        .await?;
        if made.rows_affected() == 0 {
            let sql = "SELECT 1 FROM $S.workspaces WHERE id_h = $1";
            return Ok(RollBack(if self.any(sql, &[at]).await? {
                WorkspaceCreate::IdTaken
            } else {
                WorkspaceCreate::NameTaken
            }));
        }
        let now = self.now().await?;
        let member = WorkspaceMember {
            who: manager.clone(),
            kind: MemberKind::Person,
            grant: WorkspaceGrant {
                roles: roles.clone(),
                manage: true,
            },
            label: label.clone(),
        };
        self.insert_member(at, &member).await?;
        if own {
            self.insert_yes(at, encode::person_key(manager)).await?;
        }
        self.record(at, by, &WorkspaceChange::Made(member), now)
            .await?;
        Ok(Commit(WorkspaceCreate::Created))
    }

    /// Deletes all that is held of the workspace but its history and its row,
    /// which keeps the id and the name spent and loses the title.
    pub(super) async fn delete(&mut self, at: Key, by: &WorkspaceActor) -> Ended<WorkspaceDelete> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(WorkspaceDelete::NoWorkspace));
        }
        // A `DELETE` locks rows as it meets them. An `invite` in another
        // workspace that was given the digest of one of these and the id of
        // another locks both, in the order of the digests.
        let sql = "SELECT 1 FROM $S.workspace_invitations WHERE workspace_h = $1 \
                   ORDER BY digest FOR UPDATE";
        self.all(sql, &[at]).await?;
        for sql in [
            "UPDATE $S.workspaces SET title = NULL WHERE id_h = $1",
            "DELETE FROM $S.workspace_members WHERE workspace_h = $1",
            "DELETE FROM $S.workspace_rules WHERE workspace_h = $1",
            "DELETE FROM $S.workspace_blocks WHERE workspace_h = $1",
            "DELETE FROM $S.workspace_yeses WHERE workspace_h = $1",
            "DELETE FROM $S.workspace_invitations WHERE workspace_h = $1",
            "DELETE FROM $S.workspace_offers WHERE workspace_h = $1",
        ] {
            self.run(sql, &[at]).await?;
        }
        let now = self.now().await?;
        self.record(at, by, &WorkspaceChange::Deleted, now).await?;
        Ok(Commit(WorkspaceDelete::Deleted))
    }

    pub(super) async fn add(
        &mut self,
        at: Key,
        new: &WorkspaceMember,
        by: &WorkspaceActor,
    ) -> Ended<MemberAdd> {
        let who = encode::person_key(&new.who);
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(MemberAdd::NoWorkspace));
        }
        if self.blocked(at, who).await? {
            return Ok(RollBack(MemberAdd::Blocked));
        }
        if self.member(at, who).await?.is_some() {
            return Ok(RollBack(MemberAdd::AlreadyMember));
        }
        self.insert_member(at, new).await?;
        let change = WorkspaceChange::Joined {
            member: new.clone(),
            through: JoinedThrough::Host,
        };
        let now = self.now().await?;
        self.record(at, by, &change, now).await?;
        Ok(Commit(MemberAdd::Added))
    }

    pub(super) async fn set_grant(
        &mut self,
        at: Key,
        who: &WorkspacePerson,
        to: &WorkspaceGrant,
        by: &WorkspaceActor,
    ) -> Ended<GrantSet> {
        let person = encode::person_key(who);
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(GrantSet::NoWorkspace));
        }
        let Some(held) = self.member(at, person).await? else {
            return Ok(RollBack(GrantSet::NotAMember));
        };
        if held.grant == *to {
            return Ok(RollBack(GrantSet::Unchanged));
        }
        if !to.manage && self.is_last_manager(at, person).await? {
            return Ok(RollBack(GrantSet::LastManager));
        }
        sqlx::query(self.db.sql(
            "UPDATE $S.workspace_members SET roles = $3, manage = $4 \
             WHERE workspace_h = $1 AND person_h = $2",
        ))
        .bind(at)
        .bind(person)
        .bind(encode::roles_text(&to.roles))
        .bind(to.manage)
        .execute(&mut *self.c)
        .await?;
        let change = WorkspaceChange::GrantSet {
            who: who.clone(),
            from: held.grant,
            to: to.clone(),
        };
        let now = self.now().await?;
        self.record(at, by, &change, now).await?;
        Ok(Commit(GrantSet::Changed))
    }

    pub(super) async fn remove(
        &mut self,
        at: Key,
        who: &WorkspacePerson,
        by: &WorkspaceActor,
    ) -> Ended<MemberRemove> {
        let person = encode::person_key(who);
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(MemberRemove::NoWorkspace));
        }
        if self.member(at, person).await?.is_none() {
            return Ok(RollBack(MemberRemove::NotAMember));
        }
        if self.is_last_manager(at, person).await? {
            return Ok(RollBack(MemberRemove::LastManager));
        }
        for sql in [
            "DELETE FROM $S.workspace_members WHERE workspace_h = $1 AND person_h = $2",
            "DELETE FROM $S.workspace_offers WHERE workspace_h = $1 AND person_h = $2",
        ] {
            self.run(sql, &[at, person]).await?;
        }
        self.end_lost_yeses(at).await?;
        let now = self.now().await?;
        self.record(at, by, &WorkspaceChange::Removed(who.clone()), now)
            .await?;
        Ok(Commit(MemberRemove::Removed))
    }

    async fn set_rule(
        &mut self,
        at: Key,
        new: &WorkspaceRule,
        by: &WorkspaceActor,
    ) -> Ended<RuleSet> {
        let key = encode::rule_key(&new.attribute, &new.value);
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(RuleSet::NoWorkspace));
        }
        if new.grant.manage {
            return Ok(RollBack(RuleSet::GivesManage));
        }
        if self.rule(at, key).await?.as_ref() == Some(new) {
            return Ok(RollBack(RuleSet::Unchanged));
        }
        sqlx::query(self.db.sql(
            "INSERT INTO $S.workspace_rules (workspace_h, rule_h, attribute, value, roles) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (workspace_h, rule_h) DO UPDATE SET roles = EXCLUDED.roles",
        ))
        .bind(at)
        .bind(key)
        .bind(new.attribute.as_str().as_bytes())
        .bind(encode::value_text(&new.value))
        .bind(encode::roles_text(&new.grant.roles))
        .execute(&mut *self.c)
        .await?;
        let now = self.now().await?;
        self.record(at, by, &WorkspaceChange::RuleSet(new.clone()), now)
            .await?;
        Ok(Commit(RuleSet::Set))
    }

    async fn remove_rule(&mut self, at: Key, key: Key, by: &WorkspaceActor) -> Ended<RuleRemove> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(RuleRemove::NoWorkspace));
        }
        let Some(held) = self.rule(at, key).await? else {
            return Ok(RollBack(RuleRemove::NoRule));
        };
        let sql = "DELETE FROM $S.workspace_rules WHERE workspace_h = $1 AND rule_h = $2";
        self.run(sql, &[at, key]).await?;
        self.end_lost_yeses(at).await?;
        let now = self.now().await?;
        self.record(at, by, &WorkspaceChange::RuleRemoved(held), now)
            .await?;
        Ok(Commit(RuleRemove::Removed))
    }

    pub(super) async fn block(
        &mut self,
        at: Key,
        block: &WorkspaceBlock,
        by: &WorkspaceActor,
    ) -> Ended<MemberBlock> {
        let who = encode::person_key(&block.who);
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(MemberBlock::NoWorkspace));
        }
        if self.blocked(at, who).await? {
            return Ok(RollBack(MemberBlock::AlreadyBlocked));
        }
        if self.is_last_manager(at, who).await? {
            return Ok(RollBack(MemberBlock::LastManager));
        }
        sqlx::query(self.db.sql(
            "INSERT INTO $S.workspace_blocks (workspace_h, person_h, issuer, subject, label) \
             VALUES ($1, $2, $3, $4, $5)",
        ))
        .bind(at)
        .bind(who)
        .bind(block.who.issuer.as_str().as_bytes())
        .bind(block.who.subject.as_str().as_bytes())
        .bind(block.label.as_bytes())
        .execute(&mut *self.c)
        .await?;
        self.end_lost_yeses(at).await?;
        let now = self.now().await?;
        self.record(at, by, &WorkspaceChange::Blocked(block.clone()), now)
            .await?;
        Ok(Commit(MemberBlock::Blocked))
    }

    pub(super) async fn unblock(
        &mut self,
        at: Key,
        who: &WorkspacePerson,
        by: &WorkspaceActor,
    ) -> Ended<MemberUnblock> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(MemberUnblock::NoWorkspace));
        }
        let sql = "DELETE FROM $S.workspace_blocks WHERE workspace_h = $1 AND person_h = $2";
        if self.run(sql, &[at, encode::person_key(who)]).await? == 0 {
            return Ok(RollBack(MemberUnblock::NotBlocked));
        }
        let now = self.now().await?;
        self.record(at, by, &WorkspaceChange::Unblocked(who.clone()), now)
            .await?;
        Ok(Commit(MemberUnblock::Unblocked))
    }

    /// Whichever workspace's rows have the new digest or the new id are locked
    /// before the clock is read. One that waits is the refusal. The ended ones
    /// go, each by its own digest, so that a row another call has added since
    /// is left alone, for the insert to meet.
    pub(super) async fn invite(
        &mut self,
        new: &NewInvitation,
        by: &WorkspaceActor,
    ) -> Ended<InvitationPut> {
        let at = encode::workspace_key(&new.workspace);
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(InvitationPut::NoWorkspace));
        }
        if !self.may_let_in(at, by).await? {
            return Ok(RollBack(InvitationPut::MakerCannotManage));
        }
        if new.lifetime > INVITATION_LIFETIME {
            return Ok(RollBack(InvitationPut::TooLong));
        }
        let (secret, id) = (*new.digest.as_bytes(), encode::invitation_key(&new.id));
        let sql = "SELECT digest, expires_s, expires_ns FROM $S.workspace_invitations \
                   WHERE digest = $1 OR id_h = $2 ORDER BY digest FOR UPDATE";
        let held = self.all(sql, &[secret, id]).await?;
        let now = self.now().await?;
        for row in &held {
            if now < instant(row, 1)? {
                return Ok(RollBack(InvitationPut::Exists));
            }
        }
        for row in &held {
            let sql = "DELETE FROM $S.workspace_invitations WHERE digest = $1";
            self.run(sql, &[digest(row, 0)?]).await?;
        }
        let (made, expires) = (split(now)?, end_of(now, new.lifetime)?);
        let put = sqlx::query(self.db.sql(
            "INSERT INTO $S.workspace_invitations \
             (digest, id_h, id, workspace_h, roles, manage, label, actor, \
             made_s, made_ns, expires_s, expires_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT DO NOTHING",
        ))
        .bind(secret)
        .bind(id)
        .bind(new.id.as_str().as_bytes())
        .bind(at)
        .bind(encode::roles_text(&new.grant.roles))
        .bind(new.grant.manage)
        .bind(new.label.as_bytes())
        .bind(encode::actor_text(by))
        .bind(made.0)
        .bind(made.1)
        .bind(expires.0)
        .bind(expires.1)
        .execute(&mut *self.c)
        .await?;
        if put.rows_affected() == 0 {
            return Ok(RollBack(InvitationPut::Exists));
        }
        let change = WorkspaceChange::Invited {
            id: new.id.clone(),
            grant: new.grant.clone(),
            label: new.label.clone(),
        };
        self.record(at, by, &change, now).await?;
        self.sweep_workspace(SWEEP_INVITATIONS, now).await?;
        Ok(Commit(InvitationPut::Invited))
    }

    pub(super) async fn invitation(
        &mut self,
        secret: InvitationDigest,
    ) -> Result<Option<(Workspace, WorkspaceInvitation)>, Fail> {
        let secret = *secret.as_bytes();
        let Some(found) = self.one(FIND_INVITATION, &[secret]).await? else {
            return Ok(None);
        };
        let at = digest(&found, 0)?;
        self.share(at).await?;
        let Some(workspace) = self.live(at).await? else {
            return Ok(None);
        };
        let sql = invitations!("WHERE digest = $1 AND workspace_h = $2");
        let Some(row) = self.one(sql, &[secret, at]).await? else {
            return Ok(None);
        };
        let invitation = invitation_of(&row, &workspace.id)?;
        let open = self.may_let_in(at, &invitation.made_by).await?
            && self.now().await? < invitation.expires_at;
        Ok(open.then_some((workspace, invitation)))
    }

    /// Makes `new` one of the workspace `at`, let in by `made_by`, unless
    /// something forbids it, and spends what let them in with `spend`, whose
    /// one key is `spent`. The caller holds the workspace's lock and that row.
    async fn join(
        &mut self,
        (at, workspace): (Key, Workspace),
        made_by: &WorkspaceActor,
        new: WorkspaceMember,
        through: JoinedThrough,
        now: SystemTime,
        (spend, spent): (&str, Key),
    ) -> Ended<WorkspaceJoin> {
        let who = encode::person_key(&new.who);
        if !self.may_let_in(at, made_by).await? {
            return Ok(RollBack(WorkspaceJoin::MakerCannotManage));
        }
        if self.blocked(at, who).await? {
            return Ok(RollBack(WorkspaceJoin::Blocked));
        }
        if self.member(at, who).await?.is_some() {
            return Ok(RollBack(WorkspaceJoin::AlreadyMember));
        }
        self.run(spend, &[spent]).await?;
        self.insert_member(at, &new).await?;
        self.insert_yes(at, who).await?;
        let by = WorkspaceActor::Person(new.who.clone());
        let change = WorkspaceChange::Joined {
            member: new,
            through,
        };
        self.record(at, &by, &change, now).await?;
        Ok(Commit(WorkspaceJoin::Joined(workspace)))
    }

    /// The second read asks for the workspace too. If the digest is another
    /// workspace's by then, the invitation first found is gone.
    pub(super) async fn accept_invitation(
        &mut self,
        secret: InvitationDigest,
        who: &WorkspacePerson,
    ) -> Ended<WorkspaceJoin> {
        let secret = *secret.as_bytes();
        let Some(found) = self.one(FIND_INVITATION, &[secret]).await? else {
            return Ok(RollBack(WorkspaceJoin::Gone));
        };
        let at = digest(&found, 0)?;
        let Some(workspace) = self.lock(at).await? else {
            return Ok(RollBack(WorkspaceJoin::Gone));
        };
        let sql = invitations!("WHERE digest = $1 AND workspace_h = $2 FOR UPDATE");
        let Some(row) = self.one(sql, &[secret, at]).await? else {
            return Ok(RollBack(WorkspaceJoin::Gone));
        };
        let held = invitation_of(&row, &workspace.id)?;
        let now = self.now().await?;
        if held.expires_at <= now {
            return Ok(RollBack(WorkspaceJoin::Gone));
        }
        let new = WorkspaceMember {
            who: who.clone(),
            kind: MemberKind::Person,
            grant: held.grant,
            label: held.label,
        };
        let through = JoinedThrough::Invitation(held.id);
        let spend = "DELETE FROM $S.workspace_invitations WHERE digest = $1";
        self.join(
            (at, workspace),
            &held.made_by,
            new,
            through,
            now,
            (spend, secret),
        )
        .await
    }

    pub(super) async fn withdraw_invitation(
        &mut self,
        at: Key,
        id: &InvitationId,
        by: &WorkspaceActor,
    ) -> Ended<Withdraw> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(Withdraw::Gone));
        }
        let key = encode::invitation_key(id);
        let sql = "SELECT expires_s, expires_ns FROM $S.workspace_invitations \
                   WHERE id_h = $1 AND workspace_h = $2 FOR UPDATE";
        let held = self.one(sql, &[key, at]).await?;
        let now = self.now().await?;
        match &held {
            Some(row) if now < instant(row, 0)? => {}
            _ => return Ok(RollBack(Withdraw::Gone)),
        }
        let sql = "DELETE FROM $S.workspace_invitations WHERE id_h = $1";
        self.run(sql, &[key]).await?;
        let change = WorkspaceChange::InvitationWithdrawn(id.clone());
        self.record(at, by, &change, now).await?;
        Ok(Commit(Withdraw::Withdrawn))
    }

    /// Two rows can matter: the one with the new id, whosever it is, and the
    /// one that waits for the same person here. Both are locked before the
    /// clock is read, in the order of their ids. The ended ones go, and so
    /// does the one replaced, each by its own id, so that a row another call
    /// has added since is left alone, for the insert to meet. If it does, the
    /// call rolls back, and the offer it had replaced waits as before.
    pub(super) async fn make_offer(
        &mut self,
        new: &NewOffer,
        by: &WorkspaceActor,
    ) -> Ended<OfferPut> {
        let at = encode::workspace_key(&new.workspace);
        let (id, to) = (encode::offer_key(&new.id), encode::person_key(&new.to));
        self.take_person(LOCK_PERSON, to).await?;
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(OfferPut::NoWorkspace));
        }
        if !self.may_let_in(at, by).await? {
            return Ok(RollBack(OfferPut::MakerCannotManage));
        }
        if new.lifetime > INVITATION_LIFETIME {
            return Ok(RollBack(OfferPut::TooLong));
        }
        let sql = "SELECT id_h, id, expires_s, expires_ns FROM $S.workspace_offers \
                   WHERE id_h = $1 OR (workspace_h = $2 AND person_h = $3) \
                   ORDER BY id_h FOR UPDATE";
        let held = self.all(sql, &[id, at, to]).await?;
        let now = self.now().await?;
        let mut replaced = None;
        for row in &held {
            if instant(row, 2)? <= now {
                continue;
            }
            if digest(row, 0)? == id {
                return Ok(RollBack(OfferPut::Exists));
            }
            replaced = Some(OfferId::new(text(row, 1)?));
        }
        if self.blocked(at, to).await? {
            return Ok(RollBack(OfferPut::Blocked));
        }
        if self.member(at, to).await?.is_some() {
            return Ok(RollBack(OfferPut::AlreadyMember));
        }
        for row in &held {
            self.delete_offer(digest(row, 0)?).await?;
        }
        let (made, expires) = (split(now)?, end_of(now, new.lifetime)?);
        let put = sqlx::query(self.db.sql(
            "INSERT INTO $S.workspace_offers \
             (id_h, id, workspace_h, person_h, issuer, subject, roles, manage, label, message, \
             actor, made_s, made_ns, expires_s, expires_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
             ON CONFLICT DO NOTHING",
        ))
        .bind(id)
        .bind(new.id.as_str().as_bytes())
        .bind(at)
        .bind(to)
        .bind(new.to.issuer.as_str().as_bytes())
        .bind(new.to.subject.as_str().as_bytes())
        .bind(encode::roles_text(&new.grant.roles))
        .bind(new.grant.manage)
        .bind(new.label.as_bytes())
        .bind(new.message.as_ref().map(String::as_bytes))
        .bind(encode::actor_text(by))
        .bind(made.0)
        .bind(made.1)
        .bind(expires.0)
        .bind(expires.1)
        .execute(&mut *self.c)
        .await?;
        if put.rows_affected() == 0 {
            return Ok(RollBack(OfferPut::Exists));
        }
        let change = WorkspaceChange::Offered {
            id: new.id.clone(),
            to: new.to.clone(),
            grant: new.grant.clone(),
            label: new.label.clone(),
            replaced: replaced.clone(),
        };
        self.record(at, by, &change, now).await?;
        self.sweep_workspace(SWEEP_OFFERS, now).await?;
        Ok(Commit(OfferPut::Offered { replaced }))
    }

    /// The person's lock is a statement of its own, so that the next one sees an
    /// offer that was made or used while this waited.
    pub(super) async fn offers_to(
        &mut self,
        who: Key,
    ) -> Result<Vec<(Workspace, WorkspaceOffer)>, Fail> {
        self.take_person(SHARE_PERSON, who).await?;
        let mut before = self.now().await?;
        // If an open offer ended between the two readings, another change can
        // have come before that end and after the rows, and the rest of the rows
        // would then be the list of no moment. The same goes for a clock that was
        // set back between them: an offer left out as ended is open again. So all
        // of it is read again. That ends by itself: while the person is held no
        // offer to them is added, so each pass after the first is for an end that
        // no later pass can cross, or for one more step back of the clock.
        loop {
            let open = self.open_offers(who, before).await?;
            let after = self.now().await?;
            let crossed = open.iter().any(|(_, offer)| offer.expires_at <= after);
            if before <= after && !crossed {
                return Ok(open);
            }
            before = after;
        }
    }

    /// The offers that `who` could accept, from one statement, but for those that
    /// had ended at `before`.
    async fn open_offers(
        &mut self,
        who: Key,
        before: SystemTime,
    ) -> Result<Vec<(Workspace, WorkspaceOffer)>, Fail> {
        let mut open = Vec::new();
        for row in &self.all(OFFERS_TO, &[who]).await? {
            if instant(row, 10)? <= before {
                continue;
            }
            let Some((_, workspace)) = workspace_of(row, 13)? else {
                continue;
            };
            let offer = offer_of(row, &workspace.id)?;
            let maker_may = match &offer.made_by {
                WorkspaceActor::Host(_) => true,
                WorkspaceActor::Person(maker) => {
                    col::<Vec<Key>>(row, 17)?.contains(&encode::person_key(maker))
                }
            };
            if maker_may {
                open.push((workspace, offer));
            }
        }
        Ok(open)
    }

    /// Finds the offer `id` made to `who`, locks its workspace, and locks and
    /// reads the offer again by the same id, workspace and person. Answers it
    /// with the workspace and the clock, if it still waits. If a new offer
    /// replaced it while this waited, it is gone, and the new one is not read.
    async fn waiting_offer(
        &mut self,
        id: &OfferId,
        who: &WorkspacePerson,
    ) -> Result<Option<(Key, Workspace, WorkspaceOffer, SystemTime)>, Fail> {
        let (key, to) = (encode::offer_key(id), encode::person_key(who));
        let sql = "SELECT workspace_h FROM $S.workspace_offers WHERE id_h = $1 AND person_h = $2";
        let Some(found) = self.one(sql, &[key, to]).await? else {
            return Ok(None);
        };
        let at = digest(&found, 0)?;
        let Some(workspace) = self.lock(at).await? else {
            return Ok(None);
        };
        let sql = offers!("WHERE id_h = $1 AND workspace_h = $2 AND person_h = $3 FOR UPDATE");
        let Some(row) = self.one(sql, &[key, at, to]).await? else {
            return Ok(None);
        };
        let offer = offer_of(&row, &workspace.id)?;
        let now = self.now().await?;
        Ok((now < offer.expires_at).then_some((at, workspace, offer, now)))
    }

    pub(super) async fn accept_offer(
        &mut self,
        id: &OfferId,
        who: &WorkspacePerson,
        kind: MemberKind,
    ) -> Ended<WorkspaceJoin> {
        self.take_person(LOCK_PERSON, encode::person_key(who))
            .await?;
        let Some((at, workspace, held, now)) = self.waiting_offer(id, who).await? else {
            return Ok(RollBack(WorkspaceJoin::Gone));
        };
        let new = WorkspaceMember {
            who: who.clone(),
            kind,
            grant: held.grant,
            label: held.label,
        };
        let through = JoinedThrough::Offer(held.id);
        let spend = (DELETE_OFFER, encode::offer_key(id));
        self.join((at, workspace), &held.made_by, new, through, now, spend)
            .await
    }

    async fn delete_offer(&mut self, id: Key) -> Result<(), Fail> {
        self.run(DELETE_OFFER, &[id]).await?;
        Ok(())
    }

    pub(super) async fn decline_offer(
        &mut self,
        id: &OfferId,
        who: &WorkspacePerson,
    ) -> Ended<Withdraw> {
        let Some((at, _, _, now)) = self.waiting_offer(id, who).await? else {
            return Ok(RollBack(Withdraw::Gone));
        };
        self.delete_offer(encode::offer_key(id)).await?;
        let by = WorkspaceActor::Person(who.clone());
        self.record(at, &by, &WorkspaceChange::OfferDeclined(id.clone()), now)
            .await?;
        Ok(Commit(Withdraw::Withdrawn))
    }

    pub(super) async fn withdraw_offer(
        &mut self,
        at: Key,
        id: &OfferId,
        by: &WorkspaceActor,
    ) -> Ended<Withdraw> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(Withdraw::Gone));
        }
        let key = encode::offer_key(id);
        let sql = "SELECT expires_s, expires_ns FROM $S.workspace_offers \
                   WHERE id_h = $1 AND workspace_h = $2 FOR UPDATE";
        let held = self.one(sql, &[key, at]).await?;
        let now = self.now().await?;
        match &held {
            Some(row) if now < instant(row, 0)? => {}
            _ => return Ok(RollBack(Withdraw::Gone)),
        }
        self.delete_offer(key).await?;
        self.record(at, by, &WorkspaceChange::OfferWithdrawn(id.clone()), now)
            .await?;
        Ok(Commit(Withdraw::Withdrawn))
    }

    async fn show(&mut self, at: Key, who: Key) -> Ended<SearchShow> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(SearchShow::NoWorkspace));
        }
        let sql = "SELECT 1 WHERE EXISTS \
                   (SELECT 1 FROM $S.workspace_rules WHERE workspace_h = $1) \
                   OR EXISTS (SELECT 1 FROM $S.workspace_members \
                   WHERE workspace_h = $1 AND person_h = $2)";
        if self.blocked(at, who).await? || !self.any(sql, &[at, who]).await? {
            return Ok(RollBack(SearchShow::NoWayIn));
        }
        self.insert_yes(at, who).await?;
        Ok(Commit(SearchShow::Shown))
    }

    async fn hide(&mut self, at: Key, who: Key) -> Ended<()> {
        if self.lock(at).await?.is_none() {
            return Ok(RollBack(()));
        }
        let sql = "DELETE FROM $S.workspace_yeses WHERE workspace_h = $1 AND person_h = $2";
        self.run(sql, &[at, who]).await?;
        Ok(Commit(()))
    }

    async fn access(&mut self, name: &WorkspaceName, who: Key) -> Result<WorkspaceAccess, Fail> {
        let row = sqlx::query(self.db.sql(workspaces!("WHERE name = $1")))
            .bind(name.as_str())
            .fetch_optional(&mut *self.c)
            .await?;
        let named = row
            .as_ref()
            .map(|row| workspace_of(row, 0))
            .transpose()?
            .flatten();
        let standing = match named {
            None => WorkspaceStanding::NoWorkspace,
            Some((at, workspace)) if self.blocked(at, who).await? => {
                WorkspaceStanding::Blocked(workspace)
            }
            Some((at, workspace)) => {
                let yes = "SELECT 1 FROM $S.workspace_yeses \
                           WHERE workspace_h = $1 AND person_h = $2";
                WorkspaceStanding::Open {
                    workspace,
                    member: self.member(at, who).await?,
                    rules: self.rules_of(at).await?,
                    in_searches: self.any(yes, &[at, who]).await?,
                }
            }
        };
        Ok(WorkspaceAccess {
            standing,
            freshness: self.freshness(who).await?,
        })
    }

    pub(super) async fn roster(&mut self, at: Key) -> Result<Option<WorkspaceRoster>, Fail> {
        self.share(at).await?;
        let Some(workspace) = self.live(at).await? else {
            return Ok(None);
        };
        let members = self.all(members!("WHERE workspace_h = $1"), &[at]).await?;
        let rules = self.rules_of(at).await?;
        let sql = "SELECT issuer, subject, label FROM $S.workspace_blocks WHERE workspace_h = $1";
        let blocks = self.all(sql, &[at]).await?;
        let sql = invitations!("WHERE workspace_h = $1");
        let invitations = self.all(sql, &[at]).await?;
        let offers = self.all(offers!("WHERE workspace_h = $1"), &[at]).await?;
        let now = self.now().await?;
        let block_of = |row: &PgRow| {
            Ok(WorkspaceBlock {
                who: person(row, 0)?,
                label: text(row, 2)?,
            })
        };
        let mut roster = WorkspaceRoster {
            members: members.iter().map(member_of).collect::<Result<_, _>>()?,
            rules,
            blocks: blocks.iter().map(block_of).collect::<Result<_, Fail>>()?,
            invitations: invitations
                .iter()
                .map(|row| invitation_of(row, &workspace.id))
                .collect::<Result<_, _>>()?,
            offers: offers
                .iter()
                .map(|row| offer_of(row, &workspace.id))
                .collect::<Result<_, _>>()?,
            workspace,
        };
        roster.invitations.retain(|i| now < i.expires_at);
        roster.offers.retain(|o| now < o.expires_at);
        Ok(Some(roster))
    }

    async fn history(
        &mut self,
        at: Key,
        before: Option<u64>,
        most: usize,
    ) -> Result<Vec<WorkspaceHistoryRow>, Fail> {
        let before = before.map_or(i64::MAX, |n| i64::try_from(n).unwrap_or(i64::MAX));
        let rows = sqlx::query(self.db.sql(
            "SELECT seq, at_s, at_ns, actor, change FROM $S.workspace_history \
             WHERE workspace_h = $1 AND seq < $2 ORDER BY seq DESC LIMIT $3",
        ))
        .bind(at)
        .bind(before)
        .bind(limit(most))
        .fetch_all(&mut *self.c)
        .await?;
        let row_of = |row: &PgRow| {
            Ok(WorkspaceHistoryRow {
                seq: uncount(col(row, 0)?)?,
                at: instant(row, 1)?,
                by: encode::actor_of(col(row, 3)?)?,
                change: encode::change_of(col(row, 4)?)?,
            })
        };
        rows.iter().map(row_of).collect()
    }

    async fn freshness(&mut self, who: Key) -> Result<AttributeFreshness, Fail> {
        let sql = "SELECT generation FROM $S.attribute_generations WHERE person_h = $1";
        let person = match self.one(sql, &[who]).await? {
            None => 0,
            Some(row) => encode::unordered(col(&row, 0)?),
        };
        let sql = "SELECT generation FROM $S.everyones_generation WHERE id = 1";
        let everyone = self.one(sql, &[]).await?.ok_or(Fail::Decode(
            "everyone's generation, whose row schema version 8 makes",
        ))?;
        let sql = "SELECT attribute, revision FROM $S.attribute_floors WHERE person_h = $1";
        let floors = self.all(sql, &[who]).await?;
        let floor_of = |row: &PgRow| {
            let name = AttributeName::new(text(row, 0)?);
            Ok((name, encode::unordered(col(row, 1)?)))
        };
        Ok(AttributeFreshness {
            person,
            everyone: encode::unordered(col(&everyone, 0)?),
            floors: floors.iter().map(floor_of).collect::<Result<_, Fail>>()?,
        })
    }

    /// Locks the target's generation until the call ends, and makes its row
    /// first, at 0, if there is none. The insert waits for another call's
    /// insert of the same row, and the second statement then sees what that
    /// one committed, which the first can't.
    async fn lock_generation(&mut self, target: Target<'_>) -> Result<(), Fail> {
        let (make, lock, keys) = match target {
            Target::Person(who) => (
                "INSERT INTO $S.attribute_generations (generation, person_h) VALUES ($1, $2) \
                 ON CONFLICT DO NOTHING",
                "SELECT 1 FROM $S.attribute_generations WHERE person_h = $1 FOR NO KEY UPDATE",
                vec![encode::person_key(who)],
            ),
            Target::Everyone => (
                "INSERT INTO $S.everyones_generation (generation, id) VALUES ($1, 1) \
                 ON CONFLICT DO NOTHING",
                "SELECT 1 FROM $S.everyones_generation WHERE id = 1 FOR NO KEY UPDATE",
                vec![],
            ),
        };
        let make = sqlx::query(self.db.sql(make)).bind(encode::ordered(0));
        keys.iter()
            .fold(make, |query, key| query.bind(*key))
            .execute(&mut *self.c)
            .await?;
        match self.one(lock, &keys).await? {
            Some(_) => Ok(()),
            None => Err(Fail::Decode("a generation that has a row")),
        }
    }

    /// Moves the target's generation, unless a receipt for the event and the
    /// target is held, and holds theirs. The target's lock comes first: only
    /// a call that holds it adds a receipt for the target, so one not found
    /// after it stays away.
    pub(super) async fn on_event(
        &mut self,
        target: Target<'_>,
        event: Option<&EventReceipt>,
    ) -> Ended<AttributesChange> {
        self.lock_generation(target).await?;
        let now = match event {
            None => self.now().await?,
            Some(EventReceipt { event, lifetime }) => {
                let who = match target {
                    Target::Person(who) => Some(who),
                    Target::Everyone => None,
                };
                let key = encode::receipt_key(event, who);
                let sql = "SELECT expires_s, expires_ns FROM $S.event_receipts \
                           WHERE receipt_h = $1 FOR UPDATE";
                let held = self.one(sql, &[key]).await?;
                let now = self.now().await?;
                if let Some(row) = &held {
                    if now < instant(row, 0)? {
                        return Ok(RollBack(AttributesChange::Repeat));
                    }
                    let sql = "DELETE FROM $S.event_receipts WHERE receipt_h = $1";
                    self.run(sql, &[key]).await?;
                }
                let expires = end_of(now, *lifetime)?;
                let (issuer, subject) =
                    who.map_or(("", ""), |w| (w.issuer.as_str(), w.subject.as_str()));
                sqlx::query(self.db.sql(
                    "INSERT INTO $S.event_receipts \
                     (receipt_h, source, event_id, target_kind, issuer, subject, \
                     expires_s, expires_ns) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                ))
                .bind(key)
                .bind(event.source.as_bytes())
                .bind(event.id.as_bytes())
                .bind(i16::from(who.is_none()))
                .bind(issuer.as_bytes())
                .bind(subject.as_bytes())
                .bind(expires.0)
                .bind(expires.1)
                .execute(&mut *self.c)
                .await?;
                now
            }
        };
        let last = encode::ordered(u64::MAX);
        let moved = match target {
            Target::Person(who) => sqlx::query(self.db.sql(
                "UPDATE $S.attribute_generations SET generation = generation + 1 \
                 WHERE generation < $1 AND person_h = $2",
            ))
            .bind(last)
            .bind(encode::person_key(who)),
            Target::Everyone => sqlx::query(self.db.sql(
                "UPDATE $S.everyones_generation SET generation = generation + 1 \
                 WHERE generation < $1 AND id = 1",
            ))
            .bind(last),
        };
        if moved.execute(&mut *self.c).await?.rows_affected() != 1 {
            return Err(Fail::Decode("a generation that can move up by one"));
        }
        self.sweep_receipts(now).await?;
        Ok(Commit(AttributesChange::Applied))
    }

    /// Raises each floor, in the order of the names' digests, under the
    /// person's lock.
    async fn raise_floors(
        &mut self,
        who: &WorkspacePerson,
        names: &BTreeSet<AttributeName>,
        revision: u64,
    ) -> Ended<()> {
        self.lock_generation(Target::Person(who)).await?;
        let who = encode::person_key(who);
        let by_digest: BTreeMap<Key, &AttributeName> = names
            .iter()
            .map(|name| (encode::attribute_key(name), name))
            .collect();
        for (key, name) in by_digest {
            sqlx::query(self.db.sql(
                "INSERT INTO $S.attribute_floors AS held \
                 (person_h, attribute_h, attribute, revision) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (person_h, attribute_h) DO UPDATE SET revision = EXCLUDED.revision \
                 WHERE EXCLUDED.revision > held.revision",
            ))
            .bind(who)
            .bind(key)
            .bind(name.as_str().as_bytes())
            .bind(encode::ordered(revision))
            .execute(&mut *self.c)
            .await?;
        }
        Ok(Commit(()))
    }
}

const FIND_INVITATION: &str = "SELECT workspace_h FROM $S.workspace_invitations WHERE digest = $1";

/// For the two calls that add or use an offer to the person.
const LOCK_PERSON: &str = "SELECT pg_catalog.pg_advisory_xact_lock($1, $2)";

/// For a read of the offers to the person, beside other such reads.
const SHARE_PERSON: &str = "SELECT pg_catalog.pg_advisory_xact_lock_shared($1, $2)";

const DELETE_OFFER: &str = "DELETE FROM $S.workspace_offers WHERE id_h = $1";
