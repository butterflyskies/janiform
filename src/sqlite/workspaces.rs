//! [`SqliteWorkspaceStore`]: workspaces, their members and who may join them
//! in the SQLite file (ADR-0030), every [`WorkspaceStore`] call one `BEGIN
//! IMMEDIATE` transaction on the file's one connection (ADR-0019 D79, D80),
//! in schema version 8's tables.
//!
//! Each step mirrors [`crate::MemoryWorkspaceStore`]'s, its checks in the
//! same order, so the two answer alike. Calls run one at a time, so a check
//! and the write it guards are one step by construction, and so are a change,
//! its history row and its event's receipt. A call that is refused commits
//! what it did before the refusal, which is at most to delete the expired; a
//! call that fails is rolled back whole.
//!
//! A generation and a floor are moved by one statement each, which adds or
//! compares in SQL. They are kept so that this holds over the whole range of
//! a `u64` ([`encode::ordered`]), and a generation at the end of it is
//! refused before SQL could make it a `REAL`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sqlx::sqlite::SqliteRow;
use sqlx::SqliteConnection;

use crate::audit::Actor;
use crate::clock::{Clock, SystemClock};
use crate::principal::{IssuerId, SubjectId};
use crate::sql_encode::workspaces::{self as encode, Key};
use crate::sql_encode::{join, limit, split};
use crate::workspaces::*;
use crate::BoxFut;

use super::{col, Db, Fail, SqliteError};

/// Runs `$body`, a future made from `$c`, the call's connection, in one
/// transaction of the store's [`Db`], `$db`, for the operation `$op`. The
/// body is made inside the transaction, so a clock read in its arguments
/// is read after `BEGIN IMMEDIATE` has taken the file's write lock.
macro_rules! call {
    ($db:ident, $op:literal, |$c:ident| $body:expr) => {{
        let $db: &Db = $db;
        $db.transact($op, move |mut tx| async move {
            let answered = {
                let $c: &mut SqliteConnection = &mut tx;
                $body.await
            };
            (tx, answered)
        })
        .await
        .map_err(workspace_error)
    }};
}

/// A [`WorkspaceStore`] in the SQLite file, made by
/// [`super::SqliteStore::workspace_store`], on the file's one connection
/// (ADR-0030 D127; ADR-0019 D79). It needs the features `sqlite` and
/// `workspaces`.
///
/// Its clock is the machine's ([`SystemClock`]), as the pending store's is:
/// the file is held by one process at a time, on the machine that holds it.
/// A host cannot set another.
///
/// An invitation, an offer or a receipt that has run out counts for nothing
/// from that instant, and its row is deleted later: invitations at the next
/// [`WorkspaceStore::invite`], offers at the next
/// [`WorkspaceStore::make_offer`], and receipts at the next call that moves a
/// generation.
pub struct SqliteWorkspaceStore {
    // Every field is private to this module, so only `new` and the
    // `#[cfg(test)]` `with_clock` can build one, and only `with_clock`
    // sets the clock.
    db: Db,
    /// The machine's clock, but in janiform's own tests.
    clock: Arc<dyn Clock>,
}

impl SqliteWorkspaceStore {
    /// The store on `db`, on the machine's clock.
    pub(super) fn new(db: Db) -> Self {
        Self {
            db,
            clock: Arc::new(SystemClock),
        }
    }

    /// The store on `db`, reading `clock` in place of the machine's, so a
    /// test puts a call at an exact instant without sleeping. Compiled into
    /// janiform's own tests only: a deployment cannot set it.
    #[cfg(test)]
    pub(super) fn with_clock(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self { db, clock }
    }

    /// The store's connection, read through a pattern that names every
    /// field, for the structural guard in `super::tests`: a field added
    /// here fails to compile until that guard is read again (ADR-0019
    /// D79).
    #[cfg(test)]
    pub(super) fn db_naming_every_field(&self) -> &Db {
        let Self { db, clock: _ } = self;
        db
    }
}

/// Shows nothing of what is held.
impl std::fmt::Debug for SqliteWorkspaceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteWorkspaceStore")
            .finish_non_exhaustive()
    }
}

fn workspace_error(e: SqliteError) -> WorkspaceStoreError {
    WorkspaceStoreError::Backend(Box::new(e))
}

impl WorkspaceStore for SqliteWorkspaceStore {
    fn create(
        &self,
        new: NewWorkspace,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceCreate, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let by = WorkspaceActor::from(&by);
        Box::pin(async move { call!(db, "create", |c| create(c, new, by, clock.now())) })
    }

    fn delete(
        &self,
        workspace: WorkspaceId,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceDelete, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move { call!(db, "delete", |c| delete(c, at, by, clock.now())) })
    }

    fn add_member(
        &self,
        workspace: WorkspaceId,
        member: WorkspaceMember,
        host: &'static str,
    ) -> BoxFut<'_, Result<MemberAdd, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let at = encode::workspace_key(&workspace);
        let by = WorkspaceActor::Host(host.to_owned());
        Box::pin(async move { call!(db, "add_member", |c| add(c, at, member, by, clock.now())) })
    }

    fn set_grant(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        grant: WorkspaceGrant,
        by: Actor,
    ) -> BoxFut<'_, Result<GrantSet, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move {
            call!(db, "set_grant", |c| set_grant(
                c,
                at,
                who,
                grant,
                by,
                clock.now()
            ))
        })
    }

    fn remove_member(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberRemove, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move { call!(db, "remove_member", |c| remove(c, at, who, by, clock.now())) })
    }

    fn set_rule(
        &self,
        workspace: WorkspaceId,
        rule: WorkspaceRule,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleSet, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move { call!(db, "set_rule", |c| set_rule(c, at, rule, by, clock.now())) })
    }

    fn remove_rule(
        &self,
        workspace: WorkspaceId,
        attribute: AttributeName,
        value: AttributeValue,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleRemove, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        let rule = encode::rule_key(&attribute, &value);
        Box::pin(async move {
            call!(db, "remove_rule", |c| remove_rule(
                c,
                at,
                rule,
                by,
                clock.now()
            ))
        })
    }

    fn block(
        &self,
        workspace: WorkspaceId,
        block: WorkspaceBlock,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberBlock, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move { call!(db, "block", |c| put_block(c, at, block, by, clock.now())) })
    }

    fn unblock(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberUnblock, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move { call!(db, "unblock", |c| unblock(c, at, who, by, clock.now())) })
    }

    fn invite(
        &self,
        new: NewInvitation,
        by: Actor,
    ) -> BoxFut<'_, Result<InvitationPut, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let by = (&by).into();
        Box::pin(async move { call!(db, "invite", |c| invite(c, new, by, clock.now())) })
    }

    fn invitation(
        &self,
        digest: InvitationDigest,
    ) -> BoxFut<'_, Result<Option<(Workspace, WorkspaceInvitation)>, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        Box::pin(async move { call!(db, "invitation", |c| invitation(c, digest, clock.now())) })
    }

    fn accept_invitation(
        &self,
        digest: InvitationDigest,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        Box::pin(async move {
            call!(db, "accept_invitation", |c| accept_invitation(
                c,
                digest,
                who,
                clock.now()
            ))
        })
    }

    fn withdraw_invitation(
        &self,
        workspace: WorkspaceId,
        id: InvitationId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move {
            call!(db, "withdraw_invitation", |c| withdraw_invitation(
                c,
                at,
                id,
                by,
                clock.now()
            ))
        })
    }

    fn make_offer(
        &self,
        new: NewOffer,
        by: Actor,
    ) -> BoxFut<'_, Result<OfferPut, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let by = (&by).into();
        Box::pin(async move { call!(db, "make_offer", |c| make_offer(c, new, by, clock.now())) })
    }

    fn offers_to(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Vec<(Workspace, WorkspaceOffer)>, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let who = encode::person_key(&who);
        Box::pin(async move { call!(db, "offers_to", |c| offers_to(c, who, clock.now())) })
    }

    fn accept_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
        kind: MemberKind,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        Box::pin(async move {
            call!(db, "accept_offer", |c| accept_offer(
                c,
                id,
                who,
                kind,
                clock.now()
            ))
        })
    }

    fn decline_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        Box::pin(async move {
            call!(db, "decline_offer", |c| decline_offer(
                c,
                id,
                who,
                clock.now()
            ))
        })
    }

    fn withdraw_offer(
        &self,
        workspace: WorkspaceId,
        id: OfferId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let (at, by) = (encode::workspace_key(&workspace), (&by).into());
        Box::pin(async move {
            call!(db, "withdraw_offer", |c| withdraw_offer(
                c,
                at,
                id,
                by,
                clock.now()
            ))
        })
    }

    fn show_in_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<SearchShow, WorkspaceStoreError>> {
        let db = &self.db;
        let (at, who) = (encode::workspace_key(&workspace), encode::person_key(&who));
        Box::pin(async move { call!(db, "show_in_searches", |c| show(c, at, who)) })
    }

    fn hide_from_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>> {
        let db = &self.db;
        let (at, who) = (encode::workspace_key(&workspace), encode::person_key(&who));
        Box::pin(async move { call!(db, "hide_from_searches", |c| hide(c, at, who)) })
    }

    fn access(
        &self,
        name: WorkspaceName,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceAccess, WorkspaceStoreError>> {
        let db = &self.db;
        let who = encode::person_key(&who);
        Box::pin(async move { call!(db, "access", |c| access(c, name, who)) })
    }

    fn roster(
        &self,
        workspace: WorkspaceId,
    ) -> BoxFut<'_, Result<Option<WorkspaceRoster>, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        let at = encode::workspace_key(&workspace);
        Box::pin(async move { call!(db, "roster", |c| roster(c, at, clock.now())) })
    }

    fn history(
        &self,
        workspace: WorkspaceId,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<WorkspaceHistoryRow>, WorkspaceStoreError>> {
        let db = &self.db;
        let at = encode::workspace_key(&workspace);
        Box::pin(async move { call!(db, "history", |c| history(c, at, before, limit)) })
    }

    fn freshness(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<AttributeFreshness, WorkspaceStoreError>> {
        let db = &self.db;
        let who = encode::person_key(&who);
        Box::pin(async move { call!(db, "freshness", |c| freshness(c, who)) })
    }

    fn move_generation(
        &self,
        who: WorkspacePerson,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        Box::pin(async move {
            call!(db, "move_generation", |c| on_event(
                c,
                event,
                Target::Person(who),
                clock.now()
            ))
        })
    }

    fn move_everyones_generation(
        &self,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>> {
        let (db, clock) = (&self.db, &*self.clock);
        Box::pin(async move {
            call!(db, "move_everyones_generation", |c| on_event(
                c,
                event,
                Target::Everyone,
                clock.now()
            ))
        })
    }

    fn raise_floors(
        &self,
        who: WorkspacePerson,
        names: BTreeSet<AttributeName>,
        revision: u64,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>> {
        let db = &self.db;
        let who = encode::person_key(&who);
        Box::pin(async move {
            call!(db, "raise_floors", |c| raise_floors(
                c, who, names, revision
            ))
        })
    }
}

// ----- Columns -----

/// Column `i` of `row`, a text kept as its UTF-8 bytes.
fn text(row: &SqliteRow, i: usize) -> Result<String, Fail> {
    String::from_utf8(col(row, i)?).map_err(|_| Fail::Decode("a text that is not UTF-8"))
}

/// The person in columns `i` and `i + 1` of `row`.
fn person(row: &SqliteRow, i: usize) -> Result<WorkspacePerson, Fail> {
    Ok(WorkspacePerson {
        issuer: IssuerId::new(text(row, i)?),
        subject: SubjectId::new(text(row, i + 1)?),
    })
}

/// The grant in columns `i` and `i + 1` of `row`: `roles` and `manage`.
fn grant(row: &SqliteRow, i: usize) -> Result<WorkspaceGrant, Fail> {
    Ok(WorkspaceGrant {
        roles: encode::roles_of(col(row, i)?)?,
        manage: encode::flag(col(row, i + 1)?, "whether a grant has Manage")?,
    })
}

/// The instant in columns `i` and `i + 1` of `row`.
fn instant(row: &SqliteRow, i: usize) -> Result<SystemTime, Fail> {
    Ok(join(col(row, i)?, col(row, i + 1)?)?)
}

/// The digest in column `i` of `row`.
fn digest(row: &SqliteRow, i: usize) -> Result<Key, Fail> {
    col::<&[u8]>(row, i)?
        .try_into()
        .map_err(|_| Fail::Decode("a digest that is not 32 bytes"))
}

/// The instant `lifetime` after `now`, as an `expires_s` and `expires_ns`.
fn end_of(now: SystemTime, lifetime: Duration) -> Result<(i64, i32), Fail> {
    let end = now
        .checked_add(lifetime)
        .ok_or(Fail::OutOfRange("a lifetime"))?;
    Ok(split(end)?)
}

// ----- What is held -----

/// Whether `sql` finds a row, with `a` as its `$1` and `b` as its `$2`: a
/// workspace and a person, unless the caller says otherwise.
async fn any(c: &mut SqliteConnection, sql: &'static str, a: Key, b: Key) -> Result<bool, Fail> {
    let found = sqlx::query(sql)
        .bind(a)
        .bind(b)
        .fetch_optional(&mut *c)
        .await?;
    Ok(found.is_some())
}

/// The columns [`workspace_of`] reads, of the workspaces not deleted.
macro_rules! live_workspaces {
    ($rest:literal) => {
        concat!(
            "SELECT id_h, id, name, title FROM workspaces WHERE title IS NOT NULL AND ",
            $rest
        )
    };
}

fn workspace_of(row: &SqliteRow) -> Result<(Key, Workspace), Fail> {
    let name: String = col(row, 2)?;
    let workspace = Workspace {
        id: WorkspaceId::new(text(row, 1)?),
        name: WorkspaceName::new(name).map_err(|_| Fail::Decode("a workspace's name"))?,
        title: text(row, 3)?,
    };
    Ok((digest(row, 0)?, workspace))
}

/// The workspace `at`, unless there is none or it was deleted.
async fn live(c: &mut SqliteConnection, at: Key) -> Result<Option<Workspace>, Fail> {
    let row = sqlx::query(live_workspaces!("id_h = $1"))
        .bind(at)
        .fetch_optional(&mut *c)
        .await?;
    let found = row.as_ref().map(workspace_of).transpose()?;
    Ok(found.map(|(_, workspace)| workspace))
}

async fn blocked(c: &mut SqliteConnection, at: Key, who: Key) -> Result<bool, Fail> {
    let sql = "SELECT 1 FROM workspace_blocks WHERE workspace_h = $1 AND person_h = $2";
    any(c, sql, at, who).await
}

/// The columns [`member_of`] reads.
macro_rules! members {
    ($rest:literal) => {
        concat!(
            "SELECT issuer, subject, kind, roles, manage, label FROM workspace_members ",
            $rest
        )
    };
}

fn member_of(row: &SqliteRow) -> Result<WorkspaceMember, Fail> {
    Ok(WorkspaceMember {
        who: person(row, 0)?,
        kind: encode::kind_of(col(row, 2)?)?,
        grant: grant(row, 3)?,
        label: text(row, 5)?,
    })
}

async fn member(
    c: &mut SqliteConnection,
    at: Key,
    who: Key,
) -> Result<Option<WorkspaceMember>, Fail> {
    let row = sqlx::query(members!("WHERE workspace_h = $1 AND person_h = $2"))
        .bind(at)
        .bind(who)
        .fetch_optional(&mut *c)
        .await?;
    row.as_ref().map(member_of).transpose()
}

/// Those who can manage the workspace `$1`: a person, by their own grant,
/// and not blocked (ADR-0030 D134).
macro_rules! managers {
    ($rest:literal) => {
        concat!(
            "SELECT m.person_h FROM workspace_members m \
             WHERE m.workspace_h = $1 AND m.kind = 0 AND m.manage = 1 \
             AND NOT EXISTS (SELECT 1 FROM workspace_blocks b \
             WHERE b.workspace_h = m.workspace_h AND b.person_h = m.person_h) ",
            $rest
        )
    };
}

/// Whether `who` can manage the workspace and nobody else can.
async fn is_last_manager(c: &mut SqliteConnection, at: Key, who: Key) -> Result<bool, Fail> {
    // Two are enough to know that there is another.
    let rows = sqlx::query(managers!("LIMIT 2"))
        .bind(at)
        .fetch_all(&mut *c)
        .await?;
    match &rows[..] {
        [only] => Ok(digest(only, 0)? == who),
        _ => Ok(false),
    }
}

/// Whether `by` may let others in: the host, or someone who can manage.
async fn may_let_in(c: &mut SqliteConnection, at: Key, by: &WorkspaceActor) -> Result<bool, Fail> {
    match by {
        WorkspaceActor::Host(_) => Ok(true),
        WorkspaceActor::Person(who) => {
            any(
                c,
                managers!("AND m.person_h = $2"),
                at,
                encode::person_key(who),
            )
            .await
        }
    }
}

/// The columns [`rule_of`] reads.
macro_rules! rules {
    ($rest:literal) => {
        concat!(
            "SELECT attribute, value, roles FROM workspace_rules ",
            $rest
        )
    };
}

fn rule_of(row: &SqliteRow) -> Result<WorkspaceRule, Fail> {
    Ok(WorkspaceRule {
        attribute: AttributeName::new(text(row, 0)?),
        value: encode::value_of(col(row, 1)?)?,
        grant: WorkspaceGrant {
            roles: encode::roles_of(col(row, 2)?)?,
            manage: false,
        },
    })
}

async fn rule(c: &mut SqliteConnection, at: Key, rule: Key) -> Result<Option<WorkspaceRule>, Fail> {
    let row = sqlx::query(rules!("WHERE workspace_h = $1 AND rule_h = $2"))
        .bind(at)
        .bind(rule)
        .fetch_optional(&mut *c)
        .await?;
    row.as_ref().map(rule_of).transpose()
}

async fn rules_of(c: &mut SqliteConnection, at: Key) -> Result<Vec<WorkspaceRule>, Fail> {
    let rows = sqlx::query(rules!("WHERE workspace_h = $1"))
        .bind(at)
        .fetch_all(&mut *c)
        .await?;
    rows.iter().map(rule_of).collect()
}

/// The columns [`invitation_of`] reads.
macro_rules! invitations {
    ($rest:literal) => {
        concat!(
            "SELECT i.workspace_h, w.id, i.id, i.roles, i.manage, i.label, i.actor, \
             i.made_s, i.made_ns, i.expires_s, i.expires_ns \
             FROM workspace_invitations i JOIN workspaces w ON w.id_h = i.workspace_h WHERE ",
            $rest
        )
    };
}

/// An invitation and the key of its workspace.
fn invitation_of(row: &SqliteRow) -> Result<(Key, WorkspaceInvitation), Fail> {
    let invitation = WorkspaceInvitation {
        workspace: WorkspaceId::new(text(row, 1)?),
        id: InvitationId::new(text(row, 2)?),
        grant: grant(row, 3)?,
        label: text(row, 5)?,
        made_by: encode::actor_of(col(row, 6)?)?,
        made_at: instant(row, 7)?,
        expires_at: instant(row, 9)?,
    };
    Ok((digest(row, 0)?, invitation))
}

/// The invitation that waits at `now` under `digest`.
async fn waiting_invitation(
    c: &mut SqliteConnection,
    digest: InvitationDigest,
    now: SystemTime,
) -> Result<Option<(Key, WorkspaceInvitation)>, Fail> {
    let row = sqlx::query(invitations!("i.digest = $1"))
        .bind(*digest.as_bytes())
        .fetch_optional(&mut *c)
        .await?;
    let found = row.as_ref().map(invitation_of).transpose()?;
    Ok(found.filter(|(_, i)| now < i.expires_at))
}

/// The columns [`offer_of`] reads.
macro_rules! offers {
    ($rest:literal) => {
        concat!(
            "SELECT o.workspace_h, w.id, o.id, o.issuer, o.subject, o.roles, o.manage, o.label, \
             o.message, o.actor, o.made_s, o.made_ns, o.expires_s, o.expires_ns \
             FROM workspace_offers o JOIN workspaces w ON w.id_h = o.workspace_h WHERE ",
            $rest
        )
    };
}

/// An offer and the key of its workspace.
fn offer_of(row: &SqliteRow) -> Result<(Key, WorkspaceOffer), Fail> {
    let message = col::<Option<Vec<u8>>>(row, 8)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Fail::Decode("a text that is not UTF-8"))?;
    let offer = WorkspaceOffer {
        workspace: WorkspaceId::new(text(row, 1)?),
        id: OfferId::new(text(row, 2)?),
        to: person(row, 3)?,
        grant: grant(row, 5)?,
        label: text(row, 7)?,
        message,
        made_by: encode::actor_of(col(row, 9)?)?,
        made_at: instant(row, 10)?,
        expires_at: instant(row, 12)?,
    };
    Ok((digest(row, 0)?, offer))
}

/// The offer `id`, if it waits at `now`.
async fn waiting_offer(
    c: &mut SqliteConnection,
    id: &OfferId,
    now: SystemTime,
) -> Result<Option<(Key, WorkspaceOffer)>, Fail> {
    let row = sqlx::query(offers!("o.id_h = $1"))
        .bind(encode::offer_key(id))
        .fetch_optional(&mut *c)
        .await?;
    let found = row.as_ref().map(offer_of).transpose()?;
    Ok(found.filter(|(_, o)| now < o.expires_at))
}

// ----- What a change writes -----

/// Adds `change` to the history of the workspace, numbered after its last
/// row.
async fn record(
    c: &mut SqliteConnection,
    at: Key,
    by: &WorkspaceActor,
    change: &WorkspaceChange,
    now: SystemTime,
) -> Result<(), Fail> {
    let when = split(now)?;
    sqlx::query(
        "INSERT INTO workspace_history (workspace_h, seq, at_s, at_ns, actor, change) \
         SELECT $1, coalesce(max(seq), 0) + 1, $2, $3, $4, $5 \
         FROM workspace_history WHERE workspace_h = $1",
    )
    .bind(at)
    .bind(when.0)
    .bind(when.1)
    .bind(encode::actor_text(by))
    .bind(encode::change_text(change))
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn insert_member(
    c: &mut SqliteConnection,
    at: Key,
    member: &WorkspaceMember,
) -> Result<(), Fail> {
    sqlx::query(
        "INSERT INTO workspace_members \
         (workspace_h, person_h, issuer, subject, kind, roles, manage, label) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(at)
    .bind(encode::person_key(&member.who))
    .bind(member.who.issuer.as_str().as_bytes())
    .bind(member.who.subject.as_str().as_bytes())
    .bind(encode::kind_column(member.kind))
    .bind(encode::roles_text(&member.grant.roles))
    .bind(i64::from(member.grant.manage))
    .bind(member.label.as_bytes())
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Holds a person's yes. One already held stays.
async fn insert_yes(c: &mut SqliteConnection, at: Key, who: Key) -> Result<(), Fail> {
    sqlx::query(
        "INSERT INTO workspace_yeses (workspace_h, person_h) VALUES ($1, $2) \
         ON CONFLICT (workspace_h, person_h) DO NOTHING",
    )
    .bind(at)
    .bind(who)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Ends the yes of everyone whom nothing could let in any more: they are
/// blocked, or they are no member and there is no rule (ADR-0030 D138).
async fn end_lost_yeses(c: &mut SqliteConnection, at: Key) -> Result<(), Fail> {
    sqlx::query(
        "DELETE FROM workspace_yeses WHERE workspace_h = $1 AND ( \
         EXISTS (SELECT 1 FROM workspace_blocks b \
         WHERE b.workspace_h = $1 AND b.person_h = workspace_yeses.person_h) \
         OR (NOT EXISTS (SELECT 1 FROM workspace_rules r WHERE r.workspace_h = $1) \
         AND NOT EXISTS (SELECT 1 FROM workspace_members m \
         WHERE m.workspace_h = $1 AND m.person_h = workspace_yeses.person_h)))",
    )
    .bind(at)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Runs `sql`, which deletes the rows of one table whose end is at or before
/// `now`, through the index on it.
async fn sweep(c: &mut SqliteConnection, sql: &'static str, now: SystemTime) -> Result<(), Fail> {
    let at = split(now)?;
    sqlx::query(sql)
        .bind(at.0)
        .bind(at.1)
        .execute(&mut *c)
        .await?;
    Ok(())
}

pub(super) const SWEEP_INVITATIONS: &str =
    "DELETE FROM workspace_invitations WHERE (expires_s, expires_ns) <= ($1, $2)";
pub(super) const SWEEP_OFFERS: &str =
    "DELETE FROM workspace_offers WHERE (expires_s, expires_ns) <= ($1, $2)";
pub(super) const SWEEP_RECEIPTS: &str =
    "DELETE FROM event_receipts WHERE (expires_s, expires_ns) <= ($1, $2)";

// ----- The calls, in the trait's order -----

async fn create(
    c: &mut SqliteConnection,
    new: NewWorkspace,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<WorkspaceCreate, Fail> {
    let NewWorkspace {
        workspace,
        manager,
        roles,
        label,
    } = new;
    let own = match &by {
        WorkspaceActor::Person(who) if *who != manager => return Ok(WorkspaceCreate::NotTheActor),
        WorkspaceActor::Person(_) => true,
        WorkspaceActor::Host(_) => false,
    };
    let at = encode::workspace_key(&workspace.id);
    let id_taken = sqlx::query("SELECT 1 FROM workspaces WHERE id_h = $1")
        .bind(at)
        .fetch_optional(&mut *c)
        .await?;
    if id_taken.is_some() {
        return Ok(WorkspaceCreate::IdTaken);
    }
    let name_taken = sqlx::query("SELECT 1 FROM workspaces WHERE name = $1")
        .bind(workspace.name.as_str())
        .fetch_optional(&mut *c)
        .await?;
    if name_taken.is_some() {
        return Ok(WorkspaceCreate::NameTaken);
    }
    sqlx::query("INSERT INTO workspaces (id_h, id, name, title) VALUES ($1, $2, $3, $4)")
        .bind(at)
        .bind(workspace.id.as_str().as_bytes())
        .bind(workspace.name.as_str())
        .bind(workspace.title.as_bytes())
        .execute(&mut *c)
        .await?;
    let member = WorkspaceMember {
        who: manager,
        kind: MemberKind::Person,
        grant: WorkspaceGrant {
            roles,
            manage: true,
        },
        label,
    };
    insert_member(c, at, &member).await?;
    if own {
        insert_yes(c, at, encode::person_key(&member.who)).await?;
    }
    record(c, at, &by, &WorkspaceChange::Made(member), now).await?;
    Ok(WorkspaceCreate::Created)
}

/// Deletes all that is held of the workspace but its history and its row,
/// which keeps the id and the name spent and loses the title.
async fn delete(
    c: &mut SqliteConnection,
    at: Key,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<WorkspaceDelete, Fail> {
    if live(c, at).await?.is_none() {
        return Ok(WorkspaceDelete::NoWorkspace);
    }
    for sql in [
        "UPDATE workspaces SET title = NULL WHERE id_h = $1",
        "DELETE FROM workspace_members WHERE workspace_h = $1",
        "DELETE FROM workspace_rules WHERE workspace_h = $1",
        "DELETE FROM workspace_blocks WHERE workspace_h = $1",
        "DELETE FROM workspace_yeses WHERE workspace_h = $1",
        "DELETE FROM workspace_invitations WHERE workspace_h = $1",
        "DELETE FROM workspace_offers WHERE workspace_h = $1",
    ] {
        sqlx::query(sql).bind(at).execute(&mut *c).await?;
    }
    record(c, at, &by, &WorkspaceChange::Deleted, now).await?;
    Ok(WorkspaceDelete::Deleted)
}

async fn add(
    c: &mut SqliteConnection,
    at: Key,
    new: WorkspaceMember,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<MemberAdd, Fail> {
    let who = encode::person_key(&new.who);
    if live(c, at).await?.is_none() {
        return Ok(MemberAdd::NoWorkspace);
    }
    if blocked(c, at, who).await? {
        return Ok(MemberAdd::Blocked);
    }
    if member(c, at, who).await?.is_some() {
        return Ok(MemberAdd::AlreadyMember);
    }
    insert_member(c, at, &new).await?;
    let change = WorkspaceChange::Joined {
        member: new,
        through: JoinedThrough::Host,
    };
    record(c, at, &by, &change, now).await?;
    Ok(MemberAdd::Added)
}

async fn set_grant(
    c: &mut SqliteConnection,
    at: Key,
    who: WorkspacePerson,
    to: WorkspaceGrant,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<GrantSet, Fail> {
    let person = encode::person_key(&who);
    if live(c, at).await?.is_none() {
        return Ok(GrantSet::NoWorkspace);
    }
    let Some(held) = member(c, at, person).await? else {
        return Ok(GrantSet::NotAMember);
    };
    if held.grant == to {
        return Ok(GrantSet::Unchanged);
    }
    if !to.manage && is_last_manager(c, at, person).await? {
        return Ok(GrantSet::LastManager);
    }
    sqlx::query(
        "UPDATE workspace_members SET roles = $3, manage = $4 \
         WHERE workspace_h = $1 AND person_h = $2",
    )
    .bind(at)
    .bind(person)
    .bind(encode::roles_text(&to.roles))
    .bind(i64::from(to.manage))
    .execute(&mut *c)
    .await?;
    let from = held.grant;
    record(
        c,
        at,
        &by,
        &WorkspaceChange::GrantSet { who, from, to },
        now,
    )
    .await?;
    Ok(GrantSet::Changed)
}

async fn remove(
    c: &mut SqliteConnection,
    at: Key,
    who: WorkspacePerson,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<MemberRemove, Fail> {
    let person = encode::person_key(&who);
    if live(c, at).await?.is_none() {
        return Ok(MemberRemove::NoWorkspace);
    }
    if member(c, at, person).await?.is_none() {
        return Ok(MemberRemove::NotAMember);
    }
    if is_last_manager(c, at, person).await? {
        return Ok(MemberRemove::LastManager);
    }
    for sql in [
        "DELETE FROM workspace_members WHERE workspace_h = $1 AND person_h = $2",
        "DELETE FROM workspace_offers WHERE workspace_h = $1 AND person_h = $2",
    ] {
        sqlx::query(sql)
            .bind(at)
            .bind(person)
            .execute(&mut *c)
            .await?;
    }
    end_lost_yeses(c, at).await?;
    record(c, at, &by, &WorkspaceChange::Removed(who), now).await?;
    Ok(MemberRemove::Removed)
}

async fn set_rule(
    c: &mut SqliteConnection,
    at: Key,
    new: WorkspaceRule,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<RuleSet, Fail> {
    let key = encode::rule_key(&new.attribute, &new.value);
    if live(c, at).await?.is_none() {
        return Ok(RuleSet::NoWorkspace);
    }
    if new.grant.manage {
        return Ok(RuleSet::GivesManage);
    }
    if rule(c, at, key).await?.as_ref() == Some(&new) {
        return Ok(RuleSet::Unchanged);
    }
    sqlx::query(
        "INSERT INTO workspace_rules (workspace_h, rule_h, attribute, value, roles) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (workspace_h, rule_h) DO UPDATE SET roles = excluded.roles",
    )
    .bind(at)
    .bind(key)
    .bind(new.attribute.as_str().as_bytes())
    .bind(encode::value_text(&new.value))
    .bind(encode::roles_text(&new.grant.roles))
    .execute(&mut *c)
    .await?;
    record(c, at, &by, &WorkspaceChange::RuleSet(new), now).await?;
    Ok(RuleSet::Set)
}

async fn remove_rule(
    c: &mut SqliteConnection,
    at: Key,
    key: Key,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<RuleRemove, Fail> {
    if live(c, at).await?.is_none() {
        return Ok(RuleRemove::NoWorkspace);
    }
    let Some(held) = rule(c, at, key).await? else {
        return Ok(RuleRemove::NoRule);
    };
    sqlx::query("DELETE FROM workspace_rules WHERE workspace_h = $1 AND rule_h = $2")
        .bind(at)
        .bind(key)
        .execute(&mut *c)
        .await?;
    end_lost_yeses(c, at).await?;
    record(c, at, &by, &WorkspaceChange::RuleRemoved(held), now).await?;
    Ok(RuleRemove::Removed)
}

async fn put_block(
    c: &mut SqliteConnection,
    at: Key,
    block: WorkspaceBlock,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<MemberBlock, Fail> {
    let who = encode::person_key(&block.who);
    if live(c, at).await?.is_none() {
        return Ok(MemberBlock::NoWorkspace);
    }
    if blocked(c, at, who).await? {
        return Ok(MemberBlock::AlreadyBlocked);
    }
    if is_last_manager(c, at, who).await? {
        return Ok(MemberBlock::LastManager);
    }
    sqlx::query(
        "INSERT INTO workspace_blocks (workspace_h, person_h, issuer, subject, label) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(at)
    .bind(who)
    .bind(block.who.issuer.as_str().as_bytes())
    .bind(block.who.subject.as_str().as_bytes())
    .bind(block.label.as_bytes())
    .execute(&mut *c)
    .await?;
    end_lost_yeses(c, at).await?;
    record(c, at, &by, &WorkspaceChange::Blocked(block), now).await?;
    Ok(MemberBlock::Blocked)
}

async fn unblock(
    c: &mut SqliteConnection,
    at: Key,
    who: WorkspacePerson,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<MemberUnblock, Fail> {
    if live(c, at).await?.is_none() {
        return Ok(MemberUnblock::NoWorkspace);
    }
    let lifted =
        sqlx::query("DELETE FROM workspace_blocks WHERE workspace_h = $1 AND person_h = $2")
            .bind(at)
            .bind(encode::person_key(&who))
            .execute(&mut *c)
            .await?;
    if lifted.rows_affected() == 0 {
        return Ok(MemberUnblock::NotBlocked);
    }
    record(c, at, &by, &WorkspaceChange::Unblocked(who), now).await?;
    Ok(MemberUnblock::Unblocked)
}

async fn invite(
    c: &mut SqliteConnection,
    new: NewInvitation,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<InvitationPut, Fail> {
    sweep(c, SWEEP_INVITATIONS, now).await?;
    let at = encode::workspace_key(&new.workspace);
    if live(c, at).await?.is_none() {
        return Ok(InvitationPut::NoWorkspace);
    }
    if !may_let_in(c, at, &by).await? {
        return Ok(InvitationPut::MakerCannotManage);
    }
    if new.lifetime > INVITATION_LIFETIME {
        return Ok(InvitationPut::TooLong);
    }
    let (digest, id) = (*new.digest.as_bytes(), encode::invitation_key(&new.id));
    let sql = "SELECT 1 FROM workspace_invitations WHERE digest = $1 OR id_h = $2";
    if any(c, sql, digest, id).await? {
        return Ok(InvitationPut::Exists);
    }
    let (made, expires) = (split(now)?, end_of(now, new.lifetime)?);
    sqlx::query(
        "INSERT INTO workspace_invitations \
         (digest, id_h, id, workspace_h, roles, manage, label, actor, \
         made_s, made_ns, expires_s, expires_ns) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(digest)
    .bind(id)
    .bind(new.id.as_str().as_bytes())
    .bind(at)
    .bind(encode::roles_text(&new.grant.roles))
    .bind(i64::from(new.grant.manage))
    .bind(new.label.as_bytes())
    .bind(encode::actor_text(&by))
    .bind(made.0)
    .bind(made.1)
    .bind(expires.0)
    .bind(expires.1)
    .execute(&mut *c)
    .await?;
    let change = WorkspaceChange::Invited {
        id: new.id,
        grant: new.grant,
        label: new.label,
    };
    record(c, at, &by, &change, now).await?;
    Ok(InvitationPut::Invited)
}

async fn invitation(
    c: &mut SqliteConnection,
    digest: InvitationDigest,
    now: SystemTime,
) -> Result<Option<(Workspace, WorkspaceInvitation)>, Fail> {
    let Some((at, invitation)) = waiting_invitation(c, digest, now).await? else {
        return Ok(None);
    };
    let Some(workspace) = live(c, at).await? else {
        return Ok(None);
    };
    let open = may_let_in(c, at, &invitation.made_by).await?;
    Ok(open.then_some((workspace, invitation)))
}

/// Makes `member` one of the workspace `at`, let in by `made_by`, unless
/// something forbids it. The caller spends the invitation or the offer when
/// this answers `Joined`, in the same transaction.
async fn join_as(
    c: &mut SqliteConnection,
    at: Key,
    made_by: &WorkspaceActor,
    new: WorkspaceMember,
    through: JoinedThrough,
    now: SystemTime,
) -> Result<WorkspaceJoin, Fail> {
    let who = encode::person_key(&new.who);
    let Some(workspace) = live(c, at).await? else {
        return Ok(WorkspaceJoin::Gone);
    };
    if !may_let_in(c, at, made_by).await? {
        return Ok(WorkspaceJoin::MakerCannotManage);
    }
    if blocked(c, at, who).await? {
        return Ok(WorkspaceJoin::Blocked);
    }
    if member(c, at, who).await?.is_some() {
        return Ok(WorkspaceJoin::AlreadyMember);
    }
    insert_member(c, at, &new).await?;
    insert_yes(c, at, who).await?;
    let by = WorkspaceActor::Person(new.who.clone());
    let change = WorkspaceChange::Joined {
        member: new,
        through,
    };
    record(c, at, &by, &change, now).await?;
    Ok(WorkspaceJoin::Joined(workspace))
}

async fn accept_invitation(
    c: &mut SqliteConnection,
    digest: InvitationDigest,
    who: WorkspacePerson,
    now: SystemTime,
) -> Result<WorkspaceJoin, Fail> {
    let Some((at, held)) = waiting_invitation(c, digest, now).await? else {
        return Ok(WorkspaceJoin::Gone);
    };
    let new = WorkspaceMember {
        who,
        kind: MemberKind::Person,
        grant: held.grant,
        label: held.label,
    };
    let through = JoinedThrough::Invitation(held.id);
    let answer = join_as(c, at, &held.made_by, new, through, now).await?;
    if matches!(answer, WorkspaceJoin::Joined(_)) {
        sqlx::query("DELETE FROM workspace_invitations WHERE digest = $1")
            .bind(*digest.as_bytes())
            .execute(&mut *c)
            .await?;
    }
    Ok(answer)
}

async fn withdraw_invitation(
    c: &mut SqliteConnection,
    at: Key,
    id: InvitationId,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<Withdraw, Fail> {
    let when = split(now)?;
    let ended = sqlx::query(
        "DELETE FROM workspace_invitations \
         WHERE id_h = $1 AND workspace_h = $2 AND (expires_s, expires_ns) > ($3, $4)",
    )
    .bind(encode::invitation_key(&id))
    .bind(at)
    .bind(when.0)
    .bind(when.1)
    .execute(&mut *c)
    .await?;
    if ended.rows_affected() == 0 {
        return Ok(Withdraw::Gone);
    }
    record(c, at, &by, &WorkspaceChange::InvitationWithdrawn(id), now).await?;
    Ok(Withdraw::Withdrawn)
}

async fn make_offer(
    c: &mut SqliteConnection,
    new: NewOffer,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<OfferPut, Fail> {
    sweep(c, SWEEP_OFFERS, now).await?;
    let at = encode::workspace_key(&new.workspace);
    let (id, to) = (encode::offer_key(&new.id), encode::person_key(&new.to));
    if live(c, at).await?.is_none() {
        return Ok(OfferPut::NoWorkspace);
    }
    if !may_let_in(c, at, &by).await? {
        return Ok(OfferPut::MakerCannotManage);
    }
    if new.lifetime > INVITATION_LIFETIME {
        return Ok(OfferPut::TooLong);
    }
    if waiting_offer(c, &new.id, now).await?.is_some() {
        return Ok(OfferPut::Exists);
    }
    if blocked(c, at, to).await? {
        return Ok(OfferPut::Blocked);
    }
    if member(c, at, to).await?.is_some() {
        return Ok(OfferPut::AlreadyMember);
    }
    let (made, expires) = (split(now)?, end_of(now, new.lifetime)?);
    // The expired are gone, so what this deletes was waiting.
    let replaced = sqlx::query(
        "DELETE FROM workspace_offers WHERE workspace_h = $1 AND person_h = $2 RETURNING id",
    )
    .bind(at)
    .bind(to)
    .fetch_optional(&mut *c)
    .await?;
    let replaced = match &replaced {
        None => None,
        Some(row) => Some(OfferId::new(text(row, 0)?)),
    };
    sqlx::query(
        "INSERT INTO workspace_offers \
         (id_h, id, workspace_h, person_h, issuer, subject, roles, manage, label, message, \
         actor, made_s, made_ns, expires_s, expires_ns) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(id)
    .bind(new.id.as_str().as_bytes())
    .bind(at)
    .bind(to)
    .bind(new.to.issuer.as_str().as_bytes())
    .bind(new.to.subject.as_str().as_bytes())
    .bind(encode::roles_text(&new.grant.roles))
    .bind(i64::from(new.grant.manage))
    .bind(new.label.as_bytes())
    .bind(new.message.as_ref().map(String::as_bytes))
    .bind(encode::actor_text(&by))
    .bind(made.0)
    .bind(made.1)
    .bind(expires.0)
    .bind(expires.1)
    .execute(&mut *c)
    .await?;
    let change = WorkspaceChange::Offered {
        id: new.id,
        to: new.to,
        grant: new.grant,
        label: new.label,
        replaced: replaced.clone(),
    };
    record(c, at, &by, &change, now).await?;
    Ok(OfferPut::Offered { replaced })
}

async fn offers_to(
    c: &mut SqliteConnection,
    who: Key,
    now: SystemTime,
) -> Result<Vec<(Workspace, WorkspaceOffer)>, Fail> {
    let rows = sqlx::query(offers!("o.person_h = $1"))
        .bind(who)
        .fetch_all(&mut *c)
        .await?;
    let mut open = Vec::new();
    for row in &rows {
        let (at, offer) = offer_of(row)?;
        if offer.expires_at <= now {
            continue;
        }
        let Some(workspace) = live(c, at).await? else {
            continue;
        };
        if may_let_in(c, at, &offer.made_by).await?
            && !blocked(c, at, who).await?
            && member(c, at, who).await?.is_none()
        {
            open.push((workspace, offer));
        }
    }
    Ok(open)
}

async fn accept_offer(
    c: &mut SqliteConnection,
    id: OfferId,
    who: WorkspacePerson,
    kind: MemberKind,
    now: SystemTime,
) -> Result<WorkspaceJoin, Fail> {
    let Some((at, held)) = waiting_offer(c, &id, now)
        .await?
        .filter(|(_, o)| o.to == who)
    else {
        return Ok(WorkspaceJoin::Gone);
    };
    let new = WorkspaceMember {
        who,
        kind,
        grant: held.grant,
        label: held.label,
    };
    let through = JoinedThrough::Offer(held.id);
    let answer = join_as(c, at, &held.made_by, new, through, now).await?;
    if matches!(answer, WorkspaceJoin::Joined(_)) {
        delete_offer(c, &id).await?;
    }
    Ok(answer)
}

async fn delete_offer(c: &mut SqliteConnection, id: &OfferId) -> Result<(), Fail> {
    sqlx::query("DELETE FROM workspace_offers WHERE id_h = $1")
        .bind(encode::offer_key(id))
        .execute(&mut *c)
        .await?;
    Ok(())
}

async fn decline_offer(
    c: &mut SqliteConnection,
    id: OfferId,
    who: WorkspacePerson,
    now: SystemTime,
) -> Result<Withdraw, Fail> {
    match waiting_offer(c, &id, now).await? {
        Some((at, offer)) if offer.to == who => {
            delete_offer(c, &id).await?;
            let by = WorkspaceActor::Person(who);
            record(c, at, &by, &WorkspaceChange::OfferDeclined(id), now).await?;
            Ok(Withdraw::Withdrawn)
        }
        _ => Ok(Withdraw::Gone),
    }
}

async fn withdraw_offer(
    c: &mut SqliteConnection,
    at: Key,
    id: OfferId,
    by: WorkspaceActor,
    now: SystemTime,
) -> Result<Withdraw, Fail> {
    match waiting_offer(c, &id, now).await? {
        Some((of, _)) if of == at => {
            delete_offer(c, &id).await?;
            record(c, at, &by, &WorkspaceChange::OfferWithdrawn(id), now).await?;
            Ok(Withdraw::Withdrawn)
        }
        _ => Ok(Withdraw::Gone),
    }
}

async fn show(c: &mut SqliteConnection, at: Key, who: Key) -> Result<SearchShow, Fail> {
    if live(c, at).await?.is_none() {
        return Ok(SearchShow::NoWorkspace);
    }
    let sql = "SELECT 1 WHERE EXISTS (SELECT 1 FROM workspace_rules WHERE workspace_h = $1) \
               OR EXISTS (SELECT 1 FROM workspace_members WHERE workspace_h = $1 AND person_h = $2)";
    if blocked(c, at, who).await? || !any(c, sql, at, who).await? {
        return Ok(SearchShow::NoWayIn);
    }
    insert_yes(c, at, who).await?;
    Ok(SearchShow::Shown)
}

async fn hide(c: &mut SqliteConnection, at: Key, who: Key) -> Result<(), Fail> {
    sqlx::query("DELETE FROM workspace_yeses WHERE workspace_h = $1 AND person_h = $2")
        .bind(at)
        .bind(who)
        .execute(&mut *c)
        .await?;
    Ok(())
}

async fn access(
    c: &mut SqliteConnection,
    name: WorkspaceName,
    who: Key,
) -> Result<WorkspaceAccess, Fail> {
    let row = sqlx::query(live_workspaces!("name = $1"))
        .bind(name.as_str())
        .fetch_optional(&mut *c)
        .await?;
    let standing = match row.as_ref().map(workspace_of).transpose()? {
        None => WorkspaceStanding::NoWorkspace,
        Some((at, workspace)) if blocked(c, at, who).await? => {
            WorkspaceStanding::Blocked(workspace)
        }
        Some((at, workspace)) => {
            let yes = "SELECT 1 FROM workspace_yeses WHERE workspace_h = $1 AND person_h = $2";
            WorkspaceStanding::Open {
                workspace,
                member: member(c, at, who).await?,
                rules: rules_of(c, at).await?,
                in_searches: any(c, yes, at, who).await?,
            }
        }
    };
    Ok(WorkspaceAccess {
        standing,
        freshness: freshness(c, who).await?,
    })
}

async fn roster(
    c: &mut SqliteConnection,
    at: Key,
    now: SystemTime,
) -> Result<Option<WorkspaceRoster>, Fail> {
    let Some(workspace) = live(c, at).await? else {
        return Ok(None);
    };
    let members = sqlx::query(members!("WHERE workspace_h = $1"))
        .bind(at)
        .fetch_all(&mut *c)
        .await?;
    let blocks =
        sqlx::query("SELECT issuer, subject, label FROM workspace_blocks WHERE workspace_h = $1")
            .bind(at)
            .fetch_all(&mut *c)
            .await?;
    let invitations = sqlx::query(invitations!("i.workspace_h = $1"))
        .bind(at)
        .fetch_all(&mut *c)
        .await?;
    let offers = sqlx::query(offers!("o.workspace_h = $1"))
        .bind(at)
        .fetch_all(&mut *c)
        .await?;
    let mut roster = WorkspaceRoster {
        workspace,
        members: members.iter().map(member_of).collect::<Result<_, _>>()?,
        rules: rules_of(c, at).await?,
        blocks: Vec::new(),
        invitations: Vec::new(),
        offers: Vec::new(),
    };
    for row in &blocks {
        roster.blocks.push(WorkspaceBlock {
            who: person(row, 0)?,
            label: text(row, 2)?,
        });
    }
    for row in &invitations {
        let (_, invitation) = invitation_of(row)?;
        if now < invitation.expires_at {
            roster.invitations.push(invitation);
        }
    }
    for row in &offers {
        let (_, offer) = offer_of(row)?;
        if now < offer.expires_at {
            roster.offers.push(offer);
        }
    }
    Ok(Some(roster))
}

async fn history(
    c: &mut SqliteConnection,
    at: Key,
    before: Option<u64>,
    most: usize,
) -> Result<Vec<WorkspaceHistoryRow>, Fail> {
    let before = before.map_or(i64::MAX, |n| i64::try_from(n).unwrap_or(i64::MAX));
    let rows = sqlx::query(
        "SELECT seq, at_s, at_ns, actor, change FROM workspace_history \
         WHERE workspace_h = $1 AND seq < $2 ORDER BY seq DESC LIMIT $3",
    )
    .bind(at)
    .bind(before)
    .bind(limit(most))
    .fetch_all(&mut *c)
    .await?;
    let row_of = |row: &SqliteRow| {
        Ok(WorkspaceHistoryRow {
            seq: crate::sql_encode::uncount(col(row, 0)?)?,
            at: instant(row, 1)?,
            by: encode::actor_of(col(row, 3)?)?,
            change: encode::change_of(col(row, 4)?)?,
        })
    };
    rows.iter().map(row_of).collect()
}

async fn everyones_generation(c: &mut SqliteConnection) -> Result<i64, Fail> {
    sqlx::query_scalar("SELECT generation FROM everyones_generation WHERE id = 1")
        .fetch_optional(&mut *c)
        .await?
        .ok_or(Fail::Decode(
            "everyone's generation, whose row schema version 8 makes",
        ))
}

async fn freshness(c: &mut SqliteConnection, who: Key) -> Result<AttributeFreshness, Fail> {
    let person: Option<i64> =
        sqlx::query_scalar("SELECT generation FROM attribute_generations WHERE person_h = $1")
            .bind(who)
            .fetch_optional(&mut *c)
            .await?;
    let everyone = everyones_generation(c).await?;
    let floors =
        sqlx::query("SELECT attribute, revision FROM attribute_floors WHERE person_h = $1")
            .bind(who)
            .fetch_all(&mut *c)
            .await?;
    let floor_of = |row: &SqliteRow| {
        let name = AttributeName::new(text(row, 0)?);
        Ok((name, encode::unordered(col(row, 1)?)))
    };
    Ok(AttributeFreshness {
        person: person.map_or(0, encode::unordered),
        everyone: encode::unordered(everyone),
        floors: floors.iter().map(floor_of).collect::<Result<_, Fail>>()?,
    })
}

/// Whose generation an event moves.
enum Target {
    Person(WorkspacePerson),
    Everyone,
}

/// Moves the target's generation, unless a receipt for the event and the
/// target is held, and holds theirs. The expired receipts go first.
async fn on_event(
    c: &mut SqliteConnection,
    event: Option<EventReceipt>,
    target: Target,
    now: SystemTime,
) -> Result<AttributesChange, Fail> {
    sweep(c, SWEEP_RECEIPTS, now).await?;
    if let Some(EventReceipt { event, lifetime }) = event {
        let (kind, issuer, subject) = match &target {
            Target::Person(who) => (0i64, who.issuer.as_str(), who.subject.as_str()),
            Target::Everyone => (1, "", ""),
        };
        let held = sqlx::query(
            "SELECT 1 FROM event_receipts WHERE source = $1 AND event_id = $2 \
             AND target_kind = $3 AND issuer = $4 AND subject = $5",
        )
        .bind(event.source.as_bytes())
        .bind(event.id.as_bytes())
        .bind(kind)
        .bind(issuer.as_bytes())
        .bind(subject.as_bytes())
        .fetch_optional(&mut *c)
        .await?;
        if held.is_some() {
            return Ok(AttributesChange::Repeat);
        }
        let expires = end_of(now, lifetime)?;
        sqlx::query(
            "INSERT INTO event_receipts \
             (source, event_id, target_kind, issuer, subject, expires_s, expires_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(event.source.as_bytes())
        .bind(event.id.as_bytes())
        .bind(kind)
        .bind(issuer.as_bytes())
        .bind(subject.as_bytes())
        .bind(expires.0)
        .bind(expires.1)
        .execute(&mut *c)
        .await?;
    }
    let last = encode::ordered(u64::MAX);
    let moved = match &target {
        Target::Person(who) => {
            sqlx::query(
                "INSERT INTO attribute_generations (person_h, generation) VALUES ($1, $2) \
                 ON CONFLICT (person_h) DO UPDATE \
                 SET generation = attribute_generations.generation + 1 \
                 WHERE attribute_generations.generation < $3",
            )
            .bind(encode::person_key(who))
            .bind(encode::ordered(1))
            .bind(last)
            .execute(&mut *c)
            .await?
        }
        Target::Everyone => {
            sqlx::query(
                "UPDATE everyones_generation SET generation = generation + 1 \
                 WHERE id = 1 AND generation < $1",
            )
            .bind(last)
            .execute(&mut *c)
            .await?
        }
    };
    if moved.rows_affected() != 1 {
        // A row that is missing doesn't move either, and that is damage.
        if let Target::Everyone = target {
            everyones_generation(c).await?;
        }
        return Err(Fail::OutOfRange("a generation"));
    }
    Ok(AttributesChange::Applied)
}

async fn raise_floors(
    c: &mut SqliteConnection,
    who: Key,
    names: BTreeSet<AttributeName>,
    revision: u64,
) -> Result<(), Fail> {
    for name in &names {
        sqlx::query(
            "INSERT INTO attribute_floors (person_h, attribute_h, attribute, revision) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (person_h, attribute_h) DO UPDATE SET revision = excluded.revision \
             WHERE excluded.revision > attribute_floors.revision",
        )
        .bind(who)
        .bind(encode::attribute_key(name))
        .bind(name.as_str().as_bytes())
        .bind(encode::ordered(revision))
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}
