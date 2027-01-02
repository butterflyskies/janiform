//! Two calls of the workspace store that overlap (ADR-0030). The first runs on
//! a connection of the test's own, up to its end, and stays open there. The
//! second is the store's. It is seen in `pg_locks` to wait for the first, and
//! only then does the first commit or, in a second run, roll back. So each case
//! is one known order, and no case depends on time passing.
//!
//! A race that the contract runs is any order the two happen to take. These are
//! the orders that a lock left out, or taken too late, answers wrongly.
//!
//! Where a read is stopped halfway, that is by a lock on a table it has yet to
//! read, or by the clock it reads, which a test sets.

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Mutex;

use super::super::super::workspaces::{End, Target};
use super::*;
use crate::sql_encode::workspaces::{actor_text, offer_key, person_key, workspace_key};
use crate::AttributesChange::{Applied, Repeat};
use crate::{Clock, Principal};

/// How the first of two calls ends.
const ENDS: [&str; 2] = ["COMMIT", "ROLLBACK"];

/// The first call's transaction, begun as the store begins one.
struct Held {
    db: Db,
    conn: PgConnection,
    pid: i32,
    clock: Arc<ManualClock>,
    watch: PgConnection,
}

impl Held {
    async fn on(site: &Site) -> Self {
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        for sql in [
            "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE",
            "SET LOCAL search_path = pg_catalog",
            "SET LOCAL lock_timeout = '10s'",
        ] {
            sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
        }
        let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        Self {
            db: site.config.connect().await.unwrap(),
            conn,
            pid,
            clock: site.clock.clone(),
            watch: PgConnection::connect(&pg_url()).await.unwrap(),
        }
    }

    /// Such a transaction that holds `table`, so that a read of it waits.
    async fn holding(site: &Site, table: &str) -> Self {
        let mut held = Self::on(site).await;
        let sql = format!("LOCK TABLE $S.{table} IN ACCESS EXCLUSIVE MODE");
        held.run(&sql).await;
        held
    }

    /// Such a transaction that keeps every insert into `table` waiting for it.
    async fn gating(site: &mut Site, table: &str) -> Self {
        let gate: i64 = rand::random();
        site.exec(&format!(
            "CREATE FUNCTION $S.gate() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN \
             PERFORM pg_catalog.pg_advisory_xact_lock_shared({gate}); RETURN NEW; END'; \
             CREATE TRIGGER gate BEFORE INSERT ON $S.{table} \
             FOR EACH ROW EXECUTE FUNCTION $S.gate()"
        ))
        .await;
        let mut held = Self::on(site).await;
        held.run(&format!("SELECT pg_catalog.pg_advisory_xact_lock({gate})"))
            .await;
        held
    }

    /// The next call on this transaction.
    fn call(&mut self) -> Call<'_> {
        Call {
            c: &mut self.conn,
            db: &self.db,
            clock: Some(&*self.clock),
        }
    }

    /// Runs `sql`, which names the schema `$S`, in this transaction.
    async fn run(&mut self, sql: &str) {
        let sql = self.db.sql(sql);
        sqlx::raw_sql(sql).execute(&mut self.conn).await.unwrap();
    }

    /// Returns once `n` other backends wait for a lock this one holds.
    async fn is_waited_for_by(&mut self, n: i64) {
        waited_for(&mut self.watch, self.pid, n).await;
    }

    /// Runs `second` until it waits for this transaction, then `meanwhile`,
    /// then ends this one by `end`. Answers what `second` did.
    async fn then<T>(
        &mut self,
        second: impl std::future::Future<Output = T>,
        meanwhile: impl FnOnce(),
        end: &str,
    ) -> T {
        let (answer, ()) = tokio::join!(second, async {
            self.is_waited_for_by(1).await;
            meanwhile();
            self.run(end).await;
        });
        answer
    }
}

/// Returns once `n` backends wait for `pid`: for a lock it holds, or behind it
/// in the queue for one.
async fn waited_for(watch: &mut PgConnection, pid: i32, n: i64) {
    for _ in 0..250 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_catalog.pg_locks \
             WHERE NOT granted AND $1 = ANY (pg_catalog.pg_blocking_pids(pid))",
        )
        .bind(pid)
        .fetch_one(&mut *watch)
        .await
        .unwrap();
        if waiting == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{n} calls did not come to wait for the first");
}

/// An advisory lock as `pg_locks` shows it: the two halves of its key, 1 for a
/// key that is one `bigint` and 2 for one that is two `integer`s, its mode, and
/// whether it is held yet.
type Advisory = (i64, i64, i16, String, bool);

/// The advisory locks that the backend `pid` holds or waits for.
async fn advisory_locks(watch: &mut PgConnection, pid: i32) -> Vec<Advisory> {
    sqlx::query_as(
        "SELECT classid::bigint, objid::bigint, objsubid, mode, granted \
         FROM pg_catalog.pg_locks WHERE pid = $1 AND locktype = 'advisory' \
         ORDER BY objsubid, classid, objid",
    )
    .bind(pid)
    .fetch_all(watch)
    .await
    .unwrap()
}

/// The two halves of the key of the advisory lock on `what` in the schema of
/// `site`, worked out here.
fn halves(site: &Site, what: &[u8]) -> (i64, i64) {
    let schema = site.config.schema.as_bytes();
    let hashed = sha2::Sha256::digest([&b"janiform lock\0"[..], schema, b"\0", what].concat());
    let half = |i: usize| i64::from(u32::from_be_bytes(hashed[i..i + 4].try_into().unwrap()));
    (half(0), half(4))
}

/// The lock on the workspace `at`, once held.
fn on_workspace(site: &Site, at: &str, mode: &str) -> Advisory {
    let key = workspace_key(&WorkspaceId::new(at));
    let (high, low) = halves(site, &[&b"workspace\0"[..], &key].concat());
    (high, low, 1, mode.into(), true)
}

/// The lock on the person `who`, for offers, once held.
fn on_person(site: &Site, who: &str, mode: &str) -> Advisory {
    let key = person_key(&person(who));
    let (high, low) = halves(site, &[&b"person\0"[..], &key].concat());
    (high, low, 2, mode.into(), true)
}

/// The answer of a first call, which has to have made its change.
fn done<T: std::fmt::Debug>(ended: Result<End<T>, Fail>) -> T {
    match ended.unwrap() {
        End::Commit(answer) => answer,
        refused => panic!("{refused:?}"),
    }
}

const AS_HOST: &str = "test";

fn host() -> WorkspaceActor {
    WorkspaceActor::Host(AS_HOST.into())
}

/// `new`, in the workspace `at`.
fn offer_in(at: &str, new: NewOffer) -> NewOffer {
    NewOffer {
        workspace: WorkspaceId::new(at),
        ..new
    }
}

fn joined(answer: Result<WorkspaceJoin, WorkspaceStoreError>) -> bool {
    match answer.unwrap() {
        WorkspaceJoin::Joined(_) => true,
        WorkspaceJoin::Gone => false,
        other => panic!("{other:?}"),
    }
}

/// The ids of the offers Bob could accept.
async fn offers_to_bob(site: &Site) -> Vec<String> {
    let open = site.store.offers_to(person("bob")).await.unwrap();
    open.iter().map(|(_, o)| o.id.as_str().to_owned()).collect()
}

/// A change holds one advisory lock, on its workspace, and no lock on the
/// workspace's row but the one that every row referring to it takes.
#[tokio::test]
async fn pg_a_change_holds_the_advisory_lock_on_its_workspace() {
    let site = Site::new().await;
    site.make("w").await;
    let mut first = Held::on(&site).await;
    let (at, carol) = (workspace_key(&w()), named("carol", false));
    let added = first.call().add(at, &carol, &host()).await;
    assert_eq!(done(added), MemberAdd::Added);
    let held = advisory_locks(&mut first.watch, first.pid).await;
    assert_eq!(held, [on_workspace(&site, "w", "ExclusiveLock")]);
    let mut beside = Held::on(&site).await;
    beside
        .run("SELECT 1 FROM $S.workspaces FOR NO KEY UPDATE NOWAIT")
        .await;
}

/// Of the last two managers, each removing the other, one stays.
#[tokio::test]
async fn pg_two_managers_remove_each_other() {
    for end in ENDS {
        let mut site = Site::new().await;
        site.make("w").await;
        let added = site.store.add_member(w(), named("carol", true), AS_HOST);
        assert_eq!(added.await.unwrap(), MemberAdd::Added);
        let mut first = Held::on(&site).await;
        let (at, by) = (workspace_key(&w()), host());
        let removed = first.call().remove(at, &person("carol"), &by).await;
        assert_eq!(done(removed), MemberRemove::Removed);
        let second = site.store.remove_member(w(), person("alice"), HOST);
        let got = first.then(second, || {}, end).await.unwrap();
        let want = match end {
            "COMMIT" => MemberRemove::LastManager,
            _ => MemberRemove::Removed,
        };
        assert_eq!(got, want, "{end}");
        assert_eq!(site.count("workspace_members").await, 1, "{end}");
    }
}

/// Bob accepts an offer, or uses an invitation, while its workspace is being
/// deleted. Once it is deleted nothing of him is left there.
#[tokio::test]
async fn pg_a_guest_comes_in_while_the_workspace_is_deleted() {
    for end in ENDS {
        for by_offer in [true, false] {
            let mut site = Site::new().await;
            site.make("w").await;
            let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
            assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
            let put = site.store.invite(invitation("i", WEEK), HOST).await;
            assert_eq!(put.unwrap(), InvitationPut::Invited);
            let mut first = Held::on(&site).await;
            let gone = first.call().delete(workspace_key(&w()), &host()).await;
            assert_eq!(done(gone), WorkspaceDelete::Deleted);
            let second = if by_offer {
                let id = OfferId::new("o1");
                site.store
                    .accept_offer(id, person("bob"), MemberKind::Person)
            } else {
                let digest = InvitationDigest::of("i");
                site.store.accept_invitation(digest, person("bob"))
            };
            let got = joined(first.then(second, || {}, end).await);
            assert_eq!(got, end == "ROLLBACK", "{end}, by offer: {by_offer}");
            let members = if got { 2 } else { 0 };
            assert_eq!(site.count("workspace_members").await, members);
            let told = "SELECT count(*) FROM $S.workspace_history \
                        WHERE change LIKE '{\"joined\"%'";
            assert_eq!(site.scalar(told).await, i64::from(got), "he joins once");
        }
    }
}

/// Every change that can say there is no workspace waits while its own is being
/// deleted, and looks for it after the wait. Once it is deleted there is none,
/// and nothing is put into what is left of it. If the delete is rolled back,
/// the change is made. Each case has a workspace of its own, all in one schema:
/// CI keeps the whole database in memory.
#[tokio::test]
async fn pg_a_change_waits_while_its_workspace_is_deleted() {
    let changes = [
        ("delete", "Deleted"),
        ("add_member", "Added"),
        ("set_grant", "Changed"),
        ("remove_member", "Removed"),
        ("set_rule", "Set"),
        ("remove_rule", "Removed"),
        ("block", "Blocked"),
        ("unblock", "Unblocked"),
        ("invite", "Invited"),
        ("make_offer", OFFERED),
        ("show_in_searches", "Shown"),
    ];
    let mut site = Site::new().await;
    for end in ENDS {
        for (change, made) in changes {
            let name = format!("{}-{}", change.replace('_', "-"), end.to_lowercase());
            let of = || WorkspaceId::new(&name);
            site.make(&name).await;
            let added = site.store.add_member(of(), named("bob", false), AS_HOST);
            assert_eq!(added.await.unwrap(), MemberAdd::Added);
            let set = site.store.set_rule(of(), team("blue"), HOST).await;
            assert_eq!(set.unwrap(), RuleSet::Set);
            let blocked = site.store.block(of(), block("mallory"), HOST).await;
            assert_eq!(blocked.unwrap(), MemberBlock::Blocked);
            let mut first = Held::on(&site).await;
            let at = workspace_key(&of());
            let gone = first.call().delete(at, &host()).await;
            assert_eq!(done(gone), WorkspaceDelete::Deleted);
            let second = change_in(&site.store, &name, change, HOST);
            let got = first.then(second, || {}, end).await;
            if end == "ROLLBACK" {
                assert_eq!(got, made, "{change}");
                continue;
            }
            assert_eq!(got, "NoWorkspace", "{change}");
            let of_it = format!("workspace_h = '\\x{}'", hex(&at));
            for table in [
                "workspace_members",
                "workspace_rules",
                "workspace_blocks",
                "workspace_yeses",
                "workspace_invitations",
                "workspace_offers",
            ] {
                let left = format!("SELECT count(*) FROM $S.{table} WHERE {of_it}");
                assert_eq!(site.scalar(&left).await, 0, "{change}: {table}");
            }
            let last = format!(
                "SELECT count(*) FROM $S.workspace_history WHERE {of_it} AND change = '\"deleted\"' \
                 AND seq = (SELECT max(seq) FROM $S.workspace_history WHERE {of_it})"
            );
            assert_eq!(site.scalar(&last).await, 1, "{change}: the delete is last");
        }
    }
}

/// A change reads who is a member, who is blocked, who can manage and what rules
/// there are after it has waited for its workspace. Each case is a change, the
/// call it waits for, which alters what it reads, and its answers once that call
/// is committed and once it is rolled back. The change is in the history if it
/// was made, and not if it wasn't. All are in one schema, as above.
///
/// The change is Bob's, who can manage until the first call says otherwise. Only
/// `add_member` is always the host's. No first call locks a person: an offer that
/// waited for that lock would not have read anything yet.
#[tokio::test]
async fn pg_a_change_reads_what_another_call_altered_while_it_waited() {
    let cases = [
        ("add_member", "block", "Blocked", "Added"),
        ("make_offer", "block", "Blocked", OFFERED),
        ("make_offer", "add", "AlreadyMember", OFFERED),
        ("make_offer", "set_grant", "MakerCannotManage", OFFERED),
        ("invite", "set_grant", "MakerCannotManage", "Invited"),
        ("block", "block", "AlreadyBlocked", "Blocked"),
        ("set_rule", "remove_rules", "Set", "Unchanged"),
        ("remove_rule", "remove_rules", "NoRule", "Removed"),
        ("remove_member", "remove", "NotAMember", "Removed"),
    ];
    let mut site = Site::new().await;
    for end in ENDS {
        for (change, before_it, committed, rolled_back) in cases {
            let case = format!("{change} after {before_it}, {end}");
            let name = format!("{change}-{before_it}-{end}");
            let name = name.replace('_', "-").to_lowercase();
            let of = || WorkspaceId::new(&name);
            site.make(&name).await;
            let added = site.store.add_member(of(), named("bob", true), AS_HOST);
            assert_eq!(added.await.unwrap(), MemberAdd::Added);
            for rule in ["red", "blue"] {
                let set = site.store.set_rule(of(), team(rule), HOST).await;
                assert_eq!(set.unwrap(), RuleSet::Set);
            }
            let mut first = Held::on(&site).await;
            let (at, bob) = (workspace_key(&of()), person("bob"));
            let of_it = format!("workspace_h = '\\x{}'", hex(&at));
            let by = WorkspaceActor::Host("first".into());
            match before_it {
                "block" => {
                    let blocked = first.call().block(at, &block("carol"), &by).await;
                    assert_eq!(done(blocked), MemberBlock::Blocked);
                }
                "add" => {
                    let added = first.call().add(at, &named("carol", false), &by).await;
                    assert_eq!(done(added), MemberAdd::Added);
                }
                "set_grant" => {
                    let to = WorkspaceGrant::default();
                    let set = first.call().set_grant(at, &bob, &to, &by).await;
                    assert_eq!(done(set), GrantSet::Changed);
                }
                "remove" => {
                    let removed = first.call().remove(at, &bob, &by).await;
                    assert_eq!(done(removed), MemberRemove::Removed);
                }
                // The store's own call is private to it, so this is its lock and
                // its `DELETE`.
                "remove_rules" => {
                    assert!(first.call().lock(at).await.unwrap().is_some());
                    let sql = format!("DELETE FROM $S.workspace_rules WHERE {of_it}");
                    first.run(&sql).await;
                }
                other => panic!("{other} is not a first call"),
            }
            let as_bob = Actor::Person(Principal {
                issuer: bob.issuer,
                subject: bob.subject,
                session: None,
            });
            let second = change_in(&site.store, &name, change, as_bob);
            let got = first.then(second, || {}, end).await;
            let want = match end {
                "COMMIT" => committed,
                _ => rolled_back,
            };
            assert_eq!(got, want, "{case}");
            // Four rows are from before the two calls: the workspace is made, Bob
            // is added, and two rules are set.
            let told = format!(
                "SELECT count(*) FROM $S.workspace_history WHERE {of_it} AND actor <> '{}'",
                actor_text(&by)
            );
            // A rule can be set once it was removed. Each other change can be made
            // only if the first call wasn't.
            let made = (end == "COMMIT") == (change == "set_rule");
            assert_eq!(site.scalar(&told).await, 4 + i64::from(made), "{case}");
        }
    }
}

const OFFERED: &str = "Offered { replaced: None }";

/// Makes the change `change` to the workspace `name`, by `by` if it isn't always
/// the host's, and answers what its answer prints as.
async fn change_in(store: &PostgresWorkspaceStore, name: &str, change: &str, by: Actor) -> String {
    fn shown<T: std::fmt::Debug>(answer: Result<T, WorkspaceStoreError>) -> String {
        format!("{:?}", answer.unwrap())
    }
    let of = WorkspaceId::new(name);
    let manager = WorkspaceGrant {
        manage: true,
        ..WorkspaceGrant::default()
    };
    let rule = team("blue");
    match change {
        "delete" => shown(store.delete(of, by).await),
        "add_member" => shown(store.add_member(of, named("carol", false), AS_HOST).await),
        "set_grant" => shown(store.set_grant(of, person("bob"), manager, by).await),
        "remove_member" => shown(store.remove_member(of, person("bob"), by).await),
        "set_rule" => shown(store.set_rule(of, team("red"), by).await),
        "remove_rule" => {
            let removed = store.remove_rule(of, rule.attribute, rule.value, by);
            shown(removed.await)
        }
        "block" => shown(store.block(of, block("carol"), by).await),
        "unblock" => shown(store.unblock(of, person("mallory"), by).await),
        "invite" => {
            let new = NewInvitation {
                workspace: of,
                ..invitation(name, WEEK)
            };
            shown(store.invite(new, by).await)
        }
        "make_offer" => {
            let new = offer_in(name, offer(name, "carol"));
            shown(store.make_offer(new, by).await)
        }
        "show_in_searches" => shown(store.show_in_searches(of, person("bob")).await),
        other => panic!("{other} is not a change"),
    }
}

/// The rule that lets the team `value` in.
fn team(value: &str) -> WorkspaceRule {
    WorkspaceRule {
        attribute: AttributeName::new("team"),
        value: AttributeValue::Text(value.into()),
        grant: WorkspaceGrant::default(),
    }
}

fn block(subject: &str) -> WorkspaceBlock {
    WorkspaceBlock {
        who: person(subject),
        label: subject.into(),
    }
}

/// Two calls make Bob a manager at once. The second finds him one already, and
/// the history says it once.
#[tokio::test]
async fn pg_a_grant_is_set_while_another_call_sets_it() {
    let mut site = Site::new().await;
    for (name, end) in ["v", "w"].into_iter().zip(ENDS) {
        let of = || WorkspaceId::new(name);
        site.make(name).await;
        let added = site.store.add_member(of(), named("bob", false), AS_HOST);
        assert_eq!(added.await.unwrap(), MemberAdd::Added);
        let to = named("bob", true).grant;
        let mut first = Held::on(&site).await;
        let (at, by) = (workspace_key(&of()), host());
        let set = first.call().set_grant(at, &person("bob"), &to, &by).await;
        assert_eq!(done(set), GrantSet::Changed);
        let second = site.store.set_grant(of(), person("bob"), to, HOST);
        let got = first.then(second, || {}, end).await.unwrap();
        let want = match end {
            "COMMIT" => GrantSet::Unchanged,
            _ => GrantSet::Changed,
        };
        assert_eq!(got, want, "{end}");
        // Three rows: it is made, Bob is added, his grant is set once.
        let told = format!(
            "SELECT count(*) FROM $S.workspace_history WHERE workspace_h = '\\x{}'",
            hex(&at)
        );
        assert_eq!(site.scalar(&told).await, 3, "{end}");
    }
}

/// Bob answers the offer O1 while O2 replaces it: O1 is gone, whichever way he
/// answers, and O2 still waits for him.
#[tokio::test]
async fn pg_an_offer_is_answered_while_another_replaces_it() {
    for end in ENDS {
        for accepts in [true, false] {
            let site = Site::new().await;
            site.make("w").await;
            let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
            assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
            let mut first = Held::on(&site).await;
            let put = first.call().make_offer(&offer("o2", "bob"), &host()).await;
            let replaced = Some(OfferId::new("o1"));
            assert_eq!(done(put), OfferPut::Offered { replaced });
            let (id, bob) = (OfferId::new("o1"), person("bob"));
            let second = async {
                if accepts {
                    let kind = MemberKind::Person;
                    joined(site.store.accept_offer(id, bob, kind).await)
                } else {
                    let answer = site.store.decline_offer(id, bob).await.unwrap();
                    answer == Withdraw::Withdrawn
                }
            };
            let used = first.then(second, || {}, end).await;
            assert_eq!(used, end == "ROLLBACK", "{end}, accepts: {accepts}");
            let waits: &[&str] = if used { &[] } else { &["o2"] };
            assert_eq!(offers_to_bob(&site).await, waits, "{end}");
        }
    }
}

/// Another workspace takes the id O2 while O1 is being replaced with an offer
/// of that id. The refusal puts O1 back, and Bob can accept it.
#[tokio::test]
async fn pg_an_offer_s_id_is_taken_in_another_workspace() {
    for end in ENDS {
        let site = Site::new().await;
        site.make("w").await;
        site.make("v").await;
        let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
        let mut first = Held::on(&site).await;
        let theirs = offer_in("v", offer("o2", "dan"));
        let put = first.call().make_offer(&theirs, &host()).await;
        assert_eq!(done(put), OfferPut::Offered { replaced: None });
        let second = site.store.make_offer(offer("o2", "bob"), HOST);
        let got = first.then(second, || {}, end).await.unwrap();
        let replaced = Some(OfferId::new("o1"));
        let (want, waits) = match end {
            "COMMIT" => (OfferPut::Exists, "o1"),
            _ => (OfferPut::Offered { replaced }, "o2"),
        };
        assert_eq!(got, want, "{end}");
        assert_eq!(offers_to_bob(&site).await, [waits], "{end}");
        let kind = MemberKind::Person;
        let accepted = site
            .store
            .accept_offer(OfferId::new(waits), person("bob"), kind);
        assert!(joined(accepted.await), "{end}");
    }
}

/// The same for an invitation's id, and for its digest.
#[tokio::test]
async fn pg_an_invitation_s_id_or_digest_is_taken_in_another_workspace() {
    for end in ENDS {
        for same_id in [true, false] {
            let site = Site::new().await;
            site.make("w").await;
            site.make("v").await;
            let mut first = Held::on(&site).await;
            let mut theirs = NewInvitation {
                workspace: WorkspaceId::new("v"),
                ..invitation("i", WEEK)
            };
            if same_id {
                theirs.digest = InvitationDigest::of("another");
            } else {
                theirs.id = InvitationId::new("another");
            }
            let put = first.call().invite(&theirs, &host()).await;
            assert_eq!(done(put), InvitationPut::Invited);
            let second = site.store.invite(invitation("i", WEEK), HOST);
            let got = first.then(second, || {}, end).await.unwrap();
            let want = match end {
                "COMMIT" => InvitationPut::Exists,
                _ => InvitationPut::Invited,
            };
            assert_eq!(got, want, "{end}, the same id: {same_id}");
        }
    }
}

/// Two workspaces are made at once with one id, or one name, or both. The
/// second is told of the id first.
#[tokio::test]
async fn pg_a_workspace_s_id_or_name_is_taken_by_another() {
    let new = |id: &str, name: &str| NewWorkspace {
        workspace: Workspace {
            id: WorkspaceId::new(id),
            name: WorkspaceName::new(name).unwrap(),
            title: "Work".into(),
        },
        manager: person("alice"),
        roles: BTreeSet::new(),
        label: "Alice".into(),
    };
    for end in ENDS {
        for (id, name, taken) in [
            ("w", "other", WorkspaceCreate::IdTaken),
            ("other", "work", WorkspaceCreate::NameTaken),
            ("w", "work", WorkspaceCreate::IdTaken),
        ] {
            let mut site = Site::new().await;
            let mut first = Held::on(&site).await;
            let made = first.call().create(&new("w", "work"), &host()).await;
            assert_eq!(done(made), WorkspaceCreate::Created);
            let second = site.store.create(new(id, name), HOST);
            let got = first.then(second, || {}, end).await.unwrap();
            let want = match end {
                "COMMIT" => taken,
                _ => WorkspaceCreate::Created,
            };
            assert_eq!(got, want, "{end}, {id} {name}");
            assert_eq!(site.count("workspaces").await, 1);
            assert_eq!(site.count("workspace_members").await, 1);
        }
    }
}

/// One event reaches two instances at once: it moves the generation once. So
/// it does when it is the first ever about that person, whose generation has
/// no row yet for the second call to find, and the first about everyone.
#[tokio::test]
async fn pg_one_event_arrives_twice() {
    for end in ENDS {
        for (about_bob, moved_before) in [(true, true), (true, false), (false, false)] {
            let mut site = Site::new().await;
            if moved_before {
                let moved = site.store.move_generation(person("bob"), None).await;
                assert_eq!(moved.unwrap(), Applied);
            }
            let mut first = Held::on(&site).await;
            let (bob, sent) = (person("bob"), event("e", WEEK));
            let target = if about_bob {
                Target::Person(&bob)
            } else {
                Target::Everyone
            };
            let moved = first.call().on_event(target, sent.as_ref()).await;
            assert_eq!(done(moved), Applied);
            let second = if about_bob {
                site.store.move_generation(person("bob"), sent.clone())
            } else {
                site.store.move_everyones_generation(sent.clone())
            };
            let got = first.then(second, || {}, end).await.unwrap();
            let want = if end == "COMMIT" { Repeat } else { Applied };
            assert_eq!(got, want, "{end}, about Bob: {about_bob}");
            let held = site.store.freshness(person("bob")).await.unwrap();
            let moves = 1 + u64::from(moved_before);
            let now_at = if about_bob {
                held.person
            } else {
                held.everyone
            };
            assert_eq!(now_at, moves, "{end}, about Bob: {about_bob}");
            assert_eq!(site.count("event_receipts").await, 1);
        }
    }
}

/// An event comes again while its receipt runs out and another call's sweep
/// deletes the row. It is a new event, and its receipt lasts its whole
/// lifetime from when the call went on, not from when it began to wait. That
/// is so if the sweep is rolled back too, and if the receipt had ended before
/// the call began.
#[tokio::test]
async fn pg_an_event_comes_again_while_its_receipt_ends_and_is_swept() {
    let day = WEEK / 7;
    for end in ENDS {
        for ended_before in [true, false] {
            let mut site = Site::new().await;
            let bob = || person("bob");
            let sent = site.store.move_generation(bob(), event("e", day)).await;
            assert_eq!(sent.unwrap(), Applied);
            let (last, over) = (start() + day - NANO, start() + day + NANO);
            site.clock.set(if ended_before { over } else { last });
            let mut first = Held::on(&site).await;
            first.call().sweep_receipts(over).await.unwrap();
            let clock = site.clock.clone();
            let second = site.store.move_generation(bob(), event("e", day));
            let got = first.then(second, || clock.set(over), end).await.unwrap();
            assert_eq!(got, Applied, "{end}, ended before: {ended_before}");
            assert_eq!(site.count("event_receipts").await, 1);

            site.clock.set(over + day - NANO);
            let again = site.store.move_generation(bob(), event("e", day)).await;
            assert_eq!(again.unwrap(), Repeat, "just before the new end");
        }
    }
}

/// Bob's offer O1 runs out while another call holds its row, and O2 waits for
/// that row. O2 replaced nothing, and it lasts its whole lifetime from when the
/// call went on. The first call is one of another workspace that takes O1's id,
/// up to its delete: a call of the same workspace would hold O2 up before it
/// came to the row.
#[tokio::test]
async fn pg_an_offer_ends_while_another_waits_for_its_row() {
    for end in ENDS {
        let site = Site::new().await;
        site.make("w").await;
        let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
        let (last, over) = (start() + WEEK - NANO, start() + WEEK + NANO);
        site.clock.set(last);
        let mut first = Held::on(&site).await;
        first.run("DELETE FROM $S.workspace_offers").await;
        let clock = site.clock.clone();
        let second = site.store.make_offer(offer("o2", "bob"), HOST);
        let got = first.then(second, || clock.set(over), end).await.unwrap();
        assert_eq!(got, OfferPut::Offered { replaced: None }, "{end}");
        let open = site.store.offers_to(person("bob")).await.unwrap();
        let [(_, waiting)] = &open[..] else {
            panic!("{open:?}");
        };
        assert_eq!(waiting.expires_at, over + WEEK, "{end}");
    }
}

/// The same for an invitation. I runs out while another call holds its row, and
/// a new one with the same id and digest waits for that row. I had ended, and
/// the new one lasts its whole lifetime from when the call went on.
#[tokio::test]
async fn pg_an_invitation_ends_while_another_waits_for_its_row() {
    for end in ENDS {
        let site = nearly_over().await;
        let mut first = Held::on(&site).await;
        first.run("DELETE FROM $S.workspace_invitations").await;
        let second = site.store.invite(invitation("i", WEEK), HOST);
        let got = first.then(second, || site.clock.set(over()), end).await;
        assert_eq!(got.unwrap(), InvitationPut::Invited, "{end}");
        let open = site.store.invitation(InvitationDigest::of("i")).await;
        let (_, waiting) = open.unwrap().expect("the new invitation waits");
        assert_eq!(waiting.expires_at, over() + WEEK, "{end}");
    }
}

/// A new offer to someone whose last one has run out replaces nothing, though
/// the ended row was still in the table, and the history says so too.
#[tokio::test]
async fn pg_an_ended_offer_still_there_is_not_replaced() {
    let mut site = Site::new().await;
    site.make("w").await;
    let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    site.clock.advance(WEEK);
    assert_eq!(site.count("workspace_offers").await, 1);
    let put = site.store.make_offer(offer("o2", "bob"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    assert_eq!(site.count("workspace_offers").await, 1);
    let told = site.store.history(w(), None, 1).await.unwrap();
    let WorkspaceChange::Offered { replaced, .. } = &told[0].change else {
        panic!("{told:?}");
    };
    assert_eq!(*replaced, None);
    // The id of an ended offer is free again, the other workspace's too.
    site.make("v").await;
    site.clock.advance(WEEK);
    let put = site
        .store
        .make_offer(offer_in("v", offer("o2", "dan")), HOST);
    assert_eq!(put.await.unwrap(), OfferPut::Offered { replaced: None });
}

/// An offer sent again under its own id, with other roles, is refused while it
/// waits, and accepting it gives the roles it was made with.
#[tokio::test]
async fn pg_an_offer_sent_again_keeps_its_first_roles() {
    let site = Site::new().await;
    site.make("w").await;
    let with = |role: &str| NewOffer {
        grant: WorkspaceGrant {
            roles: BTreeSet::from([RoleName::new(role)]),
            manage: false,
        },
        ..offer("o1", "bob")
    };
    let put = site.store.make_offer(with("first"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    let put = site.store.make_offer(with("second"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Exists);
    let kind = MemberKind::Person;
    let accepted = site
        .store
        .accept_offer(OfferId::new("o1"), person("bob"), kind);
    assert!(joined(accepted.await));
    let roster = site.store.roster(w()).await.unwrap().unwrap();
    let bob = roster.members.iter().find(|m| m.who == person("bob"));
    assert_eq!(bob.unwrap().grant, with("first").grant);
}

/// Two calls each replace an ended offer, and each finds the other's row when
/// it sweeps. Neither waits for it, so both finish. A trigger holds both at
/// their history row, after they have deleted their own and before they sweep.
/// They run on connections of the test's, since the store would run a
/// deadlock's victim again and hide it.
#[tokio::test]
async fn pg_two_sweeps_that_meet_wait_for_neither() {
    let mut site = Site::new().await;
    site.make("w").await;
    site.make("v").await;
    let (to_bob, to_dan) = (
        |id: &str| offer(id, "bob"),
        |id: &str| offer_in("v", offer(id, "dan")),
    );
    for new in [to_bob("ended-w"), to_dan("ended-v")] {
        let put = site.store.make_offer(new, HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    }
    site.clock.advance(WEEK);
    let mut holder = Held::gating(&mut site, "workspace_history").await;
    let (mut a, mut b) = (Held::on(&site).await, Held::on(&site).await);
    async fn make(held: &mut Held, new: NewOffer) -> OfferPut {
        let put = held.call().make_offer(&new, &host()).await;
        held.run("COMMIT").await;
        done(put)
    }
    let (in_w, in_v, ()) = tokio::join!(
        make(&mut a, to_bob("new-w")),
        make(&mut b, to_dan("new-v")),
        async {
            holder.is_waited_for_by(2).await;
            holder.run("COMMIT").await;
        }
    );
    let made = OfferPut::Offered { replaced: None };
    assert_eq!((in_w, in_v), (made.clone(), made));
    let left = format!(
        "SELECT count(*) FROM $S.workspace_offers WHERE id_h IN ('\\x{}', '\\x{}')",
        hex(&offer_key(&OfferId::new("new-w"))),
        hex(&offer_key(&OfferId::new("new-v")))
    );
    assert_eq!(site.scalar(&left).await, 2);
    assert_eq!(site.count("workspace_offers").await, 2);
}

/// The same for receipts. Bob's event and Dan's each come again after their
/// receipts have ended, at once, and each call finds the other's when it
/// sweeps. Both are held at their new receipt, after they have deleted their own
/// and before they sweep. If they swept first, one would wait for its own
/// receipt, which the other had deleted.
#[tokio::test]
async fn pg_two_events_that_sweep_each_other_s_receipt_wait_for_neither() {
    let mut site = Site::new().await;
    for who in ["bob", "dan"] {
        let sent = site.store.move_generation(person(who), event("e", WEEK));
        assert_eq!(sent.await.unwrap(), Applied);
    }
    site.clock.advance(WEEK);
    let mut holder = Held::gating(&mut site, "event_receipts").await;
    let (mut a, mut b) = (Held::on(&site).await, Held::on(&site).await);
    async fn send(held: &mut Held, who: &str) -> crate::AttributesChange {
        let (who, sent) = (person(who), event("e", WEEK));
        let target = Target::Person(&who);
        let moved = held.call().on_event(target, sent.as_ref()).await;
        held.run("COMMIT").await;
        done(moved)
    }
    let (bob, dan, ()) = tokio::join!(send(&mut a, "bob"), send(&mut b, "dan"), async {
        holder.is_waited_for_by(2).await;
        holder.run("COMMIT").await;
    });
    assert_eq!((bob, dan), (Applied, Applied));
    assert_eq!(site.count("event_receipts").await, 2);
}

/// Carol is using the invitation I, just before its end, when a call in V
/// sweeps. The oldest ended row it can have is another of W's, Bob's offer or
/// the invitation I2. A read of I2 that found that row gone would have no
/// workspace to wait for, and would say that it has ended while Carol is no
/// member yet. So the sweep leaves it, waiting for nothing, and that read waits
/// for Carol. Bob's list doesn't: his offer has ended, and nobody is using it.
/// The next call in V sweeps it.
#[tokio::test]
async fn pg_a_sweep_leaves_a_workspace_where_a_change_is_under_way() {
    for end in ENDS {
        for offers in [true, false] {
            let mut site = nearly_over().await;
            site.make("v").await;
            site.clock.set(start());
            let put = site.store.invite(invitation("i2", WEEK), HOST).await;
            assert_eq!(put.unwrap(), InvitationPut::Invited);
            site.clock.set(over() - NANO);
            let mut first = Held::on(&site).await;
            let (digest, carol) = (InvitationDigest::of("i"), person("carol"));
            let came = first.call().accept_invitation(digest, &carol).await;
            assert!(joined(Ok(done(came))));
            site.clock.set(over());
            let in_v = async |site: &Site, id: &str| {
                if offers {
                    let put = site.store.make_offer(offer_in("v", offer(id, id)), HOST);
                    assert_eq!(put.await.unwrap(), OfferPut::Offered { replaced: None });
                } else {
                    let new = NewInvitation {
                        workspace: WorkspaceId::new("v"),
                        ..invitation(id, WEEK)
                    };
                    let put = site.store.invite(new, HOST).await.unwrap();
                    assert_eq!(put, InvitationPut::Invited);
                }
            };
            let shows_none = async |site: &Site| {
                if offers {
                    offers_to_bob(site).await.is_empty()
                } else {
                    let open = site.store.invitation(InvitationDigest::of("i2")).await;
                    open.unwrap().is_none()
                }
            };
            let case = format!("{end}, offers: {offers}");
            let ended = match offers {
                true => "SELECT count(*) FROM $S.workspace_offers WHERE id = 'o1'",
                false => "SELECT count(*) FROM $S.workspace_invitations WHERE id = 'i2'",
            };
            in_v(&site, "x").await;
            assert_eq!(site.scalar(ended).await, 1, "{case}: W is busy");
            let gone = if offers {
                let gone = shows_none(&site).await;
                first.run(end).await;
                gone
            } else {
                first.then(shows_none(&site), || {}, end).await
            };
            assert!(gone, "{case}");
            assert_eq!(is_member(&site, "carol").await, end == "COMMIT", "{case}");
            in_v(&site, "y").await;
            assert_eq!(site.scalar(ended).await, 0, "{case}: W is free");
            assert!(shows_none(&site).await, "{case}");
        }
    }
}

/// A new offer or invitation in V is held at its history row, the last thing it
/// writes. It has not swept yet: W's ended row is still free. A call that swept
/// earlier would hold that row, and W, while it waits.
#[tokio::test]
async fn pg_a_call_sweeps_a_workspace_after_all_it_waits_for() {
    for offers in [true, false] {
        let mut site = nearly_over().await;
        site.make("v").await;
        site.clock.set(over());
        let mut holder = Held::gating(&mut site, "workspace_history").await;
        let mut beside = Held::on(&site).await;
        let table = match offers {
            true => "workspace_offers",
            false => "workspace_invitations",
        };
        let made = async {
            if offers {
                let put = site
                    .store
                    .make_offer(offer_in("v", offer("x", "dan")), HOST);
                put.await.unwrap() == OfferPut::Offered { replaced: None }
            } else {
                let new = NewInvitation {
                    workspace: WorkspaceId::new("v"),
                    ..invitation("x", WEEK)
                };
                site.store.invite(new, HOST).await.unwrap() == InvitationPut::Invited
            }
        };
        let (made, ()) = tokio::join!(made, async {
            holder.is_waited_for_by(1).await;
            let free = format!("SELECT 1 FROM $S.{table} FOR UPDATE NOWAIT");
            beside.run(&free).await;
            beside.run("ROLLBACK").await;
            holder.run("COMMIT").await;
        });
        assert!(made, "{table}");
        assert_eq!(site.count(table).await, 1, "{table}: swept in the end");
    }
}

/// Another call holds the row of I2, and W is free. The sweep deletes the other
/// ended row of W and doesn't wait for that one.
#[tokio::test]
async fn pg_a_sweep_skips_a_row_that_another_call_holds() {
    let mut site = nearly_over().await;
    site.make("v").await;
    site.clock.set(start());
    let put = site.store.invite(invitation("i2", WEEK), HOST).await;
    assert_eq!(put.unwrap(), InvitationPut::Invited);
    site.clock.set(over());
    let mut beside = Held::on(&site).await;
    beside
        .run("SELECT 1 FROM $S.workspace_invitations WHERE id = 'i2' FOR UPDATE")
        .await;
    let new = NewInvitation {
        workspace: WorkspaceId::new("v"),
        ..invitation("x", WEEK)
    };
    let put = site.store.invite(new, HOST).await;
    assert_eq!(put.unwrap(), InvitationPut::Invited);
    let ended = "SELECT count(*) FROM $S.workspace_invitations WHERE id = 'i'";
    assert_eq!(site.scalar(ended).await, 0);
    assert_eq!(site.count("workspace_invitations").await, 2);
}

/// Six workspaces have one ended invitation each. Two calls that sweep at once
/// pick two of them, so each pair clears as many rows as it adds, and the table
/// doesn't grow.
#[tokio::test]
async fn pg_two_sweeps_at_once_clear_two_workspaces() {
    let mut site = Site::new().await;
    let new = |at: &str, id: &str, lifetime: Duration| NewInvitation {
        workspace: WorkspaceId::new(at),
        ..invitation(id, lifetime)
    };
    site.make("w").await;
    site.make("v").await;
    for n in 0..6 {
        let at = format!("u{n}");
        site.make(&at).await;
        let put = site.store.invite(new(&at, &at, NANO * (n + 1)), HOST).await;
        assert_eq!(put.unwrap(), InvitationPut::Invited);
    }
    site.clock.advance(WEEK);
    for round in 0..3 {
        let (mut a, mut b) = (Held::on(&site).await, Held::on(&site).await);
        for (held, at) in [(&mut a, "w"), (&mut b, "v")] {
            let new = new(at, &format!("{at}{round}"), WEEK);
            let put = held.call().invite(&new, &host()).await;
            assert_eq!(done(put), InvitationPut::Invited);
        }
        a.run("COMMIT").await;
        b.run("COMMIT").await;
        assert_eq!(site.count("workspace_invitations").await, 6, "{round}");
    }
    let ended = "SELECT count(*) FROM $S.workspace_invitations WHERE id LIKE 'u%'";
    assert_eq!(site.scalar(ended).await, 0);
}

/// A call in W is under way, and a call in V has picked Bob's ended offer to
/// sweep and left it, since W was busy. It still holds that row. The call in W
/// then wants it. It waits only until the other commits, and gets it.
#[tokio::test]
async fn pg_a_row_that_a_sweep_picked_and_left_is_free_once_it_commits() {
    let mut site = nearly_over().await;
    site.make("v").await;
    site.clock.set(over());
    let (mut in_w, mut in_v) = (Held::on(&site).await, Held::on(&site).await);
    let held = in_w.call().lock(workspace_key(&w())).await;
    assert!(held.unwrap().is_some());
    let theirs = offer_in("v", offer("x", "dan"));
    let put = in_v.call().make_offer(&theirs, &host()).await;
    assert_eq!(done(put), OfferPut::Offered { replaced: None });
    let new = offer("o2", "bob");
    let second = async { done(in_w.call().make_offer(&new, &host()).await) };
    let put = in_v.then(second, || {}, "COMMIT").await;
    assert_eq!(put, OfferPut::Offered { replaced: None });
    in_w.run("COMMIT").await;
    assert_eq!(offers_to_bob(&site).await, ["o2"]);
    assert_eq!(site.count("workspace_offers").await, 2);
}

/// A roster has its workspace's lock and has not read the clock when a call in
/// V deletes the workspace's ended offer. The two hold W beside each other. The
/// offer had ended by any clock the roster can read, so it doesn't show it.
#[tokio::test]
async fn pg_a_sweep_deletes_an_ended_offer_while_a_roster_is_read() {
    let site = nearly_over().await;
    site.make("v").await;
    site.clock.set(over());
    let mut holder = Held::holding(&site, "workspace_rules").await;
    let ended = site
        .schema
        .sql("SELECT count(*) FROM $S.workspace_offers WHERE id = 'o1'");
    let ([_, _, offers], left) = tokio::join!(roster_of(&site), async {
        holder.is_waited_for_by(1).await;
        let new = offer_in("v", offer("x", "dan"));
        let put = site.store.make_offer(new, HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
        let left: i64 = sqlx::query_scalar(ended)
            .fetch_one(&mut holder.watch)
            .await
            .unwrap();
        holder.run("COMMIT").await;
        left
    });
    assert_eq!(left, 0, "it was deleted while the roster was read");
    assert!(offers.is_empty(), "{offers:?}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A new offer looks at two rows, the one with its id and the one that waits for
/// the same person, and they can be in two workspaces. So can the two that an
/// invitation looks at, by its id and by its digest. Each call locks the row
/// with the lower key first, and holds neither while it waits for that one. So
/// two calls that name each other's rows never wait for each other. The higher
/// row went in first, so a scan that took them as it met them would lock it
/// first. The store would run a deadlock's victim again and hide it.
#[tokio::test]
async fn pg_two_rows_a_new_id_meets_are_locked_in_key_order() {
    for offers in [true, false] {
        let site = Site::new().await;
        site.make("w").await;
        site.make("v").await;
        let key = |id: &str| match offers {
            true => offer_key(&OfferId::new(id)),
            false => *InvitationDigest::of(id).as_bytes(),
        };
        let put = async |at: &str, id: &str, digest: &str, to: &str| {
            if offers {
                let put = site.store.make_offer(offer_in(at, offer(id, to)), HOST);
                put.await.unwrap() != OfferPut::Exists
            } else {
                let new = NewInvitation {
                    digest: InvitationDigest::of(digest),
                    workspace: WorkspaceId::new(at),
                    ..invitation(id, WEEK)
                };
                site.store.invite(new, HOST).await.unwrap() != InvitationPut::Exists
            }
        };
        let mut ids = ["p", "q"];
        ids.sort_by_key(|id| key(id));
        let [low, high] = ids;
        assert!(put("w", high, high, "bob").await);
        assert!(put("v", low, low, "dan").await);
        let (table, column) = match offers {
            true => ("workspace_offers", "id_h"),
            false => ("workspace_invitations", "digest"),
        };
        let lock = |id: &str| {
            let key = hex(&key(id));
            format!("SELECT 1 FROM $S.{table} WHERE {column} = '\\x{key}' FOR UPDATE NOWAIT")
        };
        for (at, id, digest, to) in [("w", low, high, "bob"), ("v", high, low, "dan")] {
            let mut holder = Held::on(&site).await;
            holder.run(&lock(low)).await;
            let (new, ()) = tokio::join!(put(at, id, digest, to), async {
                holder.is_waited_for_by(1).await;
                let mut beside = Held::on(&site).await;
                beside.run(&lock(high)).await;
                beside.run("ROLLBACK").await;
                holder.run("ROLLBACK").await;
            });
            assert!(!new, "offers: {offers}, in {at}");
        }
    }
}

/// A delete locks its workspace's invitations in the order of their digests, as
/// a new one elsewhere does that was given the digest of one of them and the id
/// of another. So it holds neither while it waits for the lower. The higher went
/// in first and ends first, so a `DELETE` alone would lock it first, whichever
/// way it found them.
#[tokio::test]
async fn pg_a_delete_locks_its_invitations_in_key_order() {
    let site = Site::new().await;
    site.make("w").await;
    let key = |id: &str| *InvitationDigest::of(id).as_bytes();
    let mut ids = ["p", "q"];
    ids.sort_by_key(|id| key(id));
    let [low, high] = ids;
    for (id, lifetime) in [(high, WEEK - NANO), (low, WEEK)] {
        let put = site.store.invite(invitation(id, lifetime), HOST).await;
        assert_eq!(put.unwrap(), InvitationPut::Invited);
    }
    let lock = |id: &str| {
        let key = hex(&key(id));
        format!(
            "SELECT 1 FROM $S.workspace_invitations WHERE digest = '\\x{key}' FOR UPDATE NOWAIT"
        )
    };
    let mut holder = Held::on(&site).await;
    holder.run(&lock(low)).await;
    let (gone, ()) = tokio::join!(site.store.delete(w(), HOST), async {
        holder.is_waited_for_by(1).await;
        let mut beside = Held::on(&site).await;
        beside.run(&lock(high)).await;
        beside.run("ROLLBACK").await;
        holder.run("ROLLBACK").await;
    });
    assert_eq!(gone.unwrap(), WorkspaceDelete::Deleted);
}

/// Bob's generation moves, and then everyone's, while they are being read. To
/// see the second without the first would be to see what never was. The reader
/// is stopped between the two by a lock on the second table, which a read
/// takes no row lock to pass.
#[tokio::test]
async fn pg_freshness_is_read_at_one_instant() {
    let site = Site::new().await;
    let mut holder = Held::on(&site).await;
    holder
        .run("LOCK TABLE $S.everyones_generation IN ACCESS EXCLUSIVE MODE")
        .await;
    let (read, ()) = tokio::join!(site.store.freshness(person("bob")), async {
        holder.is_waited_for_by(1).await;
        let moved = site.store.move_generation(person("bob"), None).await;
        assert_eq!(moved.unwrap(), Applied);
        holder
            .run("UPDATE $S.everyones_generation SET generation = generation + 1; COMMIT")
            .await;
    });
    let read = read.unwrap();
    assert_ne!((read.person, read.everyone), (0, 1));
    let after = site.store.freshness(person("bob")).await.unwrap();
    assert_eq!((after.person, after.everyone), (1, 1));
}

/// The offer O1 to Bob and the invitation I, made at the start, end now.
fn over() -> SystemTime {
    start() + WEEK
}

/// A workspace where O1 and I wait, 1 ns before they end.
async fn nearly_over() -> Site {
    let site = Site::new().await;
    site.make("w").await;
    let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    let put = site.store.invite(invitation("i", WEEK), HOST).await;
    assert_eq!(put.unwrap(), InvitationPut::Invited);
    site.clock.set(over() - NANO);
    site
}

/// The members, by subject, and the ids of the invitations and the offers that
/// the roster shows.
async fn roster_of(site: &Site) -> [Vec<String>; 3] {
    let roster = site.store.roster(w()).await.unwrap().unwrap();
    let members = roster.members.iter().map(|m| m.who.subject.as_str());
    let invitations = roster.invitations.iter().map(|i| i.id.as_str());
    let offers = roster.offers.iter().map(|o| o.id.as_str());
    let mut members: Vec<String> = members.map(str::to_owned).collect();
    members.sort();
    [
        members,
        invitations.map(str::to_owned).collect(),
        offers.map(str::to_owned).collect(),
    ]
}

/// The ids of the invitation that the digest of I lets someone use.
async fn invitation_i(site: &Site) -> Option<String> {
    let open = site.store.invitation(InvitationDigest::of("i")).await;
    open.unwrap().map(|(_, i)| i.id.as_str().to_owned())
}

/// Whether `who` is a member, as a request of theirs would find.
async fn is_member(site: &Site, who: &str) -> bool {
    let name = WorkspaceName::new("w").unwrap();
    let access = site.store.access(name, person(who)).await.unwrap();
    match access.standing {
        WorkspaceStanding::Open { member, .. } => member.is_some(),
        other => panic!("{other:?}"),
    }
}

/// O2 replaced O1 just before its end, and has not committed when a read
/// begins, past that end. The read waits, and shows O2. If the change is rolled
/// back, it shows neither.
#[tokio::test]
async fn pg_a_read_waits_while_an_offer_is_replaced() {
    for end in ENDS {
        for by_bob in [true, false] {
            let site = nearly_over().await;
            let mut first = Held::on(&site).await;
            let put = first.call().make_offer(&offer("o2", "bob"), &host()).await;
            let replaced = Some(OfferId::new("o1"));
            assert_eq!(done(put), OfferPut::Offered { replaced });
            site.clock.set(over());
            let got = if by_bob {
                first.then(offers_to_bob(&site), || {}, end).await
            } else {
                let [members, invitations, offers] = first.then(roster_of(&site), || {}, end).await;
                assert_eq!(members, ["alice"]);
                assert!(invitations.is_empty(), "{invitations:?}");
                offers
            };
            let want: &[&str] = if end == "COMMIT" { &["o2"] } else { &[] };
            assert_eq!(got, want, "{end}, read by Bob: {by_bob}");
        }
    }
}

/// Bob came in just before what let him in ended, and that has not committed
/// when a read begins, past the end. The read waits. Then what let him in is
/// gone and he is a member. If his coming in is rolled back, it has ended and he
/// is none. So a read that no longer shows it is never followed by one that has
/// him outside, and then by one that has him inside.
#[tokio::test]
async fn pg_a_read_waits_while_a_guest_comes_in() {
    for end in ENDS {
        for by_offer in [true, false] {
            for by_roster in [true, false] {
                let site = nearly_over().await;
                let mut first = Held::on(&site).await;
                let (id, bob) = (OfferId::new("o1"), person("bob"));
                let answer = if by_offer {
                    let kind = MemberKind::Person;
                    first.call().accept_offer(&id, &bob, kind).await
                } else {
                    let digest = InvitationDigest::of("i");
                    first.call().accept_invitation(digest, &bob).await
                };
                assert!(joined(Ok(done(answer))));
                site.clock.set(over());
                let case = format!("{end}, by offer: {by_offer}, by roster: {by_roster}");
                let came = end == "COMMIT";
                if by_roster {
                    let [members, invitations, offers] =
                        first.then(roster_of(&site), || {}, end).await;
                    let want: &[&str] = if came { &["alice", "bob"] } else { &["alice"] };
                    assert_eq!(members, want, "{case}");
                    assert!(invitations.is_empty(), "{case}: {invitations:?}");
                    assert!(offers.is_empty(), "{case}: {offers:?}");
                } else if by_offer {
                    let waits = first.then(offers_to_bob(&site), || {}, end).await;
                    assert!(waits.is_empty(), "{case}: {waits:?}");
                } else {
                    let open = first.then(invitation_i(&site), || {}, end).await;
                    assert_eq!(open, None, "{case}");
                }
                assert_eq!(is_member(&site, "bob").await, came, "{case}");
            }
        }
    }
}

/// The workspace is being deleted, and I has not ended. A read of the workspace
/// waits for that. Then there is nothing to show, or all is as before.
#[tokio::test]
async fn pg_a_read_waits_while_the_workspace_is_deleted() {
    async fn deleting(site: &Site) -> Held {
        let mut first = Held::on(site).await;
        let gone = first.call().delete(workspace_key(&w()), &host()).await;
        assert_eq!(done(gone), WorkspaceDelete::Deleted);
        first
    }
    for end in ENDS {
        let gone = end == "COMMIT";
        let site = nearly_over().await;
        let mut first = deleting(&site).await;
        let roster = first.then(site.store.roster(w()), || {}, end).await;
        assert_eq!(roster.unwrap().is_none(), gone, "{end}");

        let site = nearly_over().await;
        let mut first = deleting(&site).await;
        let open = first.then(invitation_i(&site), || {}, end).await;
        assert_eq!(open.is_none(), gone, "{end}: {open:?}");
    }
}

/// I is being withdrawn, and has not ended. What a read found before it waited is
/// not what it shows: it reads the row again.
#[tokio::test]
async fn pg_a_read_waits_while_what_it_found_is_withdrawn() {
    for end in ENDS {
        let site = nearly_over().await;
        let mut first = Held::on(&site).await;
        let (at, id) = (workspace_key(&w()), InvitationId::new("i"));
        let gone = first.call().withdraw_invitation(at, &id, &host()).await;
        assert_eq!(done(gone), Withdraw::Withdrawn);
        let open = first.then(invitation_i(&site), || {}, end).await;
        assert_eq!(open.is_none(), end == "COMMIT", "{end}: {open:?}");
    }
}

/// O1 is being withdrawn or declined, or its workspace deleted, and that has not
/// committed. Bob's list doesn't wait. It shows O1 as it was before that, and
/// past its end it doesn't. Once the change is committed O1 is gone.
#[tokio::test]
async fn pg_a_list_of_offers_waits_for_no_change_that_only_ends_one() {
    for by in ["withdrawal", "decline", "delete"] {
        let site = nearly_over().await;
        let mut first = Held::on(&site).await;
        let (at, id) = (workspace_key(&w()), OfferId::new("o1"));
        match by {
            "withdrawal" => {
                let gone = first.call().withdraw_offer(at, &id, &host()).await;
                assert_eq!(done(gone), Withdraw::Withdrawn);
            }
            "decline" => {
                let gone = first.call().decline_offer(&id, &person("bob")).await;
                assert_eq!(done(gone), Withdraw::Withdrawn);
            }
            _ => {
                let gone = first.call().delete(at, &host()).await;
                assert_eq!(done(gone), WorkspaceDelete::Deleted);
            }
        }
        assert_eq!(offers_to_bob(&site).await, ["o1"], "{by}");
        site.clock.set(over());
        assert!(offers_to_bob(&site).await.is_empty(), "{by}: it has ended");
        site.clock.set(over() - NANO);
        first.run("COMMIT").await;
        assert!(offers_to_bob(&site).await.is_empty(), "{by}: committed");
    }
}

/// Bob has an offer that he can't use, and one change takes away what forbids it
/// and puts something else in its place. So the offer is open neither before nor
/// after, and the list is without it each time. The list is held up at the table
/// that the second of two statements would read, and the change commits there. The
/// mix that a list in two statements could then show is:
///
/// - `remove`: his offer from before, and that he is no member from after;
/// - `block`: that he isn't blocked from before, and that its maker can manage
///   from after;
/// - `add`: that he is no member from before, and that he isn't blocked from
///   after.
#[tokio::test]
async fn pg_a_list_of_offers_is_read_at_one_instant() {
    for (change, table) in [
        ("remove", "workspace_members"),
        ("block", "workspace_members"),
        ("add", "workspace_blocks"),
    ] {
        let site = Site::new().await;
        site.make("w").await;
        let add = async |who, manage| {
            let added = site.store.add_member(w(), named(who, manage), AS_HOST);
            assert_eq!(added.await.unwrap(), MemberAdd::Added);
        };
        add("carol", true).await;
        let by = Actor::Person(Principal {
            issuer: person("carol").issuer,
            subject: person("carol").subject,
            session: None,
        });
        let put = site.store.make_offer(offer("o1", "bob"), by).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
        let manage = |manage| WorkspaceGrant {
            manage,
            ..WorkspaceGrant::default()
        };
        let (at, bob, carol) = (workspace_key(&w()), person("bob"), person("carol"));
        let block = WorkspaceBlock {
            who: bob.clone(),
            label: "Bob".into(),
        };
        assert_eq!(offers_to_bob(&site).await, ["o1"], "{change}: it is open");
        match change {
            "remove" => add("bob", false).await,
            "block" => {
                let set = site
                    .store
                    .set_grant(w(), carol.clone(), manage(false), HOST);
                assert_eq!(set.await.unwrap(), GrantSet::Changed);
            }
            _ => {
                let blocked = site.store.block(w(), block.clone(), HOST).await;
                assert_eq!(blocked.unwrap(), MemberBlock::Blocked);
            }
        }
        let before = offers_to_bob(&site).await;
        assert!(before.is_empty(), "{change}, before: {before:?}");
        let mut holder = Held::holding(&site, table).await;
        let (seen, ()) = tokio::join!(offers_to_bob(&site), async {
            holder.is_waited_for_by(1).await;
            match change {
                "remove" => {
                    let gone = holder.call().remove(at, &bob, &host()).await;
                    assert_eq!(done(gone), MemberRemove::Removed);
                }
                "block" => {
                    let blocked = holder.call().block(at, &block, &host()).await;
                    assert_eq!(done(blocked), MemberBlock::Blocked);
                    let mut call = holder.call();
                    let set = call.set_grant(at, &carol, &manage(true), &host()).await;
                    assert_eq!(done(set), GrantSet::Changed);
                }
                _ => {
                    let free = holder.call().unblock(at, &bob, &host()).await;
                    assert_eq!(done(free), MemberUnblock::Unblocked);
                    let member = named("bob", false);
                    let added = holder.call().add(at, &member, &host()).await;
                    assert_eq!(done(added), MemberAdd::Added);
                }
            }
            holder.run("COMMIT").await;
        });
        assert!(seen.is_empty(), "{change}: {seen:?}");
        let after = offers_to_bob(&site).await;
        assert!(after.is_empty(), "{change}, after: {after:?}");
    }
}

/// I has ended, and while a read of its digest waits for its workspace, another
/// workspace makes an invitation with the same digest. The read has not locked
/// that one, and doesn't answer it as if it were this one's.
#[tokio::test]
async fn pg_an_invitation_s_digest_goes_to_another_workspace_while_it_is_read() {
    let site = nearly_over().await;
    site.make("v").await;
    site.clock.set(over());
    let mut first = Held::on(&site).await;
    assert!(first
        .call()
        .lock(workspace_key(&w()))
        .await
        .unwrap()
        .is_some());
    let (read, ()) = tokio::join!(invitation_i(&site), async {
        first.is_waited_for_by(1).await;
        let theirs = NewInvitation {
            id: InvitationId::new("j"),
            workspace: WorkspaceId::new("v"),
            ..invitation("i", WEEK)
        };
        let put = site.store.invite(theirs, HOST).await;
        assert_eq!(put.unwrap(), InvitationPut::Invited);
        first.run("COMMIT").await;
    });
    assert_eq!(read, None);
    assert_eq!(invitation_i(&site).await.as_deref(), Some("j"));
}

/// The reads that look at no end wait for no change. They answer while a delete
/// is held, from before it.
#[tokio::test]
async fn pg_the_other_reads_wait_for_no_change() {
    let site = nearly_over().await;
    let mut first = Held::on(&site).await;
    let gone = first.call().delete(workspace_key(&w()), &host()).await;
    assert_eq!(done(gone), WorkspaceDelete::Deleted);
    assert!(is_member(&site, "alice").await);
    let told = site.store.history(w(), None, 1).await.unwrap();
    assert!(
        matches!(told[0].change, WorkspaceChange::Invited { .. }),
        "{told:?}"
    );
    let fresh = site.store.freshness(person("bob")).await.unwrap();
    assert_eq!((fresh.person, fresh.everyone), (0, 0));
    first.run("COMMIT").await;
}

/// A read of one workspace that looks at an end holds it, shared, until it ends.
#[tokio::test]
async fn pg_a_read_holds_its_workspace_shared() {
    let site = nearly_over().await;
    let want = [on_workspace(&site, "w", "ShareLock")];
    let mut read = Held::on(&site).await;
    let roster = read.call().roster(workspace_key(&w())).await;
    assert!(roster.unwrap().is_some());
    let held = advisory_locks(&mut read.watch, read.pid).await;
    assert_eq!(held, want);

    let mut read = Held::on(&site).await;
    let open = read.call().invitation(InvitationDigest::of("i")).await;
    assert!(open.unwrap().is_some());
    let held = advisory_locks(&mut read.watch, read.pid).await;
    assert_eq!(held, want);
}

/// A list of the offers to Bob holds one advisory lock, his, however many
/// workspaces have an offer to him, ended or open. Postgres keeps all such locks
/// in one pool of a fixed size, so a list that took one for each workspace could
/// leave other calls with none.
#[tokio::test]
async fn pg_a_list_of_offers_holds_the_person_and_nothing_else() {
    let site = Site::new().await;
    let make = async |ids: std::ops::Range<usize>| {
        for n in ids {
            let (at, id) = (format!("w{n}"), format!("o{n}"));
            site.make(&at).await;
            let put = site
                .store
                .make_offer(offer_in(&at, offer(&id, "bob")), HOST);
            assert_eq!(put.await.unwrap(), OfferPut::Offered { replaced: None });
        }
    };
    make(0..3).await;
    site.clock.advance(WEEK - NANO);
    make(3..6).await;
    let bob = [on_person(&site, "bob", "ShareLock")];
    for (open, passes) in [(6, NANO), (3, WEEK), (0, NANO)] {
        let mut list = Held::on(&site).await;
        let seen = list.call().offers_to(person_key(&person("bob"))).await;
        assert_eq!(seen.unwrap().len(), open);
        let held = advisory_locks(&mut list.watch, list.pid).await;
        assert_eq!(held, bob, "{open} are open");
        site.clock.advance(passes);
    }
}

/// The first offer ever to Bob is being made. His list waits for that, and then
/// shows the offer, or nothing if it was rolled back.
#[tokio::test]
async fn pg_a_list_of_offers_waits_while_the_first_one_is_made() {
    for end in ENDS {
        let site = Site::new().await;
        site.make("w").await;
        let mut first = Held::on(&site).await;
        let put = first.call().make_offer(&offer("o1", "bob"), &host()).await;
        assert_eq!(done(put), OfferPut::Offered { replaced: None });
        let waits = first.then(offers_to_bob(&site), || {}, end).await;
        let want: &[&str] = if end == "COMMIT" { &["o1"] } else { &[] };
        assert_eq!(waits, want, "{end}");
    }
}

/// Bob's list has begun when another workspace makes him an offer. That waits for
/// the list to end.
#[tokio::test]
async fn pg_a_new_offer_waits_for_a_list_of_offers() {
    let site = nearly_over().await;
    site.make("v").await;
    let mut list = Held::on(&site).await;
    let open = list.call().offers_to(person_key(&person("bob"))).await;
    assert_eq!(open.unwrap().len(), 1);
    let new = offer_in("v", offer("o2", "bob"));
    let put = list.then(site.store.make_offer(new, HOST), || {}, "COMMIT");
    let made = OfferPut::Offered { replaced: None };
    assert_eq!(put.await.unwrap(), made);
    assert_eq!(offers_to_bob(&site).await.len(), 2);
}

/// A new offer to Bob holds him while it waits for its workspace, and so does his
/// accept of one. If one of the two took them in the other order, each could hold
/// what the other waits for.
#[tokio::test]
async fn pg_a_call_that_adds_or_uses_an_offer_locks_the_person_first() {
    for accepts in [true, false] {
        let site = nearly_over().await;
        let (mut first, mut second) = (Held::on(&site).await, Held::on(&site).await);
        let held = first.call().lock(workspace_key(&w())).await;
        assert!(held.unwrap().is_some());
        let pid = second.pid;
        let (made, held) = tokio::join!(
            async {
                let mut call = second.call();
                if accepts {
                    let (id, bob) = (OfferId::new("o1"), person("bob"));
                    let answer = call.accept_offer(&id, &bob, MemberKind::Person).await;
                    joined(Ok(done(answer)))
                } else {
                    let put = call.make_offer(&offer("o2", "bob"), &host()).await;
                    let replaced = Some(OfferId::new("o1"));
                    done(put) == OfferPut::Offered { replaced }
                }
            },
            async {
                first.is_waited_for_by(1).await;
                let held = advisory_locks(&mut first.watch, pid).await;
                first.run("COMMIT").await;
                held
            }
        );
        assert!(made, "accepts: {accepts}");
        let mut waiting = on_workspace(&site, "w", "ExclusiveLock");
        waiting.4 = false;
        let want = [waiting, on_person(&site, "bob", "ExclusiveLock")];
        assert_eq!(held, want, "accepts: {accepts}");
    }
}

/// Bob's list has begun, and his accept waits for it. It reads the clock after
/// that wait, so if the offer has ended meanwhile it is gone.
#[tokio::test]
async fn pg_an_accept_waits_for_a_list_and_then_reads_the_clock() {
    for ends in [true, false] {
        let site = nearly_over().await;
        let mut list = Held::on(&site).await;
        let open = list.call().offers_to(person_key(&person("bob"))).await;
        assert_eq!(open.unwrap().len(), 1);
        let (id, kind) = (OfferId::new("o1"), MemberKind::Person);
        let accept = site.store.accept_offer(id, person("bob"), kind);
        let pass = || {
            if ends {
                site.clock.set(over());
            }
        };
        let came = joined(list.then(accept, pass, "COMMIT").await);
        assert_eq!(came, !ends, "ends: {ends}");
        assert_eq!(is_member(&site, "bob").await, came, "ends: {ends}");
    }
}

/// A read holds the workspace, a change waits for it, and a second read comes.
/// It waits behind the change, though the first read's lock would let it in, and
/// so sees what the change did. If it went first, enough reads could keep a
/// change waiting for good.
#[tokio::test]
async fn pg_a_read_waits_behind_a_change_that_waits() {
    let site = Site::new().await;
    site.make("w").await;
    let at = workspace_key(&w());
    let (mut first, mut change) = (Held::on(&site).await, Held::on(&site).await);
    let mut second = Held::on(&site).await;
    let (first_pid, change_pid) = (first.pid, change.pid);
    assert!(first.call().roster(at).await.unwrap().is_some());
    let (carol, by) = (named("carol", false), host());
    let (added, seen, ()) = tokio::join!(
        async {
            let added = change.call().add(at, &carol, &by).await;
            waited_for(&mut change.watch, change_pid, 1).await;
            change.run("COMMIT").await;
            done(added)
        },
        async {
            waited_for(&mut second.watch, first_pid, 1).await;
            second.call().roster(at).await.unwrap().unwrap()
        },
        async {
            waited_for(&mut first.watch, change_pid, 1).await;
            first.run("COMMIT").await;
        }
    );
    assert_eq!(added, MemberAdd::Added);
    assert!(seen.members.iter().any(|m| m.who == person("carol")));
}

/// Four connections read the roster without a pause, and one change comes. It
/// gets its turn within the lock timeout, or it would be an error.
#[tokio::test]
async fn pg_a_change_gets_its_turn_among_many_reads() {
    let site = Site::new().await;
    site.make("w").await;
    let config = site.config.clone().with_max_connections(4);
    let reads = config.workspace_store().await.unwrap();
    let (seen, changed) = (Cell::new(0), Cell::new(false));
    let read = async || {
        while !changed.get() {
            assert!(reads.roster(w()).await.unwrap().is_some());
            seen.set(seen.get() + 1);
        }
    };
    tokio::join!(read(), read(), read(), read(), async {
        while seen.get() < 8 {
            tokio::task::yield_now().await;
        }
        let added = site.store.add_member(w(), named("carol", false), AS_HOST);
        let added = added.await;
        changed.set(true);
        assert_eq!(added.unwrap(), MemberAdd::Added);
    });
}

/// O1 and I end while a read of them is stopped before it has them, and nothing
/// took their place. The answer is without them, though their rows are still in
/// the tables.
#[tokio::test]
async fn pg_what_ends_while_it_is_read_is_left_out() {
    let mut site = nearly_over().await;
    let clock = site.clock.clone();
    let end = || clock.set(over());
    let mut first = Held::holding(&site, "workspace_offers").await;
    let waits = first.then(offers_to_bob(&site), end, "COMMIT").await;
    assert!(waits.is_empty(), "{waits:?}");
    site.clock.set(over() - NANO);
    let mut first = Held::holding(&site, "workspace_offers").await;
    let [members, invitations, offers] = first.then(roster_of(&site), end, "COMMIT").await;
    assert_eq!(members, ["alice"]);
    assert!(invitations.is_empty(), "{invitations:?}");
    assert!(offers.is_empty(), "{offers:?}");
    site.clock.set(over() - NANO);
    let mut first = Held::holding(&site, "workspaces").await;
    let open = first.then(invitation_i(&site), end, "COMMIT").await;
    assert_eq!(open, None);
    assert_eq!(site.count("workspace_offers").await, 1);
    assert_eq!(site.count("workspace_invitations").await, 1);
}

/// A clock of readings set beforehand. Each runs its SQL just before it answers,
/// as another call can that commits between a read's rows and its clock. One
/// reading more than were set is a failure.
struct Readings {
    schema: Schema,
    left: Mutex<VecDeque<(String, SystemTime)>>,
}

impl Clock for Readings {
    fn now(&self) -> SystemTime {
        let next = self.left.lock().unwrap().pop_front();
        let (sql, now) = next.expect("a reading that was set");
        let sql = self.schema.sql(&sql);
        let ran = std::thread::spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
                sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
            });
        });
        ran.join().unwrap();
        now
    }
}

/// Has the store of `site` read `readings` in place of its clock.
async fn read_by<const N: usize>(
    site: &mut Site,
    readings: [(&str, SystemTime); N],
) -> Arc<Readings> {
    let clock = Arc::new(Readings {
        schema: site.schema.clone(),
        left: Mutex::new(readings.map(|(sql, now)| (sql.to_owned(), now)).into()),
    });
    let db = site.config.connect().await.unwrap();
    site.store = PostgresWorkspaceStore::with_clock(db, clock.clone());
    clock
}

/// A read has every row whose end it looks at when it reads the clock last. If it
/// read the clock first, a row that still counted by it could be swept before
/// the read came to it, and the answer would be without it. The clock deletes O1
/// and I as it is read, as a sweep can that reads its own a moment later.
#[tokio::test]
async fn pg_a_read_has_its_rows_before_it_reads_the_clock() {
    let sweep = "DELETE FROM $S.workspace_offers; DELETE FROM $S.workspace_invitations";
    let last = over() - NANO;
    for read in ["offers_to", "roster", "invitation"] {
        let mut site = nearly_over().await;
        if read == "offers_to" {
            read_by(&mut site, [("", last), (sweep, last)]).await;
        } else {
            read_by(&mut site, [(sweep, last)]).await;
        }
        match read {
            "offers_to" => assert_eq!(offers_to_bob(&site).await, ["o1"]),
            "roster" => {
                let [_, invitations, offers] = roster_of(&site).await;
                assert_eq!((invitations, offers), (vec!["i".into()], vec!["o1".into()]));
            }
            _ => assert_eq!(invitation_i(&site).await.as_deref(), Some("i")),
        }
        assert_eq!(site.count("workspace_offers").await, 0, "{read}");
    }
}

/// The offers A and B to Bob, from two workspaces of those names. Each ends so
/// many seconds after the start.
async fn a_and_b(ends: [(&str, u64); 2]) -> Site {
    let site = Site::new().await;
    for (at, secs) in ends {
        site.make(at).await;
        let new = NewOffer {
            lifetime: Duration::from_secs(secs),
            ..offer_in(at, offer(at, "bob"))
        };
        let put = site.store.make_offer(new, HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    }
    site
}

fn second(secs: u64) -> SystemTime {
    start() + Duration::from_secs(secs)
}

/// After the list of Bob's offers has its rows, A's workspace is deleted, and
/// then B ends. The list was A and B, then B, then nothing. It was never A.
#[tokio::test]
async fn pg_a_list_is_read_again_when_a_delete_and_an_end_pass_it() {
    let mut site = a_and_b([("a", 20), ("b", 10)]).await;
    let delete = "DELETE FROM $S.workspace_offers WHERE id = 'a'; \
                  DELETE FROM $S.workspace_members WHERE workspace_h = \
                  (SELECT id_h FROM $S.workspaces WHERE name = 'a'); \
                  UPDATE $S.workspaces SET title = NULL WHERE name = 'a'";
    let readings = [("", second(8)), (delete, second(11)), ("", second(11))];
    let clock = read_by(&mut site, readings).await;
    let seen = offers_to_bob(&site).await;
    assert!(seen.is_empty(), "{seen:?}");
    assert!(clock.left.lock().unwrap().is_empty(), "it was read again");
}

/// Bob is blocked in B's workspace. After the list has its rows he is unblocked,
/// and then A ends. The list was A, then A and B, then B. It was never empty, so
/// what each offer needs is read again too, and not only the ends.
///
/// The clock can also reach A's end exactly, and stay there. That end is crossed
/// by the reading that reaches it, and not again by the next: a third pass would
/// need a fourth reading, and there is none.
#[tokio::test]
async fn pg_a_list_is_read_again_when_an_unblock_and_an_end_pass_it() {
    for after in [11, 10] {
        let mut site = a_and_b([("a", 10), ("b", 20)]).await;
        let block = WorkspaceBlock {
            who: person("bob"),
            label: "Bob".into(),
        };
        let blocked = site.store.block(WorkspaceId::new("b"), block, HOST).await;
        assert_eq!(blocked.unwrap(), MemberBlock::Blocked);
        assert_eq!(offers_to_bob(&site).await, ["a"]);
        let unblock = "DELETE FROM $S.workspace_blocks";
        let after = second(after);
        let readings = [("", second(8)), (unblock, after), ("", after)];
        let clock = read_by(&mut site, readings).await;
        assert_eq!(offers_to_bob(&site).await, ["b"], "{after:?}");
        assert!(clock.left.lock().unwrap().is_empty(), "it was read again");
    }
}

/// The clock is past A's end at the first reading, and is set back before it by
/// the second. Bob is unblocked in B's workspace before the rows are read. The
/// list was empty, then A, then A and B. It was never B alone.
#[tokio::test]
async fn pg_a_list_is_read_again_when_the_clock_is_set_back() {
    let mut site = a_and_b([("a", 10), ("b", 20)]).await;
    let block = WorkspaceBlock {
        who: person("bob"),
        label: "Bob".into(),
    };
    let blocked = site.store.block(WorkspaceId::new("b"), block, HOST).await;
    assert_eq!(blocked.unwrap(), MemberBlock::Blocked);
    let unblock = "DELETE FROM $S.workspace_blocks";
    let readings = [(unblock, second(11)), ("", second(9)), ("", second(9))];
    let clock = read_by(&mut site, readings).await;
    let mut seen = offers_to_bob(&site).await;
    seen.sort();
    assert_eq!(seen, ["a", "b"]);
    assert!(clock.left.lock().unwrap().is_empty(), "it was read again");
}

/// The list is read once if no offer on it ends between the two readings, and
/// once more for each reading that finds one ended. An end is crossed by the
/// reading at that very instant. One that is past at the first reading, or that
/// is of an offer Bob can't use, isn't crossed.
#[tokio::test]
async fn pg_a_list_is_read_again_only_for_an_end_it_crosses() {
    for (readings, want) in [
        (&[8, 9][..], &["a", "b"][..]),
        (&[8, 10, 11], &["a"]),
        (&[8, 11, 20, 21], &[]),
        (&[10, 11], &["a"]),
        (&[20, 21], &[]),
    ] {
        let mut site = a_and_b([("a", 20), ("b", 10)]).await;
        let clock = read_by(&mut site, []).await;
        let set = readings.iter().map(|n| (String::new(), second(*n)));
        clock.left.lock().unwrap().extend(set);
        let mut seen = offers_to_bob(&site).await;
        seen.sort();
        assert_eq!(seen, want, "{readings:?}");
        assert!(clock.left.lock().unwrap().is_empty(), "{readings:?}");
    }
    let mut site = a_and_b([("a", 20), ("b", 10)]).await;
    let added = site
        .store
        .add_member(WorkspaceId::new("b"), named("bob", false), AS_HOST);
    assert_eq!(added.await.unwrap(), MemberAdd::Added);
    read_by(&mut site, [("", second(8)), ("", second(11))]).await;
    assert_eq!(offers_to_bob(&site).await, ["a"]);
}
