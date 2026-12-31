//! Two calls of the workspace store that overlap (ADR-0030). The first runs on
//! a connection of the test's own, up to its end, and stays open there. The
//! second is the store's. It is seen in `pg_locks` to wait for the first, and
//! only then does the first commit or, in a second run, roll back. So each case
//! is one known order, and no case depends on time passing.
//!
//! A race that the contract runs is any order the two happen to take. These are
//! the orders that a lock left out, or taken too late, answers wrongly.
//!
//! The same is done to a read that is halfway, by a lock on a table it has yet
//! to read. Its snapshot is older than that wait, since the first statement of
//! every transaction of the store takes it. So what the first call commits is
//! not in it, and the clock moves before the read goes on.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::super::workspaces::{End, Target};
use super::*;
use crate::sql_encode::workspaces::{offer_key, workspace_key};
use crate::AttributesChange::{Applied, Repeat};
use crate::Clock;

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
        held.lock(table).await;
        held
    }

    async fn lock(&mut self, table: &str) {
        let sql = format!("LOCK TABLE $S.{table} IN ACCESS EXCLUSIVE MODE");
        self.run(&sql).await;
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
        for _ in 0..250 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_catalog.pg_locks \
                 WHERE NOT granted AND $1 = ANY (pg_catalog.pg_blocking_pids(pid))",
            )
            .bind(self.pid)
            .fetch_one(&mut self.watch)
            .await
            .unwrap();
            if waiting == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{n} calls did not come to wait for the first");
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

    /// Runs `read` until it waits for the table this transaction holds, then
    /// `change` here, and commits that once the clock is at `then`.
    async fn during<T>(
        &mut self,
        read: impl std::future::Future<Output = T>,
        change: impl AsyncFnOnce(&mut Self),
        then: SystemTime,
    ) -> T {
        let (answer, ()) = tokio::join!(read, async {
            self.is_waited_for_by(1).await;
            change(self).await;
            self.clock.set(then);
            self.run("COMMIT").await;
        });
        answer
    }

    /// Makes `new`, which replaces the offer `old`.
    async fn replace(&mut self, old: &str, new: NewOffer) {
        let put = self.call().make_offer(&new, &host()).await;
        let replaced = Some(OfferId::new(old));
        assert_eq!(done(put), OfferPut::Offered { replaced });
    }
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

/// The ids of the offers Bob could accept, which are all in one workspace.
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
            first.call().sweep(SWEEP_RECEIPTS, over).await.unwrap();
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

/// Bob's offer O1 runs out, and another call's sweep deletes it, while O2 is
/// being made. O2 replaced nothing, and it lasts its whole lifetime from when
/// the call went on.
#[tokio::test]
async fn pg_an_offer_ends_and_is_swept_while_another_is_made() {
    for end in ENDS {
        let site = Site::new().await;
        site.make("w").await;
        let put = site.store.make_offer(offer("o1", "bob"), HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
        let (last, over) = (start() + WEEK - NANO, start() + WEEK + NANO);
        site.clock.set(last);
        let mut first = Held::on(&site).await;
        first.call().sweep(SWEEP_OFFERS, over).await.unwrap();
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
    let to_bob = |at: &str, id: &str| offer_in(at, offer(id, "bob"));
    for (at, id) in [("w", "ended-w"), ("v", "ended-v")] {
        let put = site.store.make_offer(to_bob(at, id), HOST).await;
        assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    }
    site.clock.advance(WEEK);
    let gate: i64 = rand::random();
    site.exec(&format!(
        "CREATE FUNCTION $S.gate() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN \
         PERFORM pg_catalog.pg_advisory_xact_lock_shared({gate}); RETURN NEW; END'; \
         CREATE TRIGGER gate BEFORE INSERT ON $S.workspace_history \
         FOR EACH ROW EXECUTE FUNCTION $S.gate()"
    ))
    .await;
    let mut holder = Held::on(&site).await;
    holder
        .run(&format!("SELECT pg_catalog.pg_advisory_xact_lock({gate})"))
        .await;
    let (mut a, mut b) = (Held::on(&site).await, Held::on(&site).await);
    async fn make(held: &mut Held, new: NewOffer) -> OfferPut {
        let put = held.call().make_offer(&new, &host()).await;
        held.run("COMMIT").await;
        done(put)
    }
    let (in_w, in_v, ()) = tokio::join!(
        make(&mut a, to_bob("w", "new-w")),
        make(&mut b, to_bob("v", "new-v")),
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

/// Alice's link is withdrawn, and then she can manage again, while it is being
/// read. There was no instant when it could be used, so it isn't shown. The
/// other link, which was not withdrawn, shows that hers are good again.
#[tokio::test]
async fn pg_an_invitation_is_read_at_one_instant() {
    let site = Site::new().await;
    site.make("w").await;
    let alice = Actor::Person(crate::Principal {
        issuer: person("alice").issuer,
        subject: person("alice").subject,
        session: None,
    });
    let added = site.store.add_member(w(), named("carol", true), AS_HOST);
    assert_eq!(added.await.unwrap(), MemberAdd::Added);
    for id in ["i", "j"] {
        let put = site.store.invite(invitation(id, WEEK), alice.clone()).await;
        assert_eq!(put.unwrap(), InvitationPut::Invited);
    }
    let grant = WorkspaceGrant::default();
    let demoted = site.store.set_grant(w(), person("alice"), grant, HOST);
    assert_eq!(demoted.await.unwrap(), GrantSet::Changed);
    let mut holder = Held::on(&site).await;
    holder
        .run("LOCK TABLE $S.workspace_members IN ACCESS EXCLUSIVE MODE")
        .await;
    let digest = InvitationDigest::of;
    let (read, ()) = tokio::join!(site.store.invitation(digest("i")), async {
        holder.is_waited_for_by(1).await;
        let id = InvitationId::new("i");
        let gone = site.store.withdraw_invitation(w(), id, HOST).await;
        assert_eq!(gone.unwrap(), Withdraw::Withdrawn);
        holder
            .run("UPDATE $S.workspace_members SET manage = true; COMMIT")
            .await;
    });
    assert_eq!(read.unwrap(), None);
    let other = site.store.invitation(digest("j")).await.unwrap();
    assert!(other.is_some(), "Alice's links are good again");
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

/// O2 replaces O1 just before it ends, after the read's snapshot, and the read
/// goes on once O1 has ended. An offer waited for Bob all along, so he is shown
/// one.
#[tokio::test]
async fn pg_offers_are_read_while_one_is_replaced_and_ends() {
    let site = nearly_over().await;
    let mut first = Held::holding(&site, "workspace_offers").await;
    let replace = async |first: &mut Held| first.replace("o1", offer("o2", "bob")).await;
    let got = first.during(offers_to_bob(&site), replace, over()).await;
    assert_eq!(got, ["o2"]);
}

/// The same for the managers' view of the offers.
#[tokio::test]
async fn pg_a_roster_is_read_while_an_offer_is_replaced_and_ends() {
    let site = nearly_over().await;
    let mut first = Held::holding(&site, "workspace_offers").await;
    let replace = async |first: &mut Held| first.replace("o1", offer("o2", "bob")).await;
    let [members, _, offers] = first.during(roster_of(&site), replace, over()).await;
    assert_eq!(members, ["alice"]);
    assert_eq!(offers, ["o2"]);
}

/// Bob comes in just before what lets him in ends, after the read's snapshot,
/// and the read goes on once it has ended. The roster has him as a member: it
/// never has neither him nor what waited for him.
#[tokio::test]
async fn pg_a_roster_is_read_while_a_guest_comes_in_and_the_way_in_ends() {
    for by_offer in [true, false] {
        let site = nearly_over().await;
        let table = match by_offer {
            true => "workspace_offers",
            false => "workspace_invitations",
        };
        let mut first = Held::holding(&site, table).await;
        let come_in = async |first: &mut Held| {
            let (id, bob) = (OfferId::new("o1"), person("bob"));
            let answer = if by_offer {
                let kind = MemberKind::Person;
                first.call().accept_offer(&id, &bob, kind).await
            } else {
                let digest = InvitationDigest::of("i");
                first.call().accept_invitation(digest, &bob).await
            };
            assert!(joined(Ok(done(answer))));
        };
        let [members, invitations, offers] = first.during(roster_of(&site), come_in, over()).await;
        assert_eq!(members, ["alice", "bob"], "by offer: {by_offer}");
        assert!(invitations.is_empty(), "{invitations:?}");
        assert!(offers.is_empty(), "{offers:?}");
    }
}

/// O1 and I end while they are being read, and nothing took their place. The
/// answer is without them, though their rows are still in the tables.
#[tokio::test]
async fn pg_what_ends_while_it_is_read_is_left_out() {
    let mut site = nearly_over().await;
    let mut first = Held::holding(&site, "workspace_offers").await;
    let got = first.during(offers_to_bob(&site), async |_| (), over());
    assert!(got.await.is_empty());
    site.clock.set(over() - NANO);
    let mut first = Held::holding(&site, "workspace_offers").await;
    let [members, invitations, offers] = first.during(roster_of(&site), async |_| (), over()).await;
    assert_eq!(members, ["alice"]);
    assert!(invitations.is_empty(), "{invitations:?}");
    assert!(offers.is_empty(), "{offers:?}");
    assert_eq!(site.count("workspace_offers").await, 1);
    assert_eq!(site.count("workspace_invitations").await, 1);
}

/// O1 is replaced by O2 and ends during the first attempt, and O2 by O3 during
/// the second. The third finds O3. The second holder asks for the table while
/// the first attempt waits for it, so it has the table once that attempt ends,
/// and the second attempt waits in its turn.
#[tokio::test]
async fn pg_offers_are_read_while_two_end_one_after_the_other() {
    let site = nearly_over().await;
    let day = WEEK / 7;
    let mut first = Held::holding(&site, "workspace_offers").await;
    let mut second = Held::on(&site).await;
    let (got, ()) = tokio::join!(offers_to_bob(&site), async {
        first.is_waited_for_by(1).await;
        let short = NewOffer {
            lifetime: day,
            ..offer("o2", "bob")
        };
        first.replace("o1", short).await;
        tokio::join!(second.lock("workspace_offers"), async {
            first.is_waited_for_by(2).await;
            site.clock.set(over());
            first.run("COMMIT").await;
        });
        second.is_waited_for_by(1).await;
        second.replace("o2", offer("o3", "bob")).await;
        site.clock.set(over() - NANO + day);
        second.run("COMMIT").await;
    });
    assert_eq!(got, ["o3"]);
}

/// A clock on which O1 and I end during every attempt of a read: of its two
/// readings, the first is just before their end and the second is at it.
struct AlwaysEnding(AtomicUsize);

impl Clock for AlwaysEnding {
    fn now(&self) -> SystemTime {
        match self.0.fetch_add(1, Ordering::SeqCst) % 2 {
            0 => over() - NANO,
            _ => over(),
        }
    }
}

/// A read that can't be sure of any attempt goes on until the call timeout, and
/// is then an error. It never answers without what might have been replaced.
#[tokio::test]
async fn pg_a_read_whose_every_attempt_meets_an_end_times_out() {
    let site = nearly_over().await;
    let config = site.config.clone();
    let config = config.with_call_timeout(Duration::from_millis(500));
    let clock = Arc::new(AlwaysEnding(AtomicUsize::new(0)));
    let db = config.connect().await.unwrap();
    let store = PostgresWorkspaceStore::with_clock(db, clock.clone());
    let offers = store.offers_to(person("bob")).await.unwrap_err();
    let readings = clock.0.load(Ordering::SeqCst);
    assert!(readings > 2, "one attempt is not all: {readings}");
    let roster = store.roster(w()).await.unwrap_err();
    for (e, read) in [(offers, "offers_to"), (roster, "roster")] {
        let source = std::error::Error::source(&e).unwrap().to_string();
        assert_eq!(source, format!("postgres store: {read} failed: timed out"));
    }
}
