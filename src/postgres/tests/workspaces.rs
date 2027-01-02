//! The workspace store's cases that need the crate's insides (ADR-0030): the
//! contract on a schema migrated from version 7; the model; the exact end of a receipt,
//! on a clock the test sets; a move that fails leaves neither its receipt nor
//! anything else; a generation up to the last `u64` there is; each sweep goes
//! through its index and has a bound; what a delete leaves; a row that does
//! not decode is an error that names no value (invariants 53, 54); a change
//! whose history row can't be written leaves nothing; texts of any shape are
//! kept as the memory store keeps them; and the clock is the database's, read
//! at the statement. Two calls that overlap are in `overlaps`.

use std::collections::BTreeSet;
use std::time::SystemTime;

mod overlaps;

use super::super::workspaces::{
    Call, PostgresWorkspaceStore, SWEEP_INVITATIONS, SWEEP_OFFERS, SWEEP_RECEIPTS, SWEPT_PER_CALL,
};
use super::*;
use crate::workspaces::odd_texts::{walked, ODD};
use crate::workspaces::*;
use crate::{
    workspace_store_contract, Actor, ContractRun, ContractStores, IssuerId, ManualClock,
    MemoryWorkspaceStore, SubjectId,
};

const WEEK: Duration = Duration::from_secs(604_800);
const NANO: Duration = Duration::from_nanos(1);

const HOST: Actor = Actor::Host("test");

/// When a test's clock starts.
fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn person(subject: &str) -> WorkspacePerson {
    WorkspacePerson {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(subject),
    }
}

fn event(id: &str, lifetime: Duration) -> Option<EventReceipt> {
    Some(EventReceipt {
        event: AttributeEvent {
            source: "directory".into(),
            id: id.into(),
        },
        lifetime,
    })
}

fn named(subject: &str, manage: bool) -> WorkspaceMember {
    WorkspaceMember {
        who: person(subject),
        kind: MemberKind::Person,
        grant: WorkspaceGrant {
            roles: BTreeSet::new(),
            manage,
        },
        label: subject.into(),
    }
}

fn invitation(id: &str, lifetime: Duration) -> NewInvitation {
    NewInvitation {
        id: InvitationId::new(id),
        digest: InvitationDigest::of(id),
        workspace: WorkspaceId::new("w"),
        grant: WorkspaceGrant::default(),
        label: "Guest".into(),
        lifetime,
    }
}

fn offer(id: &str, to: &str) -> NewOffer {
    NewOffer {
        id: OfferId::new(id),
        workspace: WorkspaceId::new("w"),
        to: person(to),
        grant: WorkspaceGrant::default(),
        label: "Guest".into(),
        message: None,
        lifetime: WEEK,
    }
}

fn w() -> WorkspaceId {
    WorkspaceId::new("w")
}

/// A fresh schema, a store on it whose clock the test sets, and a connection
/// of the test's own beside the store's pool.
struct Site {
    config: PostgresConfig,
    schema: Schema,
    store: PostgresWorkspaceStore,
    clock: Arc<ManualClock>,
    side: PgConnection,
}

impl Site {
    async fn new() -> Self {
        let config = pg_made_at(POSTGRES_SCHEMA_VERSION).await;
        case_schemas::opened(&pg_url(), &config.schema).await;
        let clock = Arc::new(ManualClock::new(start()));
        let db = config.connect().await.unwrap();
        Self {
            schema: Schema::new(&config.schema).unwrap(),
            store: PostgresWorkspaceStore::with_clock(db, clock.clone()),
            clock,
            side: PgConnection::connect(&pg_url()).await.unwrap(),
            config,
        }
    }

    /// Makes the workspace `id`, named so too and managed by Alice.
    async fn make(&self, id: &str) {
        let new = NewWorkspace {
            workspace: Workspace {
                id: WorkspaceId::new(id),
                name: WorkspaceName::new(id).unwrap(),
                title: "Work".into(),
            },
            manager: person("alice"),
            roles: BTreeSet::new(),
            label: "Alice".into(),
        };
        let made = self.store.create(new, HOST).await.unwrap();
        assert_eq!(made, WorkspaceCreate::Created);
    }

    /// Runs `sql`, which names the schema `$S`, on the test's connection.
    async fn exec(&mut self, sql: &str) {
        let sql = self.schema.sql(sql);
        sqlx::raw_sql(sql).execute(&mut self.side).await.unwrap();
    }

    /// One `bigint` that `sql` answers on the test's connection.
    async fn scalar(&mut self, sql: &str) -> i64 {
        sqlx::query_scalar(self.schema.sql(sql))
            .fetch_one(&mut self.side)
            .await
            .unwrap()
    }

    /// How many rows `table` holds.
    async fn count(&mut self, table: &str) -> i64 {
        self.scalar(&format!("SELECT count(*) FROM $S.{table}"))
            .await
    }
}

/// On a schema made at version 7 and migrated, the store passes its contract,
/// the restart case included: the tables `migrate` creates keep rows as a
/// fresh schema's do (ADR-0021 D91). Each handle has a pool of its own.
#[tokio::test]
async fn pg_the_workspace_contract_passes_on_a_schema_migrated_from_version_7() {
    async fn handles(
        config: &PostgresConfig,
    ) -> Result<[Arc<dyn WorkspaceStore>; 2], PostgresError> {
        let a = Arc::new(config.workspace_store().await?);
        Ok([a, Arc::new(config.workspace_store().await?)])
    }
    let got = workspace_store_contract(|| async {
        let config = pg_made_at(7).await;
        case_schemas::opened(&pg_url(), &config.schema).await;
        config.migrate().await?;
        let first = handles(&config).await?;
        Ok::<_, PostgresError>(
            ContractStores::new(first).with_reopen(move || async move { handles(&config).await }),
        )
    })
    .await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The store agrees with the model on every generated sequence of calls,
/// ticks and races, answer by answer and, after every step, in all that can
/// be seen of the workspace, as the memory and SQLite stores do (ADR-0030,
/// "What proves it"). Its pool holds two connections, so the two calls of a
/// race run on two connections at once, and the answer has to be one that
/// some order of the two gives. It runs 64 sequences, as the SQLite store's
/// run does, since each step is ten transactions or more.
#[test]
fn pg_the_workspace_store_agrees_with_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let site = rt.block_on(Site::new());
    let (store, clock) = (Arc::new(site.store), site.clock);
    crate::workspace_model::agrees_with_the_model_in(&rt, store, clock, 64).unwrap();
}

/// An event is a repeat until just before its receipt ends, and new at that
/// instant, to the nanosecond, whether or not its row is still there. A repeat
/// in between doesn't lengthen it, and a later event doesn't shorten it. The
/// ended row goes at the next event about anyone.
#[tokio::test]
async fn pg_a_receipt_ends_at_its_instant_on_the_store_s_clock() {
    use AttributesChange::{Applied, Repeat};
    let mut site = Site::new().await;
    let store = &site.store;
    let send = async |who: &str, id: &str| {
        let sent = store.move_generation(person(who), event(id, WEEK));
        sent.await.unwrap()
    };
    assert_eq!(send("bob", "a").await, Applied);
    site.clock.advance(WEEK - NANO);
    assert_eq!(send("bob", "b").await, Applied);
    assert_eq!(send("bob", "a").await, Repeat);
    site.clock.advance(NANO);
    assert_eq!(send("bob", "b").await, Repeat);
    assert_eq!(send("bob", "a").await, Applied, "its ended row was there");
    assert_eq!(send("bob", "a").await, Repeat);
    site.clock.advance(WEEK - NANO);
    assert_eq!(send("carol", "c").await, Applied);
    let ended = "SELECT count(*) FROM $S.event_receipts WHERE event_id = 'b'";
    assert_eq!(site.scalar(ended).await, 0, "the ended row of b is gone");
    assert_eq!(site.count("event_receipts").await, 2);
}

/// A generation moves up to `u64::MAX` and no further: the move past it is
/// an error. It leaves no receipt for its event, and it is rolled back whole.
/// The same event works once the generation can move, and is a repeat after
/// that.
#[tokio::test]
async fn pg_a_move_that_fails_leaves_no_receipt() {
    let mut site = Site::new().await;
    let bob = || person("bob");
    async fn both(store: &PostgresWorkspaceStore) -> (u64, u64) {
        let held = store.freshness(person("bob")).await.unwrap();
        (held.person, held.everyone)
    }
    for sent in [
        site.store.move_generation(bob(), event("old", WEEK)).await,
        site.store.move_everyones_generation(None).await,
    ] {
        assert_eq!(sent.unwrap(), AttributesChange::Applied);
    }
    let set = |to: i64| {
        format!(
            "UPDATE $S.attribute_generations SET generation = {to}; \
             UPDATE $S.everyones_generation SET generation = {to}"
        )
    };
    site.exec(&set(i64::MAX - 1)).await;
    assert_eq!(both(&site.store).await, (u64::MAX - 1, u64::MAX - 1));
    site.store.move_generation(bob(), None).await.unwrap();
    site.store.move_everyones_generation(None).await.unwrap();
    assert_eq!(both(&site.store).await, (u64::MAX, u64::MAX));

    site.clock.advance(WEEK);
    for sent in [
        site.store.move_generation(bob(), event("old", WEEK)).await,
        site.store.move_generation(bob(), event("new", WEEK)).await,
        site.store
            .move_everyones_generation(event("new", WEEK))
            .await,
    ] {
        let e = sent.expect_err("a move past the last generation");
        let source = std::error::Error::source(&e).unwrap().to_string();
        assert!(
            source.ends_with("failed: out of range: a generation"),
            "{source}"
        );
    }
    assert_eq!(both(&site.store).await, (u64::MAX, u64::MAX));
    let ends = "SELECT expires_s FROM $S.event_receipts WHERE event_id = 'old'";
    assert_eq!(site.scalar(ends).await, 2_000_604_800, "as it was");
    assert_eq!(site.count("event_receipts").await, 1);

    site.exec(&set(0)).await;
    let sent = site.store.move_generation(bob(), event("new", WEEK)).await;
    assert_eq!(sent.unwrap(), AttributesChange::Applied);
    let sent = site.store.move_generation(bob(), event("new", WEEK)).await;
    assert_eq!(sent.unwrap(), AttributesChange::Repeat);
    assert_eq!(both(&site.store).await.0, (1 << 63) + 1);
    let sent = site.store.move_generation(bob(), event("x", Duration::MAX));
    let e = sent
        .await
        .expect_err("a receipt that ends past the clock's range");
    assert_eq!(
        std::error::Error::source(&e).unwrap().to_string(),
        "postgres store: move_generation failed: out of range: a lifetime"
    );
    assert_eq!(site.count("event_receipts").await, 1);
    assert_eq!(both(&site.store).await.0, (1 << 63) + 1);
}

/// The plan of `sql`, a line for each step, with what `bind` gives it.
async fn plan_of(
    conn: &mut PgConnection,
    sql: AssertSqlSafe<String>,
    bind: impl FnOnce(Explained) -> Explained,
) -> Vec<String> {
    bind(sqlx::query_scalar(sql)).fetch_all(conn).await.unwrap()
}

type Explained =
    sqlx::query::QueryScalar<'static, sqlx::Postgres, String, sqlx::postgres::PgArguments>;

/// Receipts that have run out are found through the index on their end, so a
/// call reads none that has not. The planner is told not to read the whole
/// table, which it would choose for one as small as this.
#[tokio::test]
async fn pg_the_sweep_of_receipts_goes_through_the_index_on_the_end() {
    let mut site = Site::new().await;
    let mut tx = site.side.begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();
    let explained = format!("EXPLAIN (COSTS OFF) {SWEEP_RECEIPTS}");
    let explained = site.schema.sql(&explained);
    let plan = plan_of(&mut tx, explained, |q| {
        q.bind(1i64).bind(1i32).bind(SWEPT_PER_CALL)
    });
    let plan = plan.await;
    let through =
        |step: &String| step.contains("Index Scan") && step.contains("event_receipts_expires");
    assert!(plan.iter().any(through), "{plan:?}");
}

/// The oldest ended rows are W's, one more than a sweep's bound, and V has
/// 10,000 behind them. A call in V clears W of all but its newest, and none of
/// V. It reads neither the backlog nor all of W for that: each of its two
/// statements finds its rows through an index, in the order it wants them.
#[tokio::test]
async fn pg_a_sweep_clears_the_workspace_that_has_the_oldest_row() {
    let mut site = Site::new().await;
    site.make("w").await;
    site.make("v").await;
    let ended = SWEPT_PER_CALL + 1;
    for (table, sweep, columns) in [
        (
            "workspace_invitations",
            SWEEP_INVITATIONS,
            "(digest, id_h, id, workspace_h, roles, manage, label, actor, \
             made_s, made_ns, expires_s, expires_ns) \
             SELECT sha256(int4send(n)), sha256(int4send(n)), int4send(n), id_h, \
             '[]', false, '', '', 0, 0, n, 0",
        ),
        (
            "workspace_offers",
            SWEEP_OFFERS,
            "(id_h, id, workspace_h, person_h, issuer, subject, roles, manage, label, actor, \
             made_s, made_ns, expires_s, expires_ns) \
             SELECT sha256(int4send(n)), int4send(n), id_h, sha256(int4send(n)), '', '', \
             '[]', false, '', '', 0, 0, n, 0",
        ),
    ] {
        for (at, first, last) in [("w", 1, ended), ("v", ended + 1, ended + 10_000)] {
            site.exec(&format!(
                "INSERT INTO $S.{table} {columns} \
                 FROM $S.workspaces, generate_series({first}, {last}) AS n WHERE name = '{at}'"
            ))
            .await;
        }
        site.exec(&format!("ANALYZE $S.{table}")).await;
        let explain = |sql: &str| site.schema.sql(&format!("EXPLAIN (COSTS OFF) {sql}"));
        let (oldest, clear) = (explain(sweep.oldest), explain(sweep.clear));
        let at = crate::sql_encode::workspaces::workspace_key(&w());
        let when = 1_000_000i64;
        let oldest = plan_of(&mut site.side, oldest, |q| q.bind(when).bind(0i32)).await;
        let clear = plan_of(&mut site.side, clear, |q| {
            q.bind(when).bind(0i32).bind(at).bind(SWEPT_PER_CALL)
        });
        let clear = clear.await;
        for (plan, index) in [(oldest, "expires"), (clear, "workspace")] {
            let through = format!("Index Scan using {table}_{index} on");
            assert!(plan.iter().any(|step| step.contains(&through)), "{plan:?}");
            let slow = |step: &String| step.contains("Sort") || step.contains("Seq Scan");
            assert!(!plan.iter().any(slow), "{plan:?}");
        }

        let v = || WorkspaceId::new("v");
        if table == "workspace_offers" {
            let new = NewOffer {
                workspace: v(),
                ..offer("o", "bob")
            };
            let put = site.store.make_offer(new, HOST).await.unwrap();
            assert_eq!(put, OfferPut::Offered { replaced: None });
        } else {
            let new = NewInvitation {
                workspace: v(),
                ..invitation("i", WEEK)
            };
            let put = site.store.invite(new, HOST).await.unwrap();
            assert_eq!(put, InvitationPut::Invited);
        }
        let left = format!("SELECT count(*) FROM $S.{table} WHERE expires_s <= {ended}");
        assert_eq!(site.scalar(&left).await, 1, "{table}");
        let newest = format!("SELECT min(expires_s) FROM $S.{table}");
        assert_eq!(site.scalar(&newest).await, ended, "{table}");
        assert_eq!(site.count(table).await, 10_002, "{table}");
    }
}

/// A sweep that finds more ended rows than its bound deletes the oldest ones
/// and leaves the rest to the next. The rows left count for nothing: an event
/// with one of them is new.
#[tokio::test]
async fn pg_a_sweep_has_a_bound_and_what_it_leaves_counts_for_nothing() {
    let mut site = Site::new().await;
    let ended = SWEPT_PER_CALL + 2;
    site.exec(&format!(
        "INSERT INTO $S.event_receipts \
         (receipt_h, source, event_id, target_kind, issuer, subject, expires_s, expires_ns) \
         SELECT sha256(int4send(n)), 's', int4send(n), 0, '', '', n, 0 \
         FROM generate_series(1, {ended}) AS n"
    ))
    .await;
    let send = |id| site.store.move_generation(person("bob"), event(id, NANO));
    assert_eq!(send("a").await.unwrap(), AttributesChange::Applied);
    let left = "SELECT count(*) FROM $S.event_receipts WHERE source = 's' AND expires_s > ";
    let newest = site.scalar(&format!("{left}{SWEPT_PER_CALL}")).await;
    assert_eq!((newest, site.count("event_receipts").await), (2, 3));
    site.clock.advance(NANO);
    let again = site.store.move_generation(person("bob"), event("a", WEEK));
    assert_eq!(again.await.unwrap(), AttributesChange::Applied);
    assert_eq!(site.count("event_receipts").await, 1);
}

/// A delete leaves the history, and one row that keeps the id and the name
/// spent, without the title. Nothing else is left in any of the workspace's
/// tables, a block included, which no call could show.
#[tokio::test]
async fn pg_a_delete_leaves_the_history_and_a_spent_row() {
    let mut site = Site::new().await;
    site.make("w").await;
    let rule = WorkspaceRule {
        attribute: AttributeName::new("team"),
        value: AttributeValue::Text("blue".into()),
        grant: WorkspaceGrant::default(),
    };
    site.store.set_rule(w(), rule, HOST).await.unwrap();
    let block = WorkspaceBlock {
        who: person("mallory"),
        label: "Mallory".into(),
    };
    site.store.block(w(), block, HOST).await.unwrap();
    let shown = site.store.show_in_searches(w(), person("alice")).await;
    assert_eq!(shown.unwrap(), SearchShow::Shown);
    let put = site.store.invite(invitation("i", WEEK), HOST).await;
    assert_eq!(put.unwrap(), InvitationPut::Invited);
    let put = site.store.make_offer(offer("o", "carol"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    let emptied = [
        "workspace_members",
        "workspace_rules",
        "workspace_blocks",
        "workspace_yeses",
        "workspace_invitations",
        "workspace_offers",
    ];
    for table in emptied {
        assert_eq!(site.count(table).await, 1, "{table}, before the delete");
    }
    let told = site.count("workspace_history").await;
    let gone = site.store.delete(w(), HOST).await.unwrap();
    assert_eq!(gone, WorkspaceDelete::Deleted);
    let spent = "SELECT count(*) FROM $S.workspaces WHERE name = 'w' AND title IS NULL";
    assert_eq!(site.scalar(spent).await, 1);
    assert_eq!(site.count("workspaces").await, 1);
    assert_eq!(site.count("workspace_history").await, told + 1);
    for table in emptied {
        assert_eq!(site.count(table).await, 0, "{table}, after the delete");
    }
}

/// A row that does not decode is the backend error at the call that reads
/// it, never an answer, and neither the error nor the store's own `Debug`
/// has a value in it.
#[tokio::test]
async fn pg_a_row_that_does_not_decode_is_an_error_with_no_value() {
    let mut site = Site::new().await;
    site.make("w").await;
    site.exec(
        "UPDATE $S.workspace_history SET change = '{\"renamed\":\"x-value\"}'; \
         UPDATE $S.workspace_members SET kind = 7",
    )
    .await;
    let read = site.store.history(w(), None, 1).await.unwrap_err();
    let seen = site.store.roster(w()).await.unwrap_err();
    site.exec("UPDATE $S.workspace_members SET kind = 0, label = '\\xff'")
        .await;
    let text = site.store.roster(w()).await.unwrap_err();
    for (e, want) in [
        (read, "history failed: decode a change of a workspace"),
        (seen, "roster failed: decode a member's kind"),
        (text, "roster failed: decode a text that is not UTF-8"),
    ] {
        let source = std::error::Error::source(&e).unwrap().to_string();
        assert_eq!(source, format!("postgres store: {want}"));
        assert!(!format!("{e} {e:?}").contains("x-value"));
    }
    let shown = format!("{:?}", site.store);
    assert_eq!(shown, "PostgresWorkspaceStore { .. }");
}

/// A change whose history row can't be written, its last write or nearly, is
/// an error that leaves the workspace as it was. Each works once the row can
/// be written.
#[tokio::test]
async fn pg_a_change_whose_history_fails_leaves_nothing() {
    async fn seen(store: &PostgresWorkspaceStore) -> impl PartialEq + std::fmt::Debug {
        (
            store.roster(w()).await.unwrap(),
            store
                .access(WorkspaceName::new("w").unwrap(), person("bob"))
                .await
                .unwrap(),
            store.history(w(), None, 100).await.unwrap(),
        )
    }
    let mut site = Site::new().await;
    site.make("w").await;
    let added = site.store.add_member(w(), named("bob", false), "test");
    assert_eq!(added.await.unwrap(), MemberAdd::Added);
    let shown = site.store.show_in_searches(w(), person("bob")).await;
    assert_eq!(shown.unwrap(), SearchShow::Shown);
    let put = site.store.invite(invitation("i", WEEK), HOST).await;
    assert_eq!(put.unwrap(), InvitationPut::Invited);
    let put = site.store.make_offer(offer("o", "carol"), HOST).await;
    assert_eq!(put.unwrap(), OfferPut::Offered { replaced: None });
    let before = seen(&site.store).await;
    site.exec(
        "CREATE FUNCTION $S.refuse() RETURNS trigger LANGUAGE plpgsql \
         AS 'BEGIN RAISE EXCEPTION ''refused''; END'; \
         CREATE TRIGGER refuse BEFORE INSERT ON $S.workspace_history \
         FOR EACH ROW EXECUTE FUNCTION $S.refuse()",
    )
    .await;
    let block = WorkspaceBlock {
        who: person("bob"),
        label: "Bob".into(),
    };
    let digest = InvitationDigest::of("i");
    let (store, bob, carol) = (&site.store, || person("bob"), || person("carol"));
    let failed = [
        store.remove_member(w(), bob(), HOST).await.is_err(),
        store.block(w(), block, HOST).await.is_err(),
        store
            .accept_invitation(digest, person("dan"))
            .await
            .is_err(),
        store.make_offer(offer("p", "carol"), HOST).await.is_err(),
        store
            .accept_offer(OfferId::new("o"), carol(), MemberKind::Person)
            .await
            .is_err(),
        store.delete(w(), HOST).await.is_err(),
    ];
    assert_eq!(failed, [true; 6]);
    assert_eq!(seen(&site.store).await, before);
    site.exec("DROP TRIGGER refuse ON $S.workspace_history")
        .await;
    let joined = site.store.accept_invitation(digest, person("dan")).await;
    assert!(matches!(joined.unwrap(), WorkspaceJoin::Joined(_)));
    let gone = site.store.delete(w(), HOST).await.unwrap();
    assert_eq!(gone, WorkspaceDelete::Deleted);
}

/// A text a host passes may be empty, or hold a NUL, a quote or a character
/// outside the basic plane. In every place one can go, the store shows what
/// the memory store shows, and two texts that differ after a NUL stay two.
#[tokio::test]
async fn pg_texts_of_any_shape_are_kept_as_the_memory_store_keeps_them() {
    let site = Site::new().await;
    let memory = MemoryWorkspaceStore::new(site.clock.clone());
    for (n, odd) in ODD.into_iter().enumerate() {
        let mut seen = Vec::new();
        for store in [&site.store as &dyn WorkspaceStore, &memory] {
            seen.push(walked(store, n, odd).await);
        }
        assert_eq!(seen[0], seen[1], "{odd:?}");
    }
}

/// An event's source, its id and a person's names can each be longer than an
/// entry of an index may be, and their receipt is held all the same.
#[tokio::test]
async fn pg_a_receipt_of_long_texts_is_held() {
    let site = Site::new().await;
    // Random, so that Postgres can't compress it to fit.
    let long = || {
        let words = std::iter::repeat_with(|| format!("{:016x}", rand::random::<u64>()));
        words.take(1_000).collect::<String>()
    };
    let who = WorkspacePerson {
        issuer: IssuerId::new(long()),
        subject: SubjectId::new(long()),
    };
    let sent = EventReceipt {
        event: AttributeEvent {
            source: long(),
            id: long(),
        },
        lifetime: WEEK,
    };
    for want in [AttributesChange::Applied, AttributesChange::Repeat] {
        let moved = site.store.move_generation(who.clone(), Some(sent.clone()));
        assert_eq!(moved.await.unwrap(), want);
    }
}

/// With no clock of a test's, the store reads the database's at each
/// statement: two readings in one transaction differ, where `now()` would be
/// the same, and each is the machine's to about a second.
#[tokio::test]
async fn pg_the_workspace_store_reads_the_clock_and_not_the_transaction_s_start() {
    let (db, _pool) = pg_db().await;
    let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    let mut call = Call {
        c: &mut tx,
        db: &db,
        clock: None,
    };
    let first = call.now().await.unwrap();
    pg_sleep(call.c, 20).await.unwrap();
    let second = call.now().await.unwrap();
    assert!(second >= first + Duration::from_millis(20), "{second:?}");
    let machine = SystemTime::now();
    for read in [first, second] {
        let apart = machine
            .duration_since(read)
            .unwrap_or_else(|e| e.duration());
        assert!(apart < Duration::from_secs(2), "{read:?} at {machine:?}");
    }
}

/// The store's clock is the database's but in janiform's own tests: its
/// fields are private, `new` leaves the clock `None`, and the one `fn` that
/// takes a clock is `with_clock`, under `#[cfg(test)]`.
#[test]
fn the_workspace_store_s_clock_is_set_only_in_janiform_s_tests() {
    let source = include_str!("../workspaces.rs");
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let fields: Vec<&str> = lines
        .iter()
        .copied()
        .skip_while(|l| *l != "pub struct PostgresWorkspaceStore {")
        .skip(1)
        .take_while(|l| *l != "}")
        .filter(|l| !l.starts_with("//"))
        .collect();
    assert_eq!(fields, ["db: Db,", "clock: Option<Arc<dyn Clock>>,"]);
    assert_eq!(source.matches("clock: Some(").count(), 1);
    let setters: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains("fn ") && lines[i].contains("Arc<dyn Clock>"))
        .collect();
    let [setter] = setters[..] else {
        panic!("{setters:?}");
    };
    assert!(lines[setter].starts_with("pub(super) fn with_clock("));
    assert_eq!(lines[setter - 1], "#[cfg(test)]");
    let some = lines.iter().position(|l| *l == "clock: Some(clock),");
    let next = (setter + 1..lines.len()).find(|&i| lines[i].contains("fn "));
    assert!(
        (setter..next.unwrap()).contains(&some.unwrap()),
        "Some(clock) outside with_clock"
    );
}
