//! The workspace store's cases that need the crate's insides (ADR-0030): the
//! contract on a file migrated from version 7; the model; the exact end of a receipt, on
//! a clock the test sets; a move that fails leaves neither its receipt nor its
//! sweep; a generation up to the last `u64` there is; each sweep goes through
//! its index; what a delete leaves; and a row that does not decode is an error
//! that names no value (invariants 53, 54). That it sends no bare `BEGIN` is in
//! `every_transaction_the_store_begins_is_immediate`, with the others.

use std::collections::BTreeSet;

use super::super::workspaces::{SWEEP_INVITATIONS, SWEEP_OFFERS, SWEEP_RECEIPTS};
use super::*;
use crate::workspace_model;
use crate::workspaces::*;
use crate::{workspace_store_contract, Actor, ContractRun, ManualClock};

const WEEK: Duration = Duration::from_secs(604_800);
const NANO: Duration = Duration::from_nanos(1);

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

const HOST: Actor = Actor::Host("test");

/// Makes the workspace `w`, managed by Alice.
async fn make(store: &SqliteWorkspaceStore) {
    let new = NewWorkspace {
        workspace: Workspace {
            id: WorkspaceId::new("w"),
            name: WorkspaceName::new("work").unwrap(),
            title: "Work".into(),
        },
        manager: person("alice"),
        roles: BTreeSet::new(),
        label: "Alice".into(),
    };
    let made = store.create(new, HOST).await.unwrap();
    assert_eq!(made, WorkspaceCreate::Created);
}

/// A fresh file at `path`, traced, as two handles on its one connection; its
/// reopen closes it, awaits that, and opens the file again, traced.
pub(super) async fn traced(
    path: PathBuf,
) -> Result<ContractStores<dyn WorkspaceStore>, SqliteError> {
    opened(path, true).await
}

/// [`traced`], or not traced.
async fn opened(
    path: PathBuf,
    traced: bool,
) -> Result<ContractStores<dyn WorkspaceStore>, SqliteError> {
    let config = SqliteConfig::new(&path).with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    if traced {
        trace(&store).await;
    }
    let handles = |store: &SqliteStore| -> [Arc<dyn WorkspaceStore>; 2] {
        [
            Arc::new(store.workspace_store()),
            Arc::new(store.workspace_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        if traced {
            trace(&again).await;
        }
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// On a file made at version 7 and migrated, the store passes its contract,
/// the restart case included: the tables `migrate` creates keep rows as a
/// fresh file's do (ADR-0021 D91).
#[tokio::test]
async fn the_workspace_contract_passes_on_a_file_migrated_from_version_7() {
    let dir = Scratch::new();
    let migrated = |path: PathBuf| async move {
        made_at(&path, 7).await;
        SqliteConfig::new(&path).migrate().await?;
        opened(path, false).await
    };
    let got = workspace_store_contract(|| migrated(dir.file())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The store agrees with the model on every generated sequence of calls,
/// ticks and races, answer by answer and, after every step, in all that can
/// be seen of the workspace, as the memory store does in
/// `tests/workspace_store_model.rs` (ADR-0030, "What proves it"). It is on a
/// `ManualClock` that only janiform's own tests can give it, so the run is
/// here. It runs 64 sequences, an eighth of the memory store's, since each
/// step is ten transactions on the file or more.
#[test]
fn the_workspace_store_agrees_with_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = Scratch::new();
    let sql = rt.block_on(SqliteConfig::new(dir.file()).open()).unwrap();
    let clock = Arc::new(ManualClock::new(at(2_000_000_000)));
    let store = SqliteWorkspaceStore::with_clock(sql.db.clone(), clock.clone());
    let got = workspace_model::agrees_with_the_model_in(&rt, Arc::new(store), clock, 64);
    rt.block_on(sql.close()).unwrap();
    got.unwrap();
}

/// The structural guard of the store: the one connection, and no pool
/// (ADR-0019 D79).
#[test]
fn the_workspace_store_holds_the_one_connection() {
    fn db(store: &SqliteWorkspaceStore) -> &Db {
        store.db_naming_every_field()
    }
    let _ = db;
}

/// An event is a repeat until just before its receipt ends, and new at that
/// instant, to the nanosecond, and its row is gone then. A repeat in between
/// doesn't lengthen it, and a later event doesn't shorten it.
#[tokio::test]
async fn a_receipt_ends_at_its_instant_on_the_store_s_clock() {
    use AttributesChange::{Applied, Repeat};
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let clock = Arc::new(ManualClock::new(at(2_000_000_000)));
    let store = SqliteWorkspaceStore::with_clock(sql.db.clone(), clock.clone());
    let send = async |id: &str| {
        let sent = store.move_generation(person("bob"), event(id, WEEK));
        sent.await.unwrap()
    };
    assert_eq!(send("a").await, Applied);
    clock.advance(WEEK - NANO);
    assert_eq!(send("b").await, Applied);
    assert_eq!(send("a").await, Repeat);
    clock.advance(NANO);
    assert_eq!(send("b").await, Repeat);
    let held = scalar(&sql, "SELECT count(*) FROM event_receipts").await;
    assert_eq!(held, 1, "the ended receipt's row is gone");
    assert_eq!(send("a").await, Applied);
    sql.close().await.unwrap();
}

/// A generation moves up to `u64::MAX` and no further: the move past it is
/// an error. It leaves no receipt for its event, and it is rolled back
/// whole, so the receipt it had swept is there again. The same event works
/// once the generation can move.
#[tokio::test]
async fn a_move_that_fails_leaves_no_receipt() {
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let clock = Arc::new(ManualClock::new(at(2_000_000_000)));
    let store = SqliteWorkspaceStore::with_clock(sql.db.clone(), clock.clone());
    let bob = || person("bob");
    for sent in [
        store.move_generation(bob(), event("old", WEEK)).await,
        store.move_everyones_generation(None).await,
    ] {
        assert_eq!(sent.unwrap(), AttributesChange::Applied);
    }
    let set = |to: i64| {
        format!(
            "UPDATE attribute_generations SET generation = {to}; \
             UPDATE everyones_generation SET generation = {to}"
        )
    };
    let both = async || {
        let held = store.freshness(bob()).await.unwrap();
        (held.person, held.everyone)
    };
    exec(&sql, set(i64::MAX - 1)).await;
    assert_eq!(both().await, (u64::MAX - 1, u64::MAX - 1));
    store.move_generation(bob(), None).await.unwrap();
    store.move_everyones_generation(None).await.unwrap();
    assert_eq!(both().await, (u64::MAX, u64::MAX));

    clock.advance(WEEK);
    for sent in [
        store.move_generation(bob(), event("new", WEEK)).await,
        store.move_everyones_generation(event("new", WEEK)).await,
    ] {
        let e = sent.expect_err("a move past the last generation");
        let source = std::error::Error::source(&e).unwrap().to_string();
        assert!(
            source.ends_with("failed: decode a generation that can move up by one"),
            "{source}"
        );
    }
    assert_eq!(both().await, (u64::MAX, u64::MAX));
    let old = "SELECT count(*) FROM event_receipts WHERE event_id = CAST('old' AS BLOB)";
    assert_eq!(scalar(&sql, old).await, 1);
    let held = "SELECT count(*) FROM event_receipts";
    assert_eq!(scalar(&sql, held).await, 1);

    exec(&sql, set(0)).await;
    let sent = store.move_generation(bob(), event("new", WEEK)).await;
    assert_eq!(sent.unwrap(), AttributesChange::Applied);
    let sent = store.move_generation(bob(), event("x", Duration::MAX));
    assert!(
        sent.await.is_err(),
        "a receipt that ends past the clock's range"
    );
    assert_eq!(scalar(&sql, held).await, 1);
    assert_eq!(both().await.0, (1 << 63) + 1);
    sql.close().await.unwrap();
}

/// What has run out is found through the index on its end, so a call reads
/// none of what has not.
#[tokio::test]
async fn each_sweep_goes_through_the_index_on_the_end() {
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    for (sweep, index) in [
        (SWEEP_INVITATIONS, "workspace_invitations_expires"),
        (SWEEP_OFFERS, "workspace_offers_expires"),
        (SWEEP_RECEIPTS, "event_receipts_expires"),
    ] {
        let mut state = sql.db.state.lock().await;
        let conn = state.conn.as_mut().expect("the store is open");
        let plan = sqlx::query(AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sweep}")))
            .bind(1i64)
            .bind(1i32)
            .fetch_all(&mut *conn)
            .await
            .unwrap();
        let steps: Vec<String> = plan.iter().map(|row| row.get("detail")).collect();
        assert!(
            steps[0].starts_with("SEARCH ") && steps[0].contains(index),
            "{sweep}: {steps:?}"
        );
    }
    sql.close().await.unwrap();
}

/// A delete leaves the history, and one row that keeps the id and the name
/// spent, without the title.
#[tokio::test]
async fn a_delete_leaves_the_history_and_a_spent_row() {
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let store = sql.workspace_store();
    make(&store).await;
    let gone = store.delete(WorkspaceId::new("w"), HOST).await.unwrap();
    assert_eq!(gone, WorkspaceDelete::Deleted);
    let spent = "SELECT count(*) FROM workspaces WHERE name = 'work' AND title IS NULL";
    assert_eq!(scalar(&sql, spent).await, 1);
    for (left, rows) in [
        ("SELECT count(*) FROM workspaces", 1),
        ("SELECT count(*) FROM workspace_history", 2),
        ("SELECT count(*) FROM workspace_members", 0),
        ("SELECT count(*) FROM workspace_yeses", 0),
    ] {
        assert_eq!(scalar(&sql, left).await, rows, "{left}");
    }
    sql.close().await.unwrap();
}

/// A row that does not decode is the backend error at the call that reads
/// it, never an answer, and neither the error nor the store's own `Debug`
/// has a value in it.
#[tokio::test]
async fn a_row_that_does_not_decode_is_an_error_with_no_value() {
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let store = sql.workspace_store();
    make(&store).await;
    exec(
        &sql,
        "UPDATE workspace_history SET change = '{\"renamed\":\"x-value\"}'; \
         UPDATE workspace_members SET kind = 7"
            .to_owned(),
    )
    .await;
    let w = || WorkspaceId::new("w");
    let read = store.history(w(), None, 1).await.unwrap_err();
    let seen = store.roster(w()).await.unwrap_err();
    for (e, want) in [
        (read, "history failed: decode a change of a workspace"),
        (seen, "roster failed: decode a member's kind"),
    ] {
        let source = std::error::Error::source(&e).unwrap().to_string();
        assert_eq!(source, format!("sqlite store: {want}"));
        assert!(!format!("{e} {e:?}").contains("x-value"));
    }
    assert_eq!(format!("{store:?}"), "SqliteWorkspaceStore { .. }");
    sql.close().await.unwrap();
}
