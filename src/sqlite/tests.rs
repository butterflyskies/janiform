//! The SQLite store's own cases that need the crate's insides (ADR-0019,
//! "What proves it"): the pragmas read back on the open connection; no
//! bare `BEGIN`, read from the statements SQLite runs while both contracts
//! pass; the store's type holds one connection and no pool; the deadline
//! on the wait for the connection; a step that fails part-way, on a full
//! disk injected with `max_page_count`, leaves the store as it was and
//! answers `Backend`, never `Conflict`, with no value of the call in the
//! error or the log (invariants 53, 54); a call dropped mid-transaction is
//! rolled back before the next, which answers `connection lost` when that
//! rollback fails; a call that fails on an I/O code leaves
//! every later call `connection lost` (D79); a stored ring, grant state
//! or subject generation that does not decode is an error, never an
//! answer (53); a replaced
//! ring and a deleted row leave the `-wal` at its first write after a
//! checkpoint (D82); a file at version 1 migrates to the latest version and
//! keeps what it held, and the version-1 contracts pass on it; a file at
//! version 2 migrates to 3, and each session it held is given its
//! person digest, as an independent oracle computes it; a file at
//! version 3 migrates to 4 and every row it held is as it was
//! (ADR-0021 D91); a subject, a consent and a used assertion are kept
//! under the public digests of their ids (ADR-0023 D105).
//! The cases a host's view reaches are in `tests/sqlite_store.rs`, and the
//! workspace store's own are in `workspaces.rs` beside this file.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime};

use sqlx::AssertSqlSafe;

use super::*;
use crate::grants::contract::{ContractCaps, ContractStores};
use crate::keys::{KeyState, SigningKey};
use crate::{
    AssertionDigest, AssertionUse, ClientId, ConsentDigest, GrantStore, IssuerId, KeyRing,
    SigningKeyStore, SubjectDigest, SubjectId,
};

#[cfg(feature = "workspaces")]
mod workspaces;

/// The connection deadline the contract stores open with. A racing case
/// waits for the connection behind the other caller, and on a loaded runner
/// that wait can pass the 5 s default (janiform#117, run 430). The deadline
/// itself is checked by `a_call_past_its_deadline_for_the_connection_is_an_error`.
const CONTRACT_DEADLINE: Duration = Duration::from_secs(120);

/// The caps the contract runs the grant store with, as
/// `tests/postgres_store.rs` does.
const CAPS: ContractCaps = ContractCaps {
    codes_per_client: 6,
    codes_per_principal: 3,
    codes_per_principal_total: 4,
    grants: 5,
};

/// A directory of the test's own under the system's temporary directory,
/// removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "janiform-sqlite-unit-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    /// A path in it no other case uses.
    fn file(&self) -> PathBuf {
        self.0.join(format!("{:016x}.db", rand::random::<u64>()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// Runs `sql` on `store`'s connection, outside any call: a test's way in.
async fn exec(store: &SqliteStore, sql: String) {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(&mut *conn)
        .await
        .unwrap();
}

/// One integer `sql` answers on `store`'s connection.
async fn scalar(store: &SqliteStore, sql: &'static str) -> i64 {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    sqlx::query_scalar(sql).fetch_one(&mut *conn).await.unwrap()
}

/// One text `sql` answers on `store`'s connection.
async fn text(store: &SqliteStore, sql: &'static str) -> String {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    sqlx::query_scalar(sql).fetch_one(&mut *conn).await.unwrap()
}

#[test]
fn a_store_runs_between_the_floor_and_the_file_s_version() {
    let code = SQLITE_SCHEMA_VERSION;
    assert!(admits(code, code).is_ok());
    assert!(admits(code + 1, code).is_ok(), "an older janiform");
    assert!(matches!(
        admits(code + 1, code + 1),
        Err(SqliteError::BelowFloor { version, floor }) if version == code + 1 && floor == code + 1
    ));
    let e = admits(code - 1, code - 1).unwrap_err();
    assert!(
        matches!(e, SqliteError::Behind { version } if version == code - 1),
        "{e:?}"
    );
    assert!(e.to_string().contains("SqliteConfig::migrate()"), "{e}");
}

/// A name that begins `file:`, exactly those five bytes, is refused; one
/// that begins `FILE:` or `File:` is a plain name, made absolute, as is
/// every relative path, so `:memory:` and the like reach SQLite as files.
#[test]
fn only_a_name_beginning_file_colon_is_not_a_path() {
    for bad in [
        "file:x.db",
        "file:/tmp/x.db?immutable=1",
        "file:",
        "file::memory:",
    ] {
        assert!(
            matches!(
                file_path(Path::new(bad), "open"),
                Err(SqliteError::NotAPath)
            ),
            "{bad}"
        );
    }
    for plain in [
        "FILE:x.db?immutable=1",
        "File:x.db",
        ":memory:",
        "x.db",
        "file.db",
        "./file:x",
    ] {
        let got = file_path(Path::new(plain), "open").unwrap();
        assert!(got.is_absolute(), "{plain}: {got:?}");
        assert!(!got.as_os_str().as_encoded_bytes().starts_with(b"file:"));
    }
    assert!(matches!(
        file_path(Path::new(""), "open"),
        Err(SqliteError::File { .. })
    ));
}

#[test]
fn an_error_carries_the_operation_and_the_code_and_nothing_else() {
    let e = backend(
        "take_code",
        Fail::Sql(sqlx::Error::Protocol("digest 0xdead".into())),
    );
    assert_eq!(e.to_string(), "sqlite store: take_code failed: protocol");
    let e = backend("load", Fail::Decode("the key ring"));
    assert_eq!(
        e.to_string(),
        "sqlite store: load failed: decode the key ring"
    );
    let e = backend("load", Fail::Gone(Gone::Closed));
    assert_eq!(e.to_string(), "sqlite store: load failed: closed");
}

/// A database error that carries only an extended result code.
#[derive(Debug)]
struct Coded(String);

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "coded {}", self.0)
    }
}

impl std::error::Error for Coded {}

impl sqlx::error::DatabaseError for Coded {
    fn message(&self) -> &str {
        "coded"
    }
    fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
        Some(std::borrow::Cow::Borrowed(&self.0))
    }
    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }
}

/// SQLite's database error with the extended result code `c`.
fn database(c: i64) -> sqlx::Error {
    sqlx::Error::Database(Box::new(Coded(c.to_string())))
}

/// A store's failure with SQLite's extended result code `c`.
fn coded(c: i64) -> Fail {
    Fail::Sql(database(c))
}

/// A failure reaches the host as a typed code, shown as the text the code
/// was before it was typed (janiform#196).
#[test]
fn a_backend_code_is_typed_and_shown_as_before() {
    let sql = Fail::Sql;
    for (fail, typed, shown) in [
        (coded(13), SqliteCode::Extended(13), "sqlite code 13"),
        (coded(2067), SqliteCode::Extended(2067), "sqlite code 2067"),
        (
            sql(sqlx::Error::Database(Box::new(Coded("x".into())))),
            SqliteCode::Database,
            "database",
        ),
        (
            sql(sqlx::Error::Io(std::io::ErrorKind::NotFound.into())),
            SqliteCode::Io(std::io::ErrorKind::NotFound),
            "io NotFound",
        ),
        (
            sql(sqlx::Error::Protocol("13".into())),
            SqliteCode::Protocol,
            "protocol",
        ),
        (
            sql(sqlx::Error::Configuration("13".into())),
            SqliteCode::Configuration,
            "configuration",
        ),
        (
            sql(sqlx::Error::WorkerCrashed),
            SqliteCode::WorkerCrashed,
            "worker crashed",
        ),
        (
            sql(sqlx::Error::RowNotFound),
            SqliteCode::RowNotFound,
            "row not found",
        ),
        (
            sql(sqlx::Error::Decode("13".into())),
            SqliteCode::Decode,
            "decode",
        ),
        (
            sql(sqlx::Error::ColumnDecode {
                index: "0".into(),
                source: "13".into(),
            }),
            SqliteCode::Decode,
            "decode",
        ),
        (
            Fail::Decode("an instant"),
            SqliteCode::Undecodable("an instant"),
            "decode an instant",
        ),
        (
            crate::sql_encode::OutOfRange("an instant").into(),
            SqliteCode::OutOfRange("an instant"),
            "out of range: an instant",
        ),
        (
            sql(sqlx::Error::Encode("13".into())),
            SqliteCode::Encode,
            "encode",
        ),
        (
            sql(sqlx::Error::BeginFailed),
            SqliteCode::BeginFailed,
            "begin failed",
        ),
        (Fail::Gone(Gone::Closed), SqliteCode::Closed, "closed"),
        (
            Fail::Gone(Gone::Lost),
            SqliteCode::ConnectionLost,
            "connection lost",
        ),
        (sql(sqlx::Error::PoolClosed), SqliteCode::Other, "other"),
    ] {
        let SqliteError::Backend { operation, code } = backend("op", fail) else {
            panic!("{shown}: not a backend error");
        };
        assert_eq!(operation, "op");
        assert_eq!(code, typed);
        assert_eq!(code.to_string(), shown);
    }
    assert_eq!(SqliteCode::TimedOut.to_string(), "timed out");
}

/// The connection is lost on the worker's end and on SQLite's I/O and
/// corruption codes, extended ones included, and on nothing else
/// (ADR-0019 D79).
#[test]
fn the_connection_is_lost_on_io_and_corruption_codes_only() {
    // The names are SQLite's own numbers (sqlite3.h): a wrong constant fails here.
    assert_eq!(
        [SQLITE_BUSY, SQLITE_IOERR, SQLITE_CORRUPT, SQLITE_NOTADB],
        [5, 10, 11, 26]
    );
    // SQLITE_IOERR_WRITE is SQLITE_IOERR | 3 << 8.
    for code in [
        SQLITE_IOERR,
        SQLITE_IOERR | (3 << 8),
        SQLITE_CORRUPT,
        SQLITE_NOTADB,
    ] {
        assert!(coded(code).loses_connection(), "{code}");
    }
    // SQLITE_FULL, SQLITE_BUSY, SQLITE_CONSTRAINT_UNIQUE, SQLITE_ERROR.
    for code in [13, SQLITE_BUSY, 2067, 1] {
        assert!(!coded(code).loses_connection(), "{code}");
    }
    assert!(Fail::Sql(sqlx::Error::WorkerCrashed).loses_connection());
    assert!(!Fail::Decode("x").loses_connection());
    // SQLITE_BUSY_SNAPSHOT is SQLITE_BUSY | 2 << 8; 6 is SQLITE_LOCKED.
    assert!(busy(&database(SQLITE_BUSY | (2 << 8))));
    assert!(!busy(&database(6)));
}

/// A call that fails on an I/O code gives the connection up: it answers
/// that code, and every later call, of either store, answers `connection
/// lost` and runs nothing, so no call goes on over a connection SQLite
/// may no longer write through (ADR-0019 D79). The control is a call that
/// fails on a code that keeps the connection, after which a call runs.
#[tokio::test]
async fn a_call_that_loses_the_connection_leaves_every_later_call_lost() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let keys = store.signing_key_store();
    let failing = |code| {
        store.db.transact("failing", move |tx| async move {
            let r: Result<(), Fail> = Err(coded(code));
            (tx, r)
        })
    };
    // SQLITE_CONSTRAINT_UNIQUE: the call fails and the connection stays.
    let e = failing(2067).await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "sqlite store: failing failed: sqlite code 2067"
    );
    assert_eq!(keys.load().await.unwrap(), KeyRing::default());

    // SQLITE_IOERR: the call fails and the connection is given up.
    let e = failing(SQLITE_IOERR).await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "sqlite store: failing failed: sqlite code 10"
    );
    assert!(store.db.state.lock().await.conn.is_none());
    for _ in 0..2 {
        let e = keys
            .load()
            .await
            .expect_err("a lost connection is an error, not a ring");
        let source = std::error::Error::source(&e).map(|s| s.to_string());
        assert_eq!(
            source.as_deref(),
            Some("sqlite store: load failed: connection lost"),
            "{e}"
        );
        // Closing a store whose connection is lost changes nothing: the
        // next call still says it was lost, not that the host closed it.
        store.close().await.unwrap();
    }
    let e = store
        .grant_store()
        .revocations_since(None, at(2_000_000_000))
        .await
        .expect_err("a lost connection is an error, not a page");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: revocations_since failed: connection lost"),
        "{e}"
    );
}

/// The store's type holds one `SqliteConnection` and no pool: a
/// structural guard in place of an idle-time test, since with no pool
/// nothing closes the connection on a timer (ADR-0019 D79). Each pattern
/// names every field, so a field added to any of these types (a pool
/// among them) fails to compile here until this test is read again.
#[test]
fn the_store_holds_one_connection_and_no_pool() {
    fn db(db: &Db) {
        let Db {
            state,
            deadline,
            export_deadline,
        } = db;
        let _: &Arc<Mutex<State>> = state;
        let _: &Duration = deadline;
        let _: &Duration = export_deadline;
    }
    fn state(state: &State) {
        let State { conn, open, gone } = state;
        let _: &Option<SqliteConnection> = conn;
        let _: &bool = open;
        let _: &Option<Gone> = gone;
    }
    fn stores(
        store: &SqliteStore,
        grants: &SqliteGrantStore,
        keys: &SqliteSigningKeyStore,
        sessions: &SqliteSessionStore,
        policies: &SqlitePolicyStore,
        pending: &SqlitePendingStore,
    ) {
        let SqliteStore { db: a } = store;
        let SqliteGrantStore { db: b, caps: _ } = grants;
        let SqliteSigningKeyStore { db: c } = keys;
        let SqliteSessionStore { db: d } = sessions;
        let SqlitePolicyStore {
            db: e,
            cache: _,
            probes: _,
        } = policies;
        // Its fields are private to its module, which names every one.
        let f = pending.db_naming_every_field();
        let _: [&Db; 6] = [a, b, c, d, e, f];
    }
    let _ = (db, state, stores);
}

/// The settings every answer relies on, read back on the open connection:
/// `journal_mode` is `wal`, `locking_mode` is `exclusive`, `synchronous`
/// is 2 (`FULL`), and the store's others: foreign keys on, deleted content
/// overwritten, the `-wal` truncated at its reset, a busy timeout of zero
/// (ADR-0019 D79, D81, D82).
#[tokio::test]
async fn the_pragmas_read_back_on_the_open_connection() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    assert_eq!(text(&store, "PRAGMA journal_mode").await, "wal");
    assert_eq!(text(&store, "PRAGMA locking_mode").await, "exclusive");
    assert_eq!(scalar(&store, "PRAGMA synchronous").await, 2);
    assert_eq!(scalar(&store, "PRAGMA foreign_keys").await, 1);
    assert_eq!(scalar(&store, "PRAGMA secure_delete").await, 1);
    assert_eq!(scalar(&store, "PRAGMA journal_size_limit").await, 0);
    assert_eq!(scalar(&store, "PRAGMA busy_timeout").await, 0);
    store.close().await.unwrap();
}

/// The statements SQLite runs on a traced connection, from every test
/// that traces, in the order run.
static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// `SQLITE_TRACE_STMT`: a statement is about to run, and the callback's
/// last argument is its SQL text.
const SQLITE_TRACE_STMT: c_uint = 0x01;

extern "C" {
    /// SQLite's own, from the library libsqlite3-sys builds and sqlx
    /// links (<https://sqlite.org/c3ref/trace_v2.html>).
    fn sqlite3_trace_v2(
        db: *mut c_void,
        mask: c_uint,
        callback: Option<
            unsafe extern "C" fn(c_uint, *mut c_void, *mut c_void, *mut c_void) -> c_int,
        >,
        context: *mut c_void,
    ) -> c_int;

    /// As above (<https://sqlite.org/c3ref/set_authorizer.html>).
    fn sqlite3_set_authorizer(
        db: *mut c_void,
        callback: Option<
            unsafe extern "C" fn(
                *mut c_void,
                c_int,
                *const c_char,
                *const c_char,
                *const c_char,
                *const c_char,
            ) -> c_int,
        >,
        context: *mut c_void,
    ) -> c_int;
}

/// Keeps each statement's text in [`SEEN`]. The mutex's one critical
/// section is a push, so a poisoned one is recovered.
unsafe extern "C" fn record(
    kind: c_uint,
    _context: *mut c_void,
    _statement: *mut c_void,
    sql: *mut c_void,
) -> c_int {
    if kind == SQLITE_TRACE_STMT && !sql.is_null() {
        // SAFETY: for SQLITE_TRACE_STMT, SQLite passes the statement's
        // text, NUL-terminated, valid for the call.
        let sql = unsafe { CStr::from_ptr(sql.cast::<c_char>()) };
        SEEN.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(sql.to_string_lossy().into_owned());
    }
    0
}

/// Traces every statement `store`'s connection runs from now on.
async fn trace(store: &SqliteStore) {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    let mut handle = conn.lock_handle().await.unwrap();
    let db = handle.as_raw_handle().as_ptr().cast::<c_void>();
    // SAFETY: the handle is locked out from the worker thread while it is
    // held, `record` has the signature SQLite calls, and it needs no
    // context.
    let rc = unsafe { sqlite3_trace_v2(db, SQLITE_TRACE_STMT, Some(record), std::ptr::null_mut()) };
    assert_eq!(rc, 0, "sqlite3_trace_v2");
}

/// A statement's text without the space around it or a final `;`, in
/// capitals.
fn normal(sql: &str) -> String {
    sql.trim().trim_end_matches(';').trim().to_ascii_uppercase()
}

/// The statements among `seen` that begin a transaction and are not
/// `BEGIN IMMEDIATE`, and how many begin one.
fn bare_begins(seen: &[String]) -> (Vec<String>, usize) {
    let begins: Vec<String> = seen
        .iter()
        .map(|s| normal(s))
        .filter(|s| s.starts_with("BEGIN"))
        .collect();
    let count = begins.len();
    let bare = begins
        .into_iter()
        .filter(|s| s != "BEGIN IMMEDIATE")
        .collect();
    (bare, count)
}

/// A fresh file in `dir`, opened and traced, as two grant store handles
/// on its one connection; its reopen closes it, awaits that, and opens
/// the file again, traced.
async fn traced_grants(dir: PathBuf) -> Result<ContractStores<dyn GrantStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    trace(&store).await;
    let handles = |store: &SqliteStore| -> [Arc<dyn GrantStore>; 2] {
        let one = || {
            Arc::new(
                store
                    .grant_store()
                    .with_caps(CAPS.codes_per_client, CAPS.grants)
                    .with_principal_code_cap(CAPS.codes_per_principal)
                    .with_principal_total_code_cap(CAPS.codes_per_principal_total),
            ) as Arc<dyn GrantStore>
        };
        [one(), one()]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        trace(&again).await;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// As [`traced_grants`], for the key store.
async fn traced_keys(dir: PathBuf) -> Result<ContractStores<dyn SigningKeyStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    trace(&store).await;
    let handles = |store: &SqliteStore| -> [Arc<dyn SigningKeyStore>; 2] {
        [
            Arc::new(store.signing_key_store()),
            Arc::new(store.signing_key_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        trace(&again).await;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// As [`traced_grants`], for the session store.
async fn traced_sessions(
    dir: PathBuf,
) -> Result<ContractStores<dyn crate::SessionStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    trace(&store).await;
    let handles = |store: &SqliteStore| -> [Arc<dyn crate::SessionStore>; 2] {
        [
            Arc::new(store.session_store()),
            Arc::new(store.session_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        trace(&again).await;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// As [`traced_grants`], for the policy store.
async fn traced_policies(
    dir: PathBuf,
) -> Result<ContractStores<dyn crate::PolicyStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    trace(&store).await;
    let handles = |store: &SqliteStore| -> [Arc<dyn crate::PolicyStore>; 2] {
        [
            Arc::new(store.policy_store()),
            Arc::new(store.policy_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        trace(&again).await;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// The caps the pending contract runs the store with, as
/// `tests/sqlite_store.rs` does.
const PENDING_CAPS: crate::PendingContractCaps = crate::PendingContractCaps {
    logins: 3,
    authorizations: 4,
};

/// As [`traced_grants`], for the pending store.
async fn traced_pending(
    dir: PathBuf,
) -> Result<ContractStores<dyn crate::PendingStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    trace(&store).await;
    let handles = |store: &SqliteStore| -> [Arc<dyn crate::PendingStore>; 2] {
        let one = || {
            Arc::new(
                store
                    .pending_store()
                    .with_caps(PENDING_CAPS.logins, PENDING_CAPS.authorizations),
            ) as Arc<dyn crate::PendingStore>
        };
        [one(), one()]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        trace(&again).await;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// No bare `BEGIN` is sent: every transaction the store starts while the
/// contracts run, the restart cases included, is `BEGIN IMMEDIATE`, read
/// from the statements SQLite itself runs (ADR-0019 D80). The control
/// shows the check sees a bare one: a plain `BEGIN` sent on a traced
/// connection is caught. The open's own read is not traced (the trace is
/// set after the open returns); `the_only_begin_the_store_writes_is_immediate`
/// reads the source for it.
#[tokio::test]
async fn every_transaction_the_store_begins_is_immediate() {
    let dir = Scratch::new();
    // Each store's own statements, counted apart, so a store whose calls
    // were never traced cannot hide behind another's (review 3222).
    let seen_so_far = || SEEN.lock().unwrap_or_else(PoisonError::into_inner).len();
    let since = |from: usize, store: &str| {
        let seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let (bare, begins) = bare_begins(&seen[from..]);
        assert!(bare.is_empty(), "{store}: bare BEGINs: {bare:?}");
        assert!(begins > 20, "{store}: the trace saw {begins} BEGINs");
    };
    let from = seen_so_far();
    let got = crate::grant_store_contract(|| traced_grants(dir.0.clone()), CAPS).await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
    since(from, "grants");
    let from = seen_so_far();
    let got = crate::signing_key_store_contract(|| traced_keys(dir.0.clone())).await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
    since(from, "keys");
    let from = seen_so_far();
    let got = crate::session_store_contract(|| traced_sessions(dir.0.clone())).await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
    since(from, "sessions");
    let from = seen_so_far();
    let got = crate::policy_store_contract(|| traced_policies(dir.0.clone())).await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
    since(from, "policies");
    let from = seen_so_far();
    let got = crate::pending_store_contract(|| traced_pending(dir.0.clone()), PENDING_CAPS).await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
    since(from, "pending");
    #[cfg(feature = "workspaces")]
    {
        let from = seen_so_far();
        let got = crate::workspace_store_contract(|| workspaces::traced(dir.file())).await;
        assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
        since(from, "workspaces");
    }
    let seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let (bare, begins) = bare_begins(&seen);
    assert!(bare.is_empty(), "bare BEGINs: {bare:?}");
    assert!(begins > 100, "the trace saw {begins} BEGINs");
    assert!(
        seen.iter().any(|s| normal(s) == "COMMIT"),
        "the trace sees COMMIT"
    );

    // The control: a bare `BEGIN` on a traced connection is seen as one.
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    trace(&store).await;
    exec(&store, "BEGIN; ROLLBACK".to_string()).await;
    let seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let (bare, _) = bare_begins(&seen);
    assert!(bare.iter().any(|s| s == "BEGIN"), "{bare:?}");
    store.close().await.unwrap();
}

/// The one statement that begins a transaction in the store's source is
/// [`BEGIN`], `BEGIN IMMEDIATE`: the open's read and `migrate` send it
/// too, and no other `BEGIN` is written anywhere in the module.
#[test]
fn the_only_begin_the_store_writes_is_immediate() {
    assert_eq!(BEGIN, "BEGIN IMMEDIATE");
    for (name, source) in [
        ("sqlite.rs", include_str!("../sqlite.rs")),
        ("grants.rs", include_str!("grants.rs")),
        ("keys.rs", include_str!("keys.rs")),
        ("sessions.rs", include_str!("sessions.rs")),
        ("policies.rs", include_str!("policies.rs")),
        ("pending.rs", include_str!("pending.rs")),
        ("workspaces.rs", include_str!("workspaces.rs")),
        ("schema.rs", include_str!("schema.rs")),
    ] {
        let begins = source.matches("\"BEGIN").count();
        let expected = if name == "sqlite.rs" { 1 } else { 0 };
        assert_eq!(begins, expected, "{name}");
        assert!(!source.contains(".begin("), "{name}");
        assert!(!source.contains("begin_with("), "{name}");
    }
}

/// A call not given the connection within the deadline answers the
/// store's backend error, naming the deadline, and is not run; once the
/// connection is free the next call runs (ADR-0019 D79; invariant 53).
#[tokio::test]
async fn a_call_past_its_deadline_for_the_connection_is_an_error() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file())
        .with_connection_deadline(Duration::from_millis(200))
        .open()
        .await
        .unwrap();
    let keys = store.signing_key_store();
    let held = store.db.state.clone().lock_owned().await;
    let started = std::time::Instant::now();
    let e = keys
        .load()
        .await
        .expect_err("a call past its deadline is an error, not a ring");
    let took = started.elapsed();
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: load was not given the connection within its deadline"),
        "{e}"
    );
    assert!(
        took >= Duration::from_millis(200) && took < Duration::from_secs(2),
        "{took:?}"
    );
    drop(held);
    assert_eq!(keys.load().await.unwrap(), KeyRing::default());
    store.close().await.unwrap();
}

/// A grant or session store's export and import wait for the connection
/// past the connection deadline, and are bounded instead by the export
/// deadline, from that wait to their commit: one past it answers the
/// backend error `timed out`, and the next call runs (ADR-0023 D105;
/// invariant 53).
#[tokio::test]
async fn an_export_or_import_is_bounded_by_the_export_deadline_alone() {
    let dir = Scratch::new();
    let t0 = 2_000_000_000;

    // The connection held past the connection deadline: an ordinary call
    // gives up, an export waits for it.
    let store = SqliteConfig::new(dir.file())
        .with_connection_deadline(Duration::from_millis(100))
        .with_export_deadline(Duration::from_secs(60))
        .open()
        .await
        .unwrap();
    let grants = store.grant_store();
    let held = store.db.state.clone().lock_owned().await;
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(held);
    });
    let e = grants
        .revocations_since(None, at(t0))
        .await
        .expect_err("an ordinary call past the connection deadline");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: revocations_since was not given the connection within its deadline")
    );
    let started = std::time::Instant::now();
    let exported = grants.export(at(t0)).await.unwrap();
    assert!(exported.is_empty());
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "the export did not wait"
    );
    release.await.unwrap();
    store.close().await.unwrap();

    // Held past the export deadline: export and import answer `timed
    // out`, and the store answers once the connection is free.
    let store = SqliteConfig::new(dir.file())
        .with_connection_deadline(Duration::from_secs(60))
        .with_export_deadline(Duration::from_millis(200))
        .open()
        .await
        .unwrap();
    let (grants, sessions) = (store.grant_store(), store.session_store());
    let held = store.db.state.clone().lock_owned().await;
    let shown = |e: &dyn std::error::Error| e.source().map(|s| s.to_string());
    let e = grants
        .export(at(t0))
        .await
        .expect_err("an export past its deadline");
    assert_eq!(
        shown(&e).as_deref(),
        Some("sqlite store: export failed: timed out")
    );
    let e = crate::SessionStore::import(&sessions, Vec::new(), at(t0))
        .await
        .expect_err("an import past its deadline");
    assert_eq!(
        shown(&e).as_deref(),
        Some("sqlite store: import failed: timed out")
    );
    drop(held);
    // The same connection, with a deadline a slow machine still meets.
    let mut recovered = store.clone();
    recovered.db.export_deadline = Duration::from_secs(60);
    let (grants, sessions) = (recovered.grant_store(), recovered.session_store());
    assert!(grants.export(at(t0)).await.unwrap().is_empty());
    assert_eq!(
        crate::SessionStore::import(&sessions, Vec::new(), at(t0))
            .await
            .unwrap(),
        crate::StoreImport::Imported
    );
    store.close().await.unwrap();
}

/// An import that fails part-way, on a full disk, is the backend error,
/// `SQLITE_FULL`, after some of its rows were written, and leaves the
/// store empty; once there is room the same import is written whole
/// (ADR-0023 D104; invariant 53). Neither the error nor any log line
/// carries a value of the export (54).
#[tokio::test]
async fn an_import_failing_part_way_on_a_full_disk_leaves_the_store_empty() {
    let logged = Logged::default();
    let _guard = capture(&logged);
    let t0 = 2_000_000_000;
    let source = crate::MemoryGrantStore::default();
    let (issuer, client) = (IssuerId::new("https://idp.test"), ClientId::new("c"));
    source
        .issue_service(&issuer, &SubjectId::new("svc"), at(t0 + 400))
        .await
        .unwrap();
    let wide = vec![format!("scope-not-to-be-logged-{}", "s".repeat(2000))];
    for i in 0..40 {
        source
            .put_consent(
                &issuer,
                &SubjectId::new(format!("person-{i}")),
                &client,
                "https://app.test/mcp",
                &wide,
            )
            .await
            .unwrap();
    }
    let export = source.export(at(t0)).await.unwrap();

    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let grants = store.grant_store();
    fill_the_disk(&store).await;
    let changes = scalar(&store, "SELECT total_changes()").await;
    let e = grants
        .import(export.clone(), at(t0))
        .await
        .expect_err("a full disk is an error, not Imported");
    let wrote = scalar(&store, "SELECT total_changes()").await - changes;
    assert!(wrote >= 1, "the import wrote {wrote} rows before it failed");
    let shown = format!(
        "{e} {e:?} {:?}",
        std::error::Error::source(&e).map(|s| s.to_string())
    );
    assert!(shown.contains("import failed: sqlite code 13"), "{shown}");
    assert!(
        !shown.contains("scope-not") && !shown.contains("sssss"),
        "{shown}"
    );
    assert!(grants.export(at(t0)).await.unwrap().is_empty());

    free_the_disk(&store).await;
    assert_eq!(
        grants.import(export.clone(), at(t0)).await.unwrap(),
        crate::StoreImport::Imported
    );
    assert_eq!(grants.export(at(t0)).await.unwrap(), export);
    let text = logged.0.lock().unwrap().clone();
    assert!(
        !text.contains("scope-not") && !text.contains("sssss"),
        "{text}"
    );
    store.close().await.unwrap();
}

/// Drops a call on `store` once its first write has landed, mid-transaction,
/// which leaves the transaction marked open.
async fn drop_mid_transaction(store: &SqliteStore) {
    let (wrote, written) = tokio::sync::oneshot::channel();
    let call = store.db.transact("dropped", |mut tx| async move {
        let r: Result<(), Fail> = async {
            let done = sqlx::query("INSERT INTO consents (key, scope) VALUES ($1, '[]')")
                .bind(&b"dropped-key"[..])
                .execute(&mut *tx)
                .await?;
            let _ = wrote.send(done.rows_affected());
            std::future::pending::<()>().await;
            Ok(())
        }
        .await;
        (tx, r)
    });
    let rows = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            answer = call => panic!("the call answered: {answer:?}"),
            rows = written => rows.expect("the write failed"),
        }
    })
    .await
    .expect("the write never finished");
    assert_eq!(rows, 1, "the write changed no row");
    assert!(store.db.state.lock().await.open, "left marked open");
}

/// A call whose future is dropped after its first write, mid-transaction,
/// leaves the transaction marked open; the next call rolls it back before
/// its own `BEGIN`, so nothing it wrote is kept (invariant 53).
#[tokio::test]
async fn a_call_dropped_mid_transaction_is_rolled_back_before_the_next() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    drop_mid_transaction(&store).await;
    let rows: i64 = store
        .db
        .transact("count", |mut tx| async move {
            let r = sqlx::query_scalar("SELECT count(*) FROM consents")
                .fetch_one(&mut *tx)
                .await
                .map_err(Fail::Sql);
            (tx, r)
        })
        .await
        .unwrap();
    assert_eq!(rows, 0, "the dropped call's write was kept");
    assert!(!store.db.state.lock().await.open);
    store.close().await.unwrap();
}

/// `SQLITE_TRANSACTION`: the statement being prepared is a `BEGIN`,
/// `COMMIT` or `ROLLBACK`, and the callback's third argument says which.
const SQLITE_TRANSACTION: c_int = 22;

/// Denies every `ROLLBACK` and allows all else.
unsafe extern "C" fn deny_rollback(
    _context: *mut c_void,
    action: c_int,
    which: *const c_char,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
) -> c_int {
    // SAFETY: `which` is not null, and for SQLITE_TRANSACTION it is the
    // statement's name, NUL-terminated, valid for the call.
    let denied = action == SQLITE_TRANSACTION
        && !which.is_null()
        && unsafe { CStr::from_ptr(which) }.to_bytes() == b"ROLLBACK";
    // SQLITE_DENY is 1, SQLITE_OK 0.
    c_int::from(denied)
}

/// Makes SQLite refuse every `ROLLBACK` on `store`'s connection from now
/// on, with `SQLITE_AUTH`.
async fn refuse_rollback(store: &SqliteStore) {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    let mut handle = conn.lock_handle().await.unwrap();
    let db = handle.as_raw_handle().as_ptr().cast::<c_void>();
    // SAFETY: the handle is locked out from the worker thread while it is
    // held, `deny_rollback` has the signature SQLite calls, and it needs
    // no context.
    let rc = unsafe { sqlite3_set_authorizer(db, Some(deny_rollback), std::ptr::null_mut()) };
    assert_eq!(rc, 0, "sqlite3_set_authorizer");
}

/// When the rollback of a dropped call's transaction fails, the call that
/// ran it answers `connection lost`, never `closed`: the host closed
/// nothing (ADR-0019 D79). The connection is still held when that call
/// begins, so it is the rollback that gives it up.
#[tokio::test]
async fn a_call_whose_rollback_of_a_dropped_one_fails_answers_connection_lost() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    drop_mid_transaction(&store).await;
    refuse_rollback(&store).await;
    {
        let state = store.db.state.lock().await;
        assert!(state.conn.is_some() && state.open && state.gone.is_none());
    }
    let e = store
        .db
        .transact("next", |tx| async move { (tx, Ok(())) })
        .await
        .expect_err("a failed rollback is an error, not an answer");
    assert!(
        matches!(
            e,
            SqliteError::Backend {
                operation: "next",
                code: SqliteCode::ConnectionLost,
            }
        ),
        "{e:?}"
    );
    assert!(store.db.state.lock().await.conn.is_none());
}

/// Every field of every event this thread's subscriber sees, as text.
#[derive(Clone, Default)]
struct Logged(Arc<std::sync::Mutex<String>>);

impl tracing::field::Visit for Logged {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let mut text = self.0.lock().unwrap();
        text.push_str(&format!("{}={value:?}\n", field.name()));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        event.record(&mut self.clone());
    }
}

/// `logged` as this thread's subscriber, with a global registry set too,
/// as `src/postgres.rs`'s tests set it and for their reason.
fn capture(logged: &Logged) -> tracing::subscriber::DefaultGuard {
    use tracing_subscriber::layer::SubscriberExt;
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()))
}

/// A ring with a Current key and `retired` Retired ones, all seeds
/// distinct: some kilobytes of JSON, so writing it takes new pages.
fn big_ring(generation: u64, retired: u8) -> KeyRing {
    let t = at(2_000_000_000);
    let mut keys = vec![SigningKey::new(
        [0xa0; 32],
        t,
        KeyState::Current { since: t },
    )];
    for i in 0..retired {
        keys.push(SigningKey::new([i; 32], t, KeyState::Retired { at: t }));
    }
    KeyRing::checked(generation, keys).expect("one Current, distinct seeds")
}

/// Holds the file at the size it is: SQLite answers `SQLITE_FULL` to any
/// write that needs a page more, as on a full disk.
async fn fill_the_disk(store: &SqliteStore) {
    let pages = scalar(store, "PRAGMA page_count").await;
    exec(store, format!("PRAGMA max_page_count = {pages}")).await;
}

async fn free_the_disk(store: &SqliteStore) {
    exec(store, "PRAGMA max_page_count = 1073741823".to_string()).await;
}

/// A key ring written to a full disk is the backend error, `SQLITE_FULL`,
/// never `Conflict`, and the ring stays as it was; once there is room the
/// same write is `Replaced` (invariant 53). Neither the error nor any log
/// line carries a seed (54).
#[tokio::test]
async fn a_ring_written_to_a_full_disk_is_an_error_never_a_conflict() {
    let logged = Logged::default();
    let _guard = capture(&logged);
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let keys = store.signing_key_store();
    let ring = big_ring(1, 40);
    let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    assert!(serde_json::to_string(&ring).unwrap().contains(&seed));
    fill_the_disk(&store).await;
    let e = keys
        .replace(0, ring.clone())
        .await
        .expect_err("a full disk is an error, not Replaced or Conflict");
    let shown = format!(
        "{e} {e:?} {:?}",
        std::error::Error::source(&e).map(|s| s.to_string())
    );
    assert!(shown.contains("replace failed: sqlite code 13"), "{shown}");
    assert!(!shown.contains(&seed) && !shown.contains("seed"), "{shown}");
    assert_eq!(keys.load().await.unwrap(), KeyRing::default());
    free_the_disk(&store).await;
    assert_eq!(
        keys.replace(0, ring.clone()).await.unwrap(),
        crate::CompareAndSet::Replaced
    );
    assert_eq!(keys.load().await.unwrap(), ring);
    let text = logged.0.lock().unwrap().clone();
    assert!(!text.contains(&seed), "{text}");
    store.close().await.unwrap();
}

/// A step that fails part-way, on a full disk, leaves the store as it was
/// before the step (invariant 53). A service subject of six kilobytes has
/// a `live_until` ahead, so `revoke_subject` advances its generation
/// record and the list's counter, writes in place that need no new page,
/// and then writes the subject's list entry, which holds the subject in
/// the clear and needs new pages. The connection's `total_changes()`
/// shows those first writes were made; the call is the backend error,
/// `SQLITE_FULL`; the list is still empty; and once there is room the
/// same call answers generation 1, not 2, with one entry: nothing of the
/// failed step was kept, nor committed by the call after it. Neither the
/// error nor any log line carries the subject (54).
#[tokio::test]
async fn a_step_failing_part_way_on_a_full_disk_leaves_the_state_before_it() {
    let logged = Logged::default();
    let _guard = capture(&logged);
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let grants = store.grant_store();
    let t0 = 2_000_000_000;
    let long = format!("subject-not-to-be-logged-{}", "s".repeat(6000));
    let (issuer, subject) = (IssuerId::new("https://idp.test"), SubjectId::new(long));
    let generation = grants
        .issue_service(&issuer, &subject, at(t0 + 400))
        .await
        .unwrap();
    assert_eq!(generation, 0);

    fill_the_disk(&store).await;
    let changes = scalar(&store, "SELECT total_changes()").await;
    let e = grants
        .revoke_subject(&issuer, &subject, at(t0 + 1))
        .await
        .expect_err("a full disk is an error, not a revocation");
    let wrote = scalar(&store, "SELECT total_changes()").await - changes;
    assert!(wrote >= 1, "the step wrote {wrote} rows before it failed");
    let shown = format!(
        "{e} {e:?} {:?}",
        std::error::Error::source(&e).map(|s| s.to_string())
    );
    assert!(
        shown.contains("revoke_subject failed: sqlite code 13"),
        "{shown}"
    );
    assert!(
        !shown.contains("subject-not") && !shown.contains("sssss"),
        "{shown}"
    );
    let page = grants.revocations_since(None, at(t0 + 1)).await.unwrap();
    assert!(page.entries.is_empty(), "{page:?}");
    assert_eq!(page.cursor.0, 0, "the counter is as it was");

    free_the_disk(&store).await;
    let revoked = grants
        .revoke_subject(&issuer, &subject, at(t0 + 1))
        .await
        .unwrap();
    assert_eq!(revoked.generation, 1, "the failed step's +1 was not kept");
    assert_eq!(revoked.entries.len(), 1);
    let text = logged.0.lock().unwrap().clone();
    assert!(
        !text.contains("subject-not") && !text.contains("sssss"),
        "{text}"
    );
    store.close().await.unwrap();
}

/// A stored ring that does not decode is the backend error, never the
/// empty ring, which would hand a host no keys over real ones
/// (invariant 53); the row is left as it was.
#[tokio::test]
async fn a_ring_that_does_not_decode_is_an_error_never_the_empty_ring() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let keys = store.signing_key_store();
    assert_eq!(keys.load().await.unwrap(), KeyRing::default());
    exec(
        &store,
        "UPDATE key_ring SET generation = 1, ring = '{\"not\": \"a ring\"' WHERE id = 1"
            .to_string(),
    )
    .await;
    let e = keys
        .load()
        .await
        .expect_err("an undecodable ring is an error, not a ring");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: load failed: decode the key ring"),
        "{e}"
    );
    assert_eq!(
        text(&store, "SELECT ring FROM key_ring WHERE id = 1").await,
        "{\"not\": \"a ring\""
    );
    store.close().await.unwrap();
}

/// A ring that can't be encoded, here for a key made before 1970, is the
/// call's own fault: its code says so, and blames no stored ring.
#[tokio::test]
async fn a_ring_that_cannot_be_encoded_is_not_called_undecodable() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let keys = store.signing_key_store();
    let t = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
    let key = SigningKey::new([7; 32], t, KeyState::Current { since: t });
    let ring = KeyRing::checked(1, vec![key]).unwrap();
    let e = keys.replace(0, ring).await.unwrap_err();
    assert_eq!(
        std::error::Error::source(&e).unwrap().to_string(),
        "sqlite store: replace failed: encode"
    );
    assert_eq!(keys.load().await.unwrap(), KeyRing::default());
    store.close().await.unwrap();
}

/// A grant whose stored state is none of the three is the backend error
/// at the step that reads it, never a `Pending` grant that activates
/// (invariant 53), and the step changes nothing. The control is the same
/// grant before its state is changed, which reads as `Pending`.
#[tokio::test]
async fn a_grant_state_that_does_not_decode_is_an_error_never_pending() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let grants = store.grant_store();
    let t = at(2_000_000_000);
    let code = crate::CodeRecord {
        digest: crate::TokenDigest::of("state-code"),
        client_id: crate::ClientId::new("client-s"),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new("frank"),
        issuer: IssuerId::new("https://idp.test"),
        scope: vec!["read".into()],
        resource: "https://app.test/mcp".into(),
        expires_at: at(2_000_000_120),
        refresh_token: false,
    };
    assert_eq!(
        grants.put_code(code.clone(), t).await.unwrap(),
        crate::CodePut::Stored
    );
    let grant = crate::GrantId::new("grant-s");
    assert!(matches!(
        grants.take_code(&code.digest, &grant, t).await.unwrap(),
        crate::CodeTake::Fresh { .. }
    ));
    assert_eq!(
        scalar(&store, "SELECT state FROM grants").await,
        0,
        "Pending"
    );
    let until = "SELECT coalesce(until_s, -1) FROM grants";
    let before = scalar(&store, until).await;
    assert_ne!(before, 2_000_000_060);

    exec(&store, "UPDATE grants SET state = 7".to_string()).await;
    let e = grants
        .activate_grant(&grant, None, at(2_000_000_060))
        .await
        .expect_err("an undecodable state is an error, not an activation");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: activate_grant failed: decode a grant's state"),
        "{e}"
    );
    assert_eq!(scalar(&store, "SELECT state FROM grants").await, 7);
    assert_eq!(
        scalar(&store, until).await,
        before,
        "the step wrote nothing"
    );
    store.close().await.unwrap();
}

/// A subject's stored generation below zero is the backend error at
/// `revoke_subject`, as it is at `issue_service`, never advanced from as
/// if it were a generation (invariant 53), and neither step changes it.
/// The control is the same subject before, whose generation is read and
/// advanced.
#[tokio::test]
async fn a_negative_generation_is_an_error_at_issue_and_revoke() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let grants = store.grant_store();
    let issuer = IssuerId::new("https://idp.test");
    let subject = SubjectId::new("grace");
    let t = at(2_000_000_000);
    let live = at(2_000_000_600);
    assert_eq!(
        grants.issue_service(&issuer, &subject, live).await.unwrap(),
        0
    );
    assert_eq!(
        grants
            .revoke_subject(&issuer, &subject, t)
            .await
            .unwrap()
            .generation,
        1
    );

    exec(&store, "UPDATE subjects SET generation = -1".to_string()).await;
    let e = grants
        .issue_service(&issuer, &subject, live)
        .await
        .expect_err("a negative generation is an error, not a generation");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: issue_service failed: decode a negative count"),
        "{e}"
    );
    let e = grants
        .revoke_subject(&issuer, &subject, t)
        .await
        .expect_err("a negative generation is an error, not generation 0");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: revoke_subject failed: decode a negative count"),
        "{e}"
    );
    assert_eq!(
        scalar(&store, "SELECT generation FROM subjects").await,
        -1,
        "the steps wrote nothing"
    );
    store.close().await.unwrap();
}

/// A revocation, of a subject or of a token, whose next number is past what
/// the file holds is refused as out of range and changes nothing: the stored
/// number reads well, and the one after it can't be written.
#[tokio::test]
async fn a_number_past_the_last_one_is_out_of_range_not_undecodable() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let grants = store.grant_store();
    let issuer = IssuerId::new("https://idp.test");
    let subject = SubjectId::new("grace");
    let t = at(2_000_000_000);
    let live = at(2_000_000_600);
    grants.issue_service(&issuer, &subject, live).await.unwrap();
    exec(
        &store,
        format!(
            "UPDATE subjects SET generation = {max}; UPDATE revocation_counter SET last = {max}",
            max = i64::MAX
        ),
    )
    .await;
    assert_eq!(
        grants.issue_service(&issuer, &subject, live).await.unwrap(),
        i64::MAX as u64
    );
    let source =
        |e: &crate::GrantStoreError| std::error::Error::source(e).map(|s| s.to_string()).unwrap();

    let e = grants
        .revoke_subject(&issuer, &subject, t)
        .await
        .expect_err("a generation past the last one");
    assert_eq!(
        source(&e),
        "sqlite store: revoke_subject failed: out of range: a count"
    );
    let e = grants
        .revoke_token(&issuer, "jti", live, t)
        .await
        .expect_err("an entry numbered past the last one");
    assert_eq!(
        source(&e),
        "sqlite store: revoke_token failed: out of range: a revocation counter"
    );
    for (sql, held) in [
        ("SELECT generation FROM subjects", i64::MAX),
        ("SELECT last FROM revocation_counter", i64::MAX),
        ("SELECT count(*) FROM revocations", 0),
    ] {
        assert_eq!(scalar(&store, sql).await, held, "{sql}");
    }
    store.close().await.unwrap();
}

/// Every key column `sql` answers on `store`'s connection.
async fn keys(store: &SqliteStore, sql: &'static str) -> Vec<Vec<u8>> {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    sqlx::query_scalar(sql).fetch_all(&mut *conn).await.unwrap()
}

/// The rows a subject's generation record, a remembered consent and a
/// used assertion are written under hold the public `SubjectDigest`,
/// `ConsentDigest` and `AssertionDigest` of the same ids, byte for byte,
/// so an export can carry the one form every store keeps (ADR-0023 D100,
/// D105). With the digests' framing pinned by an independent oracle in
/// `grants::digest`, this is also what shows the stored bytes did not
/// change when the key left `sql_encode`.
#[tokio::test]
async fn a_subject_a_consent_and_an_assertion_are_kept_under_the_public_digests() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let grants = store.grant_store();
    let issuer = IssuerId::new("https://idp.test");
    let subject = SubjectId::new("grace");
    let client = ClientId::new("https://app.test/client");
    let resource = "https://api.test/";
    let t = at(2_000_000_000);
    grants
        .issue_service(&issuer, &subject, at(2_000_000_600))
        .await
        .unwrap();
    grants
        .put_consent(&issuer, &subject, &client, resource, &["read".to_string()])
        .await
        .unwrap();
    assert_eq!(
        grants
            .use_assertion(&client, "jti-1", at(2_000_000_060), t)
            .await
            .unwrap(),
        AssertionUse::Fresh
    );

    assert_eq!(
        keys(&store, "SELECT principal_h FROM subjects").await,
        vec![SubjectDigest::of(&issuer, &subject).as_bytes().to_vec()]
    );
    assert_eq!(
        keys(&store, "SELECT key FROM consents").await,
        vec![ConsentDigest::of(&issuer, &subject, &client, resource)
            .as_bytes()
            .to_vec()]
    );
    assert_eq!(
        keys(&store, "SELECT key FROM assertions").await,
        vec![AssertionDigest::of(&client, "jti-1").as_bytes().to_vec()]
    );
    store.close().await.unwrap();
}

/// Whether `bytes` holds `text` anywhere.
fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// A replaced ring's seed and a deleted row stay in the `-wal` only until
/// the next write after a checkpoint, which truncates it to what that
/// write needs: `secure_delete` zeroes the pages it rewrites, never the
/// frames already in the `-wal`, and only `journal_size_limit = 0` keeps
/// SQLite from leaving them past the new frames (ADR-0019 D82). The
/// control is the same `-wal` read before the checkpoint, where both are
/// seen. Reading the `-wal` here opens no descriptor on the database file,
/// whose lock the store holds.
#[tokio::test]
async fn a_replaced_ring_and_a_deleted_row_leave_the_wal_at_its_next_write() {
    let dir = Scratch::new();
    let path = dir.file();
    let store = SqliteConfig::new(&path).open().await.unwrap();
    let (keys, grants) = (store.signing_key_store(), store.grant_store());
    let t = at(2_000_000_000);
    let ring = |generation, seed| {
        KeyRing::checked(
            generation,
            vec![SigningKey::new(seed, t, KeyState::Current { since: t })],
        )
        .expect("one Current key")
    };
    let old_seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5e; 32]);
    let marker = "https://wal-marker.test/cb";
    let (issuer, subject) = (IssuerId::new("https://idp.test"), SubjectId::new("erin"));
    assert_eq!(
        keys.replace(0, ring(1, [0x5e; 32])).await.unwrap(),
        crate::CompareAndSet::Replaced
    );
    let code = crate::CodeRecord {
        digest: crate::TokenDigest::of("wal-code"),
        client_id: crate::ClientId::new("client-w"),
        redirect_uri: marker.into(),
        code_challenge: "c".repeat(43),
        subject: subject.clone(),
        issuer: issuer.clone(),
        scope: vec!["read".into()],
        resource: "https://app.test/mcp".into(),
        expires_at: at(2_000_000_120),
        refresh_token: false,
    };
    assert_eq!(
        grants.put_code(code, t).await.unwrap(),
        crate::CodePut::Stored
    );
    // The ring replaced, and the code deleted by the subject's revocation.
    assert_eq!(
        keys.replace(1, ring(2, [0x7a; 32])).await.unwrap(),
        crate::CompareAndSet::Replaced
    );
    grants.revoke_subject(&issuer, &subject, t).await.unwrap();
    let wal = std::fs::read(wal_path(&path)).unwrap();
    assert!(holds(&wal, &old_seed), "the control: the old seed is seen");
    assert!(holds(&wal, marker), "the control: the deleted row is seen");

    exec(&store, "PRAGMA wal_checkpoint(PASSIVE)".to_string()).await;
    grants
        .put_consent(
            &issuer,
            &subject,
            &crate::ClientId::new("client-w"),
            "https://app.test/mcp",
            &["read".to_string()],
        )
        .await
        .unwrap();
    let wal = std::fs::read(wal_path(&path)).unwrap();
    assert!(!holds(&wal, &old_seed), "the old seed is in the -wal");
    assert!(!holds(&wal, marker), "the deleted row is in the -wal");
    assert_eq!(keys.load().await.unwrap(), ring(2, [0x7a; 32]));
    store.close().await.unwrap();
}

/// After `close`, every call answers the backend error `closed`, a second
/// `close` does nothing, and the file opens again in the same process at
/// once, since `close` waited for SQLite to let it go.
#[tokio::test]
async fn a_closed_store_answers_closed_and_its_file_opens_again() {
    let dir = Scratch::new();
    let config = SqliteConfig::new(dir.file());
    let store = config.open().await.unwrap();
    let keys = store.signing_key_store();
    store.close().await.unwrap();
    store.close().await.unwrap();
    let e = keys.load().await.expect_err("a closed store is an error");
    assert!(e.to_string().contains("load failed: closed"), "{e}");
    let again = config.open().await.unwrap();
    assert_eq!(
        again.signing_key_store().load().await.unwrap(),
        KeyRing::default()
    );
    again.close().await.unwrap();
}

use base64::Engine as _;

// ----- Version 2: sessions and policies (ADR-0021 D90, D91) -----

/// A file at `path` as the janiform at `version` made it: the tables and
/// rows of every version up to it, recording it and the highest floor
/// among them, made on a plain connection that is closed before the test
/// opens the file. Version 3's Rust step fills the sessions already there,
/// and a file made fresh has none, so it is not run; the latest is the one
/// this janiform makes itself, and is never made here.
async fn made_at(path: &std::path::Path, version: i32) {
    use std::os::unix::fs::OpenOptionsExt as _;
    assert!((1..SQLITE_SCHEMA_VERSION).contains(&version), "{version}");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    let mut conn = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .busy_timeout(Duration::ZERO)
        .connect()
        .await
        .unwrap();
    sqlx::raw_sql(schema::VERSION_TABLE)
        .execute(&mut conn)
        .await
        .unwrap();
    let made = &schema::VERSIONS[..version as usize];
    for v in made {
        for statement in v.statements {
            sqlx::raw_sql(*statement).execute(&mut conn).await.unwrap();
        }
    }
    let floor = made.iter().map(|v| v.floor).max().unwrap();
    sqlx::query("INSERT INTO schema_version (id, version, floor) VALUES (1, $1, $2)")
        .bind(version)
        .bind(floor)
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

/// A version-1 file opened, migrated and opened again: the open refuses it
/// and names `migrate`, which records the latest version with its floor,
/// 5, and keeps what the file held; then the new stores run on it
/// (ADR-0021 D91, "What proves it").
#[tokio::test]
async fn a_file_at_version_1_migrates_to_the_latest_and_keeps_what_it_held() {
    let dir = Scratch::new();
    let path = dir.file();
    made_at(&path, 1).await;
    let held = big_ring(7, 2);
    {
        let mut conn = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .connect()
            .await
            .unwrap();
        sqlx::query("UPDATE key_ring SET generation = 7, ring = $1 WHERE id = 1")
            .bind(serde_json::to_string(&held).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
    }
    let config = SqliteConfig::new(&path);
    let e = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 1 }), "{e:?}");
    assert!(e.to_string().contains("SqliteConfig::migrate()"), "{e}");
    config.migrate().await.unwrap();
    let store = config.open().await.unwrap();
    assert_eq!(
        (
            scalar(&store, "SELECT version FROM schema_version").await,
            scalar(&store, "SELECT floor FROM schema_version").await
        ),
        (i64::from(SQLITE_SCHEMA_VERSION), 5)
    );
    assert_eq!(store.signing_key_store().load().await.unwrap(), held);
    let policies = store.policy_store();
    assert!(matches!(
        crate::PolicyStore::current(&policies).await,
        Err(crate::PolicyStoreError::Empty)
    ));
    store.close().await.unwrap();
}

/// A grant store and a key store on a file made at version 1 and migrated
/// to the latest version each pass their contract, the restart case
/// included: no later version takes anything version 1's stores read or
/// write (ADR-0021 D91, "What proves it").
#[tokio::test]
async fn the_version_1_contracts_pass_on_a_migrated_file() {
    let dir = Scratch::new();
    let migrated = |dir: PathBuf| async move {
        let path = dir.join(format!("{:016x}.db", rand::random::<u64>()));
        made_at(&path, 1).await;
        let config = SqliteConfig::new(&path).with_connection_deadline(CONTRACT_DEADLINE);
        config.migrate().await?;
        Ok::<_, SqliteError>(config)
    };
    let got = crate::grant_store_contract(
        || {
            let dir = dir.0.clone();
            async move {
                let config = migrated(dir).await?;
                let store = config.open().await?;
                let handles = |store: &SqliteStore| -> [Arc<dyn GrantStore>; 2] {
                    let one = || {
                        Arc::new(
                            store
                                .grant_store()
                                .with_caps(CAPS.codes_per_client, CAPS.grants)
                                .with_principal_code_cap(CAPS.codes_per_principal)
                                .with_principal_total_code_cap(CAPS.codes_per_principal_total),
                        ) as Arc<dyn GrantStore>
                    };
                    [one(), one()]
                };
                let first = handles(&store);
                Ok::<_, SqliteError>(ContractStores::new(first).with_reopen(move || async move {
                    store.close().await?;
                    let again = config.open().await?;
                    Ok::<_, SqliteError>(handles(&again))
                }))
            }
        },
        CAPS,
    )
    .await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
    let got = crate::signing_key_store_contract(|| {
        let dir = dir.0.clone();
        async move {
            let config = migrated(dir).await?;
            let store = config.open().await?;
            let handles = |store: &SqliteStore| -> [Arc<dyn SigningKeyStore>; 2] {
                [
                    Arc::new(store.signing_key_store()),
                    Arc::new(store.signing_key_store()),
                ]
            };
            let first = handles(&store);
            Ok::<_, SqliteError>(ContractStores::new(first).with_reopen(move || async move {
                store.close().await?;
                let again = config.open().await?;
                Ok::<_, SqliteError>(handles(&again))
            }))
        }
    })
    .await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
}

// ----- Version 3: a person digest on every session (ADR-0021 D90, D91) -----

/// The person digest of `issuer` and `subject`, computed here with
/// `ring` from the framing written out byte by byte, not by the code
/// under test: the byte 6, then each id's length as eight big-endian
/// bytes and its bytes.
fn person_oracle(issuer: &[u8], subject: &[u8]) -> Vec<u8> {
    let mut framed = vec![6u8];
    for part in [issuer, subject] {
        framed.extend((part.len() as u64).to_be_bytes());
        framed.extend(part);
    }
    ring::digest::digest(&ring::digest::SHA256, &framed)
        .as_ref()
        .to_vec()
}

/// The people the version-3 cases keep sessions for: plain ids, ids that
/// hold a NUL and non-ASCII text, empty ids, and an issuer longer than
/// 255 bytes, whose length takes two bytes of the eight.
fn people() -> Vec<(String, String)> {
    vec![
        ("https://idp.test".into(), "alice".into()),
        ("https://idp.test".into(), "bob".into()),
        ("https://idp.test/ノート\0x".into(), "ålice\0☃".into()),
        (String::new(), String::new()),
        (
            format!("https://{}.test", "i".repeat(2_040)),
            "carol".into(),
        ),
    ]
}

/// Writes a session of `issuer` and `subject` under the digest of `name`
/// as version 2's store writes one, with the statement it runs: no person
/// digest.
async fn save_as_version_2(
    conn: &mut sqlx::SqliteConnection,
    name: &str,
    issuer: &str,
    subject: &str,
) {
    sqlx::query(
        "INSERT INTO sessions \
         (digest, issuer, subject, expires_s, expires_ns, auth_s, auth_ns) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (digest) DO UPDATE SET \
         issuer = excluded.issuer, subject = excluded.subject, \
         expires_s = excluded.expires_s, expires_ns = excluded.expires_ns, \
         auth_s = excluded.auth_s, auth_ns = excluded.auth_ns",
    )
    .bind(
        crate::SessionDigest::of(&crate::SessionId::new(name))
            .as_bytes()
            .as_slice(),
    )
    .bind(issuer.as_bytes())
    .bind(subject.as_bytes())
    .bind(2_000_003_600i64)
    .bind(5i32)
    .bind(None::<i64>)
    .bind(None::<i32>)
    .execute(&mut *conn)
    .await
    .unwrap();
}

/// The SQLite store forgets the expired as the shipped stores do
/// (janiform#123).
#[tokio::test]
async fn a_save_forgets_expired_sessions() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    crate::session::contract::a_save_forgets_the_oldest_expired([
        Arc::new(store.session_store()),
        Arc::new(store.session_store()),
    ])
    .await
    .unwrap();
    store.close().await.unwrap();
}

/// A file at version 5 holding an expired session and a live one is
/// refused at open until `migrate` brings it to the latest, with its floor,
/// 5, so a version-5 janiform still opens it. The index is there, the
/// sessions are as they were, and the first save forgets the expired one
/// (janiform#123; ADR-0021 D91).
#[tokio::test]
async fn a_file_at_version_5_migrates_and_its_expired_sessions_go_at_the_next_save() {
    use crate::SessionStore as _;
    let dir = Scratch::new();
    let path = dir.file();
    made_at(&path, 5).await;
    let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    let row = |name: &str, expires_at| crate::SessionRecord {
        digest: crate::SessionDigest::of(&crate::SessionId::new(name)),
        subject: SubjectId::new("erin"),
        issuer: IssuerId::new("https://idp.test"),
        expires_at,
        auth_time: None,
    };
    let (old, live) = (row("old", at(1_000)), row("live", at(9_000)));
    {
        // Each row as a version-5 janiform wrote it.
        let mut conn = plain(&path).await;
        for rec in [&old, &live] {
            let columns = crate::sql_encode::session_columns(rec).unwrap();
            sqlx::query(
                "INSERT INTO sessions (digest, issuer, subject, person_h, expires_s, expires_ns) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(columns.digest)
            .bind(columns.issuer)
            .bind(columns.subject)
            .bind(columns.person.as_slice())
            .bind(columns.expires.0)
            .bind(columns.expires.1)
            .execute(&mut conn)
            .await
            .unwrap();
        }
        conn.close().await.unwrap();
    }
    let config = SqliteConfig::new(&path);
    let e = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 5 }), "{e:?}");
    config.migrate().await.unwrap();
    let store = config.open().await.unwrap();
    assert_eq!(
        (
            scalar(&store, "SELECT version FROM schema_version").await,
            scalar(&store, "SELECT floor FROM schema_version").await,
            scalar(
                &store,
                "SELECT count(*) FROM sqlite_master WHERE name = 'sessions_expires'"
            )
            .await,
        ),
        (i64::from(SQLITE_SCHEMA_VERSION), 5, 1)
    );
    let sessions = store.session_store();
    for rec in [&old, &live] {
        assert_eq!(sessions.load(rec.digest).await.unwrap().as_ref(), Some(rec));
    }
    sessions
        .save(row("new", at(9_000)), at(2_000))
        .await
        .unwrap();
    assert_eq!(sessions.load(old.digest).await.unwrap(), None);
    assert_eq!(sessions.load(live.digest).await.unwrap(), Some(live));
    store.close().await.unwrap();
}

/// The digests of the sessions `sessions_of` answers for a person.
async fn found(
    store: &SqliteSessionStore,
    issuer: &str,
    subject: &str,
) -> std::collections::HashSet<crate::SessionDigest> {
    crate::SessionStore::sessions_of(store, &IssuerId::new(issuer), &SubjectId::new(subject))
        .await
        .unwrap()
        .into_iter()
        .collect()
}

fn digests(names: &[&str]) -> std::collections::HashSet<crate::SessionDigest> {
    names
        .iter()
        .map(|n| crate::SessionDigest::of(&crate::SessionId::new(*n)))
        .collect()
}

/// A session row's issuer, subject and person digest, as stored.
type PersonRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// A file at version 2 holding sessions as version 2 wrote them is
/// migrated through version 3 to the latest, with version 5's floor, and
/// every session is given the person digest of its own issuer and
/// subject, as the independent oracle computes it, and the digest the
/// grant store keeps
/// that principal under; the lookup then finds each person's sessions,
/// and each still loads as it was (ADR-0021 D90, D91).
#[tokio::test]
async fn a_file_at_version_2_migrates_to_3_and_its_sessions_get_their_person() {
    let dir = Scratch::new();
    let path = dir.file();
    made_at(&path, 2).await;
    {
        let mut conn = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .connect()
            .await
            .unwrap();
        for (i, (issuer, subject)) in people().iter().enumerate() {
            for n in 0..2 {
                save_as_version_2(&mut conn, &format!("p{i}-{n}"), issuer, subject).await;
            }
        }
        conn.close().await.unwrap();
    }
    let config = SqliteConfig::new(&path);
    let e = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 2 }), "{e:?}");
    config.migrate().await.unwrap();
    let store = config.open().await.unwrap();
    assert_eq!(
        (
            scalar(&store, "SELECT version FROM schema_version").await,
            scalar(&store, "SELECT floor FROM schema_version").await
        ),
        (i64::from(SQLITE_SCHEMA_VERSION), 5)
    );
    {
        let mut state = store.db.state.lock().await;
        let conn = state.conn.as_mut().expect("the store is open");
        let rows: Vec<PersonRow> = sqlx::query_as("SELECT issuer, subject, person_h FROM sessions")
            .fetch_all(&mut *conn)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2 * people().len());
        for (issuer, subject, person) in rows {
            let want = person_oracle(&issuer, &subject);
            assert_eq!(person.as_ref(), Some(&want), "{issuer:?} {subject:?}");
            let (issuer, subject) = (
                String::from_utf8(issuer).unwrap(),
                String::from_utf8(subject).unwrap(),
            );
            assert_eq!(want, grants::principal_key(&issuer, &subject));
        }
    }
    let sessions = store.session_store();
    for (i, (issuer, subject)) in people().iter().enumerate() {
        let (a, b) = (format!("p{i}-0"), format!("p{i}-1"));
        assert_eq!(
            found(&sessions, issuer, subject).await,
            digests(&[&a, &b]),
            "{issuer:?} {subject:?}"
        );
        let got = crate::SessionStore::load(
            &sessions,
            crate::SessionDigest::of(&crate::SessionId::new(a)),
        )
        .await
        .unwrap()
        .expect("a migrated session loads");
        assert_eq!(
            (got.issuer.as_str(), got.subject.as_str()),
            (&**issuer, &**subject)
        );
    }
    store.close().await.unwrap();
}

/// The lookup by person takes the person digest only for candidates: two
/// rows written straight to the table under the person digest of the
/// person looked up, one of another issuer with the same subject and one
/// of the same issuer with another subject, are not answered; only the
/// row of that issuer and subject is (ADR-0021 D91; review 3233).
#[tokio::test]
async fn the_lookup_answers_no_row_that_has_the_person_s_digest_and_not_their_ids() {
    let dir = Scratch::new();
    let path = dir.file();
    let store = SqliteConfig::new(&path).open().await.unwrap();
    let (issuer, subject) = ("https://idp.test", "alice");
    let person = person_oracle(issuer.as_bytes(), subject.as_bytes());
    {
        let mut state = store.db.state.lock().await;
        let conn = state.conn.as_mut().expect("the store is open");
        for (name, row_issuer, row_subject) in [
            ("genuine", issuer, subject),
            ("other-issuer", "https://other.test", subject),
            ("other-subject", issuer, "mallory"),
        ] {
            sqlx::query(
                "INSERT INTO sessions \
                 (digest, issuer, subject, person_h, expires_s, expires_ns, auth_s, auth_ns) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(
                crate::SessionDigest::of(&crate::SessionId::new(name))
                    .as_bytes()
                    .as_slice(),
            )
            .bind(row_issuer.as_bytes())
            .bind(row_subject.as_bytes())
            .bind(person.as_slice())
            .bind(2_000_003_600i64)
            .bind(5i32)
            .bind(None::<i64>)
            .bind(None::<i32>)
            .execute(&mut *conn)
            .await
            .unwrap();
        }
    }
    assert_eq!(
        found(&store.session_store(), issuer, subject).await,
        digests(&["genuine"])
    );
    store.close().await.unwrap();
}

/// The session store on a file made at version 2 and migrated to 3
/// passes its contract, the restart case included: a table version 3
/// altered keeps sessions as a fresh one does (ADR-0021 D91).
#[tokio::test]
async fn the_session_contract_passes_on_a_file_migrated_from_version_2() {
    let dir = Scratch::new();
    let got = crate::session_store_contract(|| {
        let dir = dir.0.clone();
        async move {
            let path = dir.join(format!("{:016x}.db", rand::random::<u64>()));
            made_at(&path, 2).await;
            let config = SqliteConfig::new(&path).with_connection_deadline(CONTRACT_DEADLINE);
            config.migrate().await?;
            let store = config.open().await?;
            let handles = |store: &SqliteStore| -> [Arc<dyn crate::SessionStore>; 2] {
                [
                    Arc::new(store.session_store()),
                    Arc::new(store.session_store()),
                ]
            };
            let first = handles(&store);
            Ok::<_, SqliteError>(ContractStores::new(first).with_reopen(move || async move {
                store.close().await?;
                let again = config.open().await?;
                Ok::<_, SqliteError>(handles(&again))
            }))
        }
    })
    .await;
    assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
}

/// A schema for the policy cases below.
const POLICY_SCHEMA: &str =
    "entity Doc; action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };";

/// Stored sources that no longer parse, or a row with one source and not
/// the other, are the backend error at `current`, never an empty set and
/// never the set the handle read before (invariant 53).
#[tokio::test]
async fn stored_policies_that_do_not_parse_are_an_error_never_a_set() {
    use crate::PolicyStore as _;
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let policies = store.policy_store();
    let good =
        crate::Policies::parse("permit(principal, action, resource);", POLICY_SCHEMA).unwrap();
    policies.replace(good).await.unwrap();
    assert!(policies.current().await.is_ok(), "the control reads");
    for (sql, what) in [
        (
            "UPDATE policies SET generation = 41, policy = 'permit(' WHERE id = 1",
            "decode the stored policies",
        ),
        (
            "UPDATE policies SET generation = 42, schema = NULL WHERE id = 1",
            "decode the stored policies, half written",
        ),
    ] {
        exec(&store, sql.to_string()).await;
        let e = policies
            .current()
            .await
            .expect_err("sources that do not parse are an error");
        let source = std::error::Error::source(&e).map(|s| s.to_string());
        assert_eq!(
            source.as_deref(),
            Some(format!("sqlite store: current failed: {what}").as_str()),
            "{e}"
        );
    }
    store.close().await.unwrap();
}

/// A stored policy generation at the most a `bigint` holds refuses the
/// next replacement with the backend error and changes nothing: the next
/// generation is added in Rust and checked, never wrapped, and never left
/// to SQL, which would make it a `REAL` (ADR-0019 D80).
#[tokio::test]
async fn a_policy_generation_at_its_maximum_refuses_the_next_replacement() {
    use crate::PolicyStore as _;
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let policies = store.policy_store();
    let first = crate::Policies::parse("// first\n", POLICY_SCHEMA).unwrap();
    policies.replace(first).await.unwrap();
    exec(
        &store,
        format!("UPDATE policies SET generation = {} WHERE id = 1", i64::MAX),
    )
    .await;
    assert_eq!(
        policies.current().await.unwrap().policy_source(),
        "// first\n"
    );
    let next = crate::Policies::parse("// next\n", POLICY_SCHEMA).unwrap();
    let e = policies
        .replace(next)
        .await
        .expect_err("a replacement past the last generation is an error");
    let source = std::error::Error::source(&e).map(|s| s.to_string());
    assert_eq!(
        source.as_deref(),
        Some("sqlite store: replace failed: out of range: a policy generation"),
        "{e}"
    );
    assert_eq!(
        scalar(&store, "SELECT generation FROM policies WHERE id = 1").await,
        i64::MAX
    );
    assert_eq!(
        text(&store, "SELECT policy FROM policies WHERE id = 1").await,
        "// first\n"
    );
    store.close().await.unwrap();
}

// ----- Version 4: the pending store's table (ADR-0024; ADR-0021 D91) -----

/// A plain connection to the file at `path`, which no store holds.
async fn plain(path: &std::path::Path) -> SqliteConnection {
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .busy_timeout(Duration::ZERO)
        .connect()
        .await
        .unwrap()
}

/// The file's schema as SQLite records it: every table and index, by
/// type and name, with the statement that made it.
async fn schema_of(path: &std::path::Path) -> Vec<(String, String, Option<String>)> {
    let mut conn = plain(path).await;
    let got = sqlx::query_as("SELECT type, name, sql FROM sqlite_schema ORDER BY type, name")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    got
}

/// Every row of every table of versions 1 to 3 but `schema_version`, each
/// row as the quoted values of its columns, in order, by table.
async fn rows_of_version_3(path: &std::path::Path) -> Vec<(&'static str, Vec<String>)> {
    let mut conn = plain(path).await;
    let mut all = Vec::new();
    for table in made_by(1..=3) {
        let columns: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert!(!columns.is_empty(), "{table}");
        let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT quote({}) FROM {table} ORDER BY 1",
            columns.join(") || ',' || quote(")
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        all.push((table, rows));
    }
    conn.close().await.unwrap();
    all
}

/// The tables the statements of `versions` create, in order.
fn made_by(versions: std::ops::RangeInclusive<i32>) -> Vec<&'static str> {
    schema::VERSIONS
        .iter()
        .filter(|v| versions.contains(&v.version))
        .flat_map(|v| v.statements)
        .filter_map(|s| s.strip_prefix("CREATE TABLE ")?.split_whitespace().next())
        .collect()
}

/// A file at version 3 holding a grant, a code, a consent, a key ring, a
/// session and a policy set is refused at open until `migrate` brings it
/// to the latest version, with version 5's floor; every row of every table of
/// versions 1 to 3 is then as it was, byte for byte, the pending table is
/// there and empty, and each store reads back what it held (ADR-0021 D91;
/// ADR-0024).
///
/// The rows are written by this janiform's own stores, on a file it made,
/// and what versions 4 to 8 added is then taken off by hand: a column, two
/// indexes and the tables dropped and the version set to 3. That the result is
/// a version-3 file is checked, not assumed: its schema is the one a file
/// made at version 3, statement by statement, records.
#[tokio::test]
async fn a_file_at_version_3_migrates_to_the_latest_and_keeps_what_it_held() {
    use crate::{PolicyStore as _, SessionStore as _};
    let dir = Scratch::new();
    let path = dir.file();
    let t = at(2_000_000_000);
    let (issuer, subject) = (
        IssuerId::new("https://idp.test"),
        SubjectId::new("ålice\0☃"),
    );
    let client = crate::ClientId::new("client-v3");
    let resource = "https://app.test/mcp";
    let scope = vec!["notes:read".to_string(), "notes:write".to_string()];
    let ring = big_ring(1, 2);
    let session = crate::SessionRecord {
        digest: crate::SessionDigest::of(&crate::SessionId::new("v3-session")),
        subject: subject.clone(),
        issuer: issuer.clone(),
        expires_at: at(2_000_003_600),
        auth_time: Some(t),
    };
    let code = crate::CodeRecord {
        digest: crate::TokenDigest::of("v3-code"),
        client_id: client.clone(),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: subject.clone(),
        issuer: issuer.clone(),
        scope: scope.clone(),
        resource: resource.into(),
        expires_at: at(2_000_000_120),
        refresh_token: true,
    };
    {
        let store = SqliteConfig::new(&path).open().await.unwrap();
        let grants = store.grant_store();
        assert_eq!(
            grants.put_code(code.clone(), t).await.unwrap(),
            crate::CodePut::Stored
        );
        assert!(matches!(
            grants
                .take_code(&code.digest, &crate::GrantId::new("grant-v3"), t)
                .await
                .unwrap(),
            crate::CodeTake::Fresh { .. }
        ));
        grants
            .put_consent(&issuer, &subject, &client, resource, &scope)
            .await
            .unwrap();
        assert_eq!(
            store
                .signing_key_store()
                .replace(0, ring.clone())
                .await
                .unwrap(),
            crate::CompareAndSet::Replaced
        );
        store
            .session_store()
            .save(session.clone(), t)
            .await
            .unwrap();
        store
            .policy_store()
            .replace(
                crate::Policies::parse("permit(principal, action, resource);", POLICY_SCHEMA)
                    .unwrap(),
            )
            .await
            .unwrap();
        store.close().await.unwrap();
    }
    {
        let mut conn = plain(&path).await;
        // Newest first, so that no table goes before those that refer to it.
        for table in made_by(8..=8).iter().rev() {
            sqlx::raw_sql(AssertSqlSafe(format!("DROP TABLE {table}")))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        sqlx::raw_sql(
            "ALTER TABLE issuance_instances DROP COLUMN gave_way_n; \
             DROP INDEX sessions_expires; DROP INDEX pending_expires; DROP TABLE pending; \
             UPDATE schema_version SET version = 3",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }
    let made = dir.file();
    made_at(&made, 3).await;
    assert_eq!(schema_of(&path).await, schema_of(&made).await);
    let before = rows_of_version_3(&path).await;
    for table in [
        "codes", "grants", "consents", "key_ring", "sessions", "policies",
    ] {
        let rows = &before.iter().find(|(t, _)| *t == table).unwrap().1;
        assert_eq!(rows.len(), 1, "{table}: {rows:?}");
    }

    let config = SqliteConfig::new(&path);
    let e = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 3 }), "{e:?}");
    config.migrate().await.unwrap();
    assert_eq!(rows_of_version_3(&path).await, before);
    let store = config.open().await.unwrap();
    assert_eq!(
        (
            scalar(&store, "SELECT version FROM schema_version").await,
            scalar(&store, "SELECT floor FROM schema_version").await,
            scalar(&store, "SELECT count(*) FROM pending").await,
        ),
        (i64::from(SQLITE_SCHEMA_VERSION), 5, 0)
    );
    assert_eq!(
        store
            .grant_store()
            .consent(&issuer, &subject, &client, resource)
            .await
            .unwrap(),
        Some(scope)
    );
    assert_eq!(store.signing_key_store().load().await.unwrap(), ring);
    assert_eq!(
        store.session_store().load(session.digest).await.unwrap(),
        Some(session.clone())
    );
    assert_eq!(
        store
            .session_store()
            .sessions_of(&issuer, &subject)
            .await
            .unwrap(),
        vec![session.digest]
    );
    assert_eq!(
        store
            .policy_store()
            .current()
            .await
            .unwrap()
            .policy_source(),
        "permit(principal, action, resource);"
    );
    store.close().await.unwrap();
}

/// The pending store on a file made at version 3 or 4 and migrated to the
/// latest passes its contract, the restart case included: the table and
/// the columns `migrate` creates keep rows as a fresh file's do (ADR-0021
/// D91; ADR-0024).
#[tokio::test]
async fn the_pending_contract_passes_on_a_file_migrated_from_version_3_or_4() {
    for version in [3, 4] {
        let dir = Scratch::new();
        let dir = &dir;
        let got = crate::pending_store_contract(
            || {
                let dir = dir.0.clone();
                async move {
                    let path = dir.join(format!("{:016x}.db", rand::random::<u64>()));
                    made_at(&path, version).await;
                    let config =
                        SqliteConfig::new(&path).with_connection_deadline(CONTRACT_DEADLINE);
                    config.migrate().await?;
                    let store = config.open().await?;
                    let handles = |store: &SqliteStore| -> [Arc<dyn crate::PendingStore>; 2] {
                        let one = || {
                            Arc::new(
                                store
                                    .pending_store()
                                    .with_caps(PENDING_CAPS.logins, PENDING_CAPS.authorizations),
                            ) as Arc<dyn crate::PendingStore>
                        };
                        [one(), one()]
                    };
                    let first = handles(&store);
                    Ok::<_, SqliteError>(ContractStores::new(first).with_reopen(
                        move || async move {
                            store.close().await?;
                            let again = config.open().await?;
                            Ok::<_, SqliteError>(handles(&again))
                        },
                    ))
                }
            },
            PENDING_CAPS,
        )
        .await;
        assert_eq!(
            got,
            Ok(crate::ContractRun { not_run: vec![] }),
            "from version {version}"
        );
    }
}

/// A file at version 4 holding a pending login and a pending
/// authorization is refused at open until `migrate` brings it to the latest
/// version, with version 5's floor. The login is then taken as it was put. The
/// authorization has no creation time, which nothing on the row can
/// supply, so its take is an error and it stays held, to die at its
/// `expires_at` like any row (ADR-0021 D91; ADR-0024 Q4; D18b).
#[tokio::test]
async fn a_file_at_version_4_migrates_and_a_pending_authorization_with_no_creation_time_is_refused()
{
    use crate::{PendingKey, PendingKind, PendingStore as _, PendingTake};
    let dir = Scratch::new();
    let path = dir.file();
    made_at(&path, 4).await;
    let login = pending_login("held-at-4");
    let login_key = login_key("held-at-4");
    let authorization = crate::PendingRow::Authorization(crate::PendingAuthorization {
        request: crate::AuthorizationRequest {
            client_id: crate::ClientId::new("client-held-at-4"),
            redirect_uri: "https://client.test/cb".into(),
            client_state: None,
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        server_issuer: "https://app.test/oauth".into(),
        created: SystemTime::UNIX_EPOCH,
        principal: None,
        stale: false,
        document: None,
    });
    let authorization_key = PendingKey::of(PendingKind::Authorization, "held-at-4");
    {
        // Each row as a version-4 janiform wrote it: no creation time.
        let mut conn = plain(&path).await;
        let alive = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3_600;
        for (key, row) in [(login_key, &login), (authorization_key, &authorization)] {
            sqlx::query(
                "INSERT INTO pending (kind, key, issuer, subject, stale, fields, \
                 expires_s, expires_ns) VALUES ($1, $2, NULL, NULL, 0, $3, $4, 0)",
            )
            .bind(crate::sql_encode::pending::kind_column(key.kind()))
            .bind(key.digest().as_slice())
            .bind(crate::sql_encode::pending::fields(row))
            .bind(i64::try_from(alive).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        }
        conn.close().await.unwrap();
    }
    let config = SqliteConfig::new(&path);
    let e = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 4 }), "{e:?}");
    config.migrate().await.unwrap();
    let store = config.open().await.unwrap();
    assert_eq!(
        (
            scalar(&store, "SELECT version FROM schema_version").await,
            scalar(&store, "SELECT floor FROM schema_version").await,
        ),
        (i64::from(SQLITE_SCHEMA_VERSION), 5)
    );
    let pending = store.pending_store();
    assert_eq!(
        pending.take(login_key).await.unwrap(),
        PendingTake::Taken(login),
        "the control"
    );
    assert!(pending.take(authorization_key).await.is_err());
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM pending WHERE kind = 1 AND created_s IS NULL"
        )
        .await,
        1
    );
    store.close().await.unwrap();
}

// ----- Version 8: the workspace store's tables (ADR-0030; ADR-0021 D91) -----

/// A file at version 7 holding a key ring is refused at open until
/// `migrate`, which changes nothing it held, adds version 8's tables, empty
/// but for everyone's generation, and keeps version 5's floor. It is so in a
/// build without the feature `workspaces` too (ADR-0021 D91; ADR-0030 D137).
#[tokio::test]
async fn a_file_at_version_7_migrates_to_8_and_keeps_what_it_held() {
    let dir = Scratch::new();
    let path = dir.file();
    made_at(&path, 7).await;
    let held = big_ring(3, 1);
    {
        let mut conn = plain(&path).await;
        sqlx::query("UPDATE key_ring SET generation = 3, ring = $1 WHERE id = 1")
            .bind(serde_json::to_string(&held).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
    }
    let before = schema_of(&path).await;
    let config = SqliteConfig::new(&path);
    let e = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 7 }), "{e:?}");
    assert_eq!(schema_of(&path).await, before, "the refused open");
    config.migrate().await.unwrap();
    let store = config.open().await.unwrap();
    assert_eq!(
        (
            scalar(&store, "SELECT version FROM schema_version").await,
            scalar(&store, "SELECT floor FROM schema_version").await,
        ),
        (8, 5)
    );
    assert_eq!(store.signing_key_store().load().await.unwrap(), held);
    store.close().await.unwrap();
    let after = schema_of(&path).await;
    assert!(before.iter().all(|made| after.contains(made)));
    let mut conn = plain(&path).await;
    for table in made_by(8..=8) {
        let rows: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(rows, i64::from(table == "everyones_generation"), "{table}");
    }
    conn.close().await.unwrap();
}

/// SQLite's extended result code for `sql` on `store`'s connection, or
/// `None` when it ran.
async fn code_of(store: &SqliteStore, sql: String) -> Option<String> {
    let mut state = store.db.state.lock().await;
    let conn = state.conn.as_mut().expect("the store is open");
    let ran = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut *conn).await;
    let e = ran.err()?;
    let e = e.as_database_error().expect("SQLite refused it");
    Some(e.code().expect("with a code").into_owned())
}

/// The receipts' table itself refuses a `NULL` in any column of the key, a
/// target that is neither a person nor everyone, everyone with an issuer or a
/// subject, and a second receipt under one key. The person whose issuer and
/// subject are both empty is a target of their own beside everyone
/// (ADR-0030 D140).
#[tokio::test]
async fn the_receipts_table_refuses_half_a_key() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let insert = |key: [&str; 5]| {
        format!(
            "INSERT INTO event_receipts \
             (source, event_id, target_kind, issuer, subject, expires_s, expires_ns) \
             VALUES ({}, 1, 0)",
            key.join(", ")
        )
    };
    let bob = ["x'aa'", "x'01'", "0", "x'bb'", "x'cc'"];
    let nameless = ["x'aa'", "x'01'", "0", "x''", "x''"];
    let everyone = ["x'aa'", "x'01'", "1", "x''", "x''"];
    for key in [bob, nameless, everyone] {
        assert_eq!(code_of(&store, insert(key)).await, None, "{key:?}");
    }
    // SQLITE_CONSTRAINT_PRIMARYKEY, _NOTNULL and _CHECK.
    let (twice, null, check) = ("1555", "1299", "275");
    for key in [bob, nameless, everyone] {
        let got = code_of(&store, insert(key)).await;
        assert_eq!(got.as_deref(), Some(twice), "{key:?}");
        for column in 0..key.len() {
            let mut key = key;
            key[1] = "x'02'";
            key[column] = "NULL";
            let got = code_of(&store, insert(key)).await;
            assert_eq!(got.as_deref(), Some(null), "{key:?}");
        }
    }
    for key in [
        ["x'aa'", "x'02'", "1", "x'bb'", "x''"],
        ["x'aa'", "x'02'", "1", "x''", "x'cc'"],
        ["x'aa'", "x'02'", "1", "x'bb'", "x'cc'"],
        ["x'aa'", "x'02'", "2", "x''", "x''"],
    ] {
        let got = code_of(&store, insert(key)).await;
        assert_eq!(got.as_deref(), Some(check), "{key:?}");
    }
    assert_eq!(
        scalar(&store, "SELECT count(*) FROM event_receipts").await,
        3
    );
    store.close().await.unwrap();
}

// ----- The pending store (ADR-0024) -----

/// A pending login named `name`, its secrets named after it.
fn pending_login(name: &str) -> crate::PendingRow {
    crate::PendingRow::Login(crate::PendingLogin {
        nonce: crate::PendingSecret::new(format!("nonce-{name}")),
        verifier: crate::PendingSecret::new(format!("verifier-{name}")),
        authorization: None,
    })
}

fn login_key(name: &str) -> crate::PendingKey {
    crate::PendingKey::of(crate::PendingKind::Login, name)
}

/// The store's clock decides a row's life, to the nanosecond, with no
/// sleep: a row put at `t0` with a lifetime `L` is stamped `t0 + L` on the
/// store's clock (a `ManualClock` far from the machine's), is taken
/// `Taken` one nanosecond before it, and is dead at it. At that instant a
/// take of the row answers `Expired`, judged before the call's delete,
/// and that delete removes every other row dead at the same instant, so a
/// take of one answers `Unknown`: the `<` and `<=` of ADR-0024 Q2, each
/// held where a mutant would flip it.
#[tokio::test]
async fn a_pending_row_lives_until_its_expires_at_on_the_store_s_clock() {
    use crate::{PendingPut, PendingStore as _, PendingTake};
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let t0 = at(2_000_000_000);
    let clock = Arc::new(crate::ManualClock::new(t0));
    let pending = pending::SqlitePendingStore::with_clock(sql.db.clone(), clock.clone());
    let lifetime = Duration::from_secs(10) + Duration::from_nanos(250);
    for name in ["live", "expired", "swept"] {
        assert_eq!(
            pending
                .put(login_key(name), pending_login(name), lifetime)
                .await
                .unwrap(),
            PendingPut::Created,
            "{name}"
        );
    }
    {
        let mut state = sql.db.state.lock().await;
        let conn = state.conn.as_mut().expect("the store is open");
        let stamped: Vec<(i64, i64)> =
            sqlx::query_as("SELECT DISTINCT expires_s, expires_ns FROM pending")
                .fetch_all(&mut *conn)
                .await
                .unwrap();
        assert_eq!(stamped, [(2_000_000_010, 250)]);
    }
    clock.advance(lifetime - Duration::from_nanos(1));
    assert_eq!(
        pending.take(login_key("live")).await.unwrap(),
        PendingTake::Taken(pending_login("live")),
        "one nanosecond before its death"
    );
    clock.advance(Duration::from_nanos(1));
    assert_eq!(
        pending.take(login_key("expired")).await.unwrap(),
        PendingTake::Expired,
        "at its death"
    );
    assert_eq!(
        pending.take(login_key("swept")).await.unwrap(),
        PendingTake::Unknown,
        "dead at the instant of the call before, which removed it"
    );
    sql.close().await.unwrap();
}

use crate::pending_model;

/// The pending store agrees with the model on every generated sequence of
/// calls, ticks and races, answer by answer and, after every step, row by
/// row, as the memory store does in `tests/pending_store_model.rs`
/// (ADR-0024, "The model"). The store is on a `ManualClock` the model
/// test advances, which only janiform's own tests can give it, so the run
/// is here, on the file the store opens in a scratch directory. It runs
/// 64 sequences, a quarter of the memory store's: each step is a dozen
/// transactions on the file, and 256 take over a minute.
#[test]
fn the_pending_store_agrees_with_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = Scratch::new();
    let sql = rt.block_on(SqliteConfig::new(dir.file()).open()).unwrap();
    let clock = Arc::new(crate::ManualClock::new(at(2_000_000_000)));
    let pending = pending::SqlitePendingStore::with_clock(sql.db.clone(), clock.clone())
        .with_caps(pending_model::LOGIN_CAP, pending_model::AUTHORIZATION_CAP);
    let got = pending_model::agrees_with_the_model_in(&rt, Arc::new(pending), clock, 64);
    rt.block_on(sql.close()).unwrap();
    got.unwrap();
}

/// A row put under a key of the other kind is refused with an error, and
/// the refusal is not a failure of the file: the call's delete of the
/// dead is committed, so a row dead at the call is gone after it, and the
/// refused row is not held (ADR-0024 Q2: every call removes the dead).
#[tokio::test]
async fn a_row_under_a_key_of_the_other_kind_is_refused_and_the_dead_still_deleted() {
    use crate::{PendingPut, PendingStore as _};
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let clock = Arc::new(crate::ManualClock::new(at(2_000_000_000)));
    let pending = pending::SqlitePendingStore::with_clock(sql.db.clone(), clock.clone());
    let lifetime = Duration::from_secs(10);
    assert_eq!(
        pending
            .put(login_key("dead"), pending_login("dead"), lifetime)
            .await
            .unwrap(),
        PendingPut::Created
    );
    clock.advance(lifetime);
    let other = crate::PendingKey::of(crate::PendingKind::Authorization, "other");
    let e = pending
        .put(other, pending_login("other"), lifetime)
        .await
        .expect_err("a login under an authorization's key");
    assert_eq!(
        e.to_string(),
        "pending store backend error: a row put under a key of the other kind"
    );
    assert_eq!(
        scalar(&sql, "SELECT count(*) FROM pending").await,
        0,
        "the dead row deleted, the refused one not held"
    );
    sql.close().await.unwrap();
}

/// A row whose stored fields, or stale mark, do not decode is the backend
/// error at the call that reads it, never an answer (invariant 53), and
/// the error names the operation and what failed to decode, never a value
/// (54). The failed call is rolled back whole, so the row is still held,
/// and still held after the file is closed and opened again: an outcome
/// the caller never learned leaves nothing taken.
#[tokio::test]
async fn a_pending_row_that_does_not_decode_is_an_error_and_stays_held() {
    use crate::PendingStore as _;
    let dir = Scratch::new();
    let path = dir.file();
    let config = SqliteConfig::new(&path);
    let sql = config.open().await.unwrap();
    let pending = sql.pending_store();
    let key = crate::PendingKey::of(crate::PendingKind::Authorization, "held");
    let row = crate::PendingRow::Authorization(crate::PendingAuthorization {
        request: crate::AuthorizationRequest {
            client_id: crate::ClientId::new("client-held"),
            redirect_uri: "https://client.test/cb".into(),
            client_state: None,
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        server_issuer: "https://app.test/oauth".into(),
        created: SystemTime::UNIX_EPOCH + Duration::new(1_900_000_000, 1),
        principal: None,
        stale: false,
        document: None,
    });
    let hour = Duration::from_secs(3_600);
    assert_eq!(
        pending.put(key, row, hour).await.unwrap(),
        crate::PendingPut::Created
    );
    let source = |e: crate::PendingStoreError| std::error::Error::source(&e).map(|s| s.to_string());

    exec(
        &sql,
        "UPDATE pending SET fields = '{\"client_id\":\"secret-value\"}'".to_string(),
    )
    .await;
    let e = pending.take(key).await.expect_err("undecodable fields");
    assert_eq!(
        source(e).as_deref(),
        Some("sqlite store: take failed: decode a pending authorization's fields")
    );
    assert_eq!(scalar(&sql, "SELECT count(*) FROM pending").await, 1);

    exec(&sql, "UPDATE pending SET stale = 2".to_string()).await;
    let e = pending
        .mark_stale(key)
        .await
        .expect_err("an undecodable mark");
    assert_eq!(
        source(e).as_deref(),
        Some("sqlite store: mark_stale failed: decode a pending authorization's stale mark")
    );
    assert_eq!(scalar(&sql, "SELECT stale FROM pending").await, 2);

    sql.close().await.unwrap();
    let again = config.open().await.unwrap();
    assert_eq!(scalar(&again, "SELECT count(*) FROM pending").await, 1);
    again.close().await.unwrap();
}

/// A pending authorization's key inside a login's fields, and the person a
/// pending authorization is bound to, are read back strictly: a key whose
/// kind is not 0 or 1, a digest that is not 64 lowercase hex digits, and
/// an issuer without a subject or a subject without an issuer are each
/// the backend error at the take that reads them, naming what failed to
/// decode and never a value (invariants 53, 54). The failed take is
/// rolled back, so the row stays held. A control, the same fields with a
/// well-formed key, is taken as written.
#[tokio::test]
async fn a_pending_key_or_person_that_does_not_decode_is_an_error_and_stays_held() {
    use crate::{PendingKey, PendingKind, PendingPut, PendingRow, PendingStore as _, PendingTake};
    let dir = Scratch::new();
    let sql = SqliteConfig::new(dir.file()).open().await.unwrap();
    let pending = sql.pending_store();
    let hour = Duration::from_secs(3_600);
    let source = |e: crate::PendingStoreError| std::error::Error::source(&e).map(|s| s.to_string());
    let fields = |kind: &str, digest: &str| {
        format!(
            "UPDATE pending SET fields = \
             '{{\"nonce\":\"n\",\"verifier\":\"v\",\
             \"authorization\":{{\"kind\":{kind},\"digest\":\"{digest}\"}}}}'"
        )
    };
    let good = "ab".repeat(32);

    let key = login_key("started");
    assert_eq!(
        pending
            .put(key, pending_login("started"), hour)
            .await
            .unwrap(),
        PendingPut::Created
    );
    let kind = "decode a pending row's kind";
    let digest = "decode a pending key's digest";
    for (k, d, want) in [
        ("2", good.clone(), kind),
        ("-1", good.clone(), kind),
        ("1", "ab".repeat(31) + "a", digest),
        ("1", "ab".repeat(33), digest),
        ("1", "AB".repeat(32), digest),
        ("1", "ag".repeat(32), digest),
        ("1", String::new(), digest),
    ] {
        exec(&sql, fields(k, &d)).await;
        let e = pending.take(key).await.expect_err(want);
        assert_eq!(
            source(e).as_deref(),
            Some(format!("sqlite store: take failed: {want}").as_str()),
            "kind {k}, digest {d:?}"
        );
        assert_eq!(scalar(&sql, "SELECT count(*) FROM pending").await, 1);
    }
    exec(&sql, fields("0", &good)).await;
    assert_eq!(
        pending.take(key).await.unwrap(),
        PendingTake::Taken(PendingRow::Login(crate::PendingLogin {
            nonce: crate::PendingSecret::new("n"),
            verifier: crate::PendingSecret::new("v"),
            authorization: Some(PendingKey::from_digest(PendingKind::Login, [0xab; 32])),
        })),
        "the control"
    );

    let key = PendingKey::of(PendingKind::Authorization, "bound");
    let row = PendingRow::Authorization(crate::PendingAuthorization {
        request: crate::AuthorizationRequest {
            client_id: crate::ClientId::new("client-bound"),
            redirect_uri: "https://client.test/cb".into(),
            client_state: None,
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        server_issuer: "https://app.test/oauth".into(),
        created: SystemTime::UNIX_EPOCH + Duration::new(1_900_000_000, 2),
        principal: Some(crate::PendingPrincipal {
            issuer: crate::IssuerId::new("https://idp.test"),
            subject: crate::SubjectId::new("alice"),
        }),
        stale: false,
        document: None,
    });
    assert_eq!(
        pending.put(key, row.clone(), hour).await.unwrap(),
        PendingPut::Created
    );
    for half in [
        "UPDATE pending SET subject = NULL",
        "UPDATE pending SET subject = CAST('alice' AS BLOB), issuer = NULL",
    ] {
        exec(&sql, half.to_string()).await;
        let e = pending.take(key).await.expect_err(half);
        assert_eq!(
            source(e).as_deref(),
            Some(
                "sqlite store: take failed: decode a pending authorization's person, half written"
            ),
            "{half}"
        );
        assert_eq!(scalar(&sql, "SELECT count(*) FROM pending").await, 1);
    }
    exec(
        &sql,
        "UPDATE pending SET issuer = CAST('https://idp.test' AS BLOB)".to_string(),
    )
    .await;
    assert_eq!(
        pending.take(key).await.unwrap(),
        PendingTake::Taken(row),
        "the control"
    );
    sql.close().await.unwrap();
}

/// The only function that gives the pending store, or the workspace store, a
/// clock other than the machine's is compiled into janiform's own tests:
/// every `fn` in the store's source whose signature names `Clock`, read whole
/// however it is wrapped, is under `#[cfg(test)]`,
/// there is one, and the constructors a host reaches,
/// `SqliteStore::pending_store` and `SqliteStore::workspace_store`, name none
/// (ADR-0024 Q2: "a deployment never does so"). The stores' fields are
/// private to their modules, so no code outside them, gated or not, builds
/// one with a clock of its own.
#[test]
fn the_pending_store_s_clock_is_set_only_in_janiform_s_tests() {
    for (source, opening) in [
        (
            include_str!("pending.rs"),
            "pub struct SqlitePendingStore {",
        ),
        (
            include_str!("workspaces.rs"),
            "pub struct SqliteWorkspaceStore {",
        ),
    ] {
        let fields: Vec<&str> = source
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != opening)
            .skip(1)
            .take_while(|l| *l != "}")
            .collect();
        assert!(
            fields.iter().any(|l| l.starts_with("clock:")),
            "the store's fields, found: {fields:?}"
        );
        for line in fields {
            assert!(!line.starts_with("pub"), "a field visible outside: {line}");
        }
    }
    for (name, source, want) in [
        ("pending.rs", include_str!("pending.rs"), 1),
        ("workspaces.rs", include_str!("workspaces.rs"), 1),
        ("sqlite.rs", include_str!("../sqlite.rs"), 0),
    ] {
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        let mut taking = 0;
        for (i, line) in lines.iter().enumerate() {
            if !line.contains("fn ") || line.starts_with("//") {
                continue;
            }
            // The whole signature, up to its body or its `;`, since a
            // long one is wrapped across lines.
            let mut ended = false;
            let signature = lines[i..]
                .iter()
                .take_while(|l| {
                    let more = !ended;
                    ended = l.contains('{') || l.ends_with(';');
                    more
                })
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            let signature = signature.split('{').next().unwrap_or_default();
            if !signature.contains("Clock") {
                continue;
            }
            taking += 1;
            let attribute = lines[..i]
                .iter()
                .rev()
                .find(|l| !l.starts_with("///"))
                .copied();
            assert_eq!(attribute, Some("#[cfg(test)]"), "{name}: {line}");
        }
        assert_eq!(taking, want, "{name}");
    }
}
