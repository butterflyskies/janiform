//! The embedded SQLite stores (#72, increment 6b of #25; ADR-0019): grants,
//! signing keys, sessions and policies (ADR-0021 D90), and pending logins
//! and authorizations (ADR-0024), behind the `sqlite` feature, which is on
//! by default (D78); and workspaces (ADR-0030), with the feature
//! `workspaces` too.
//!
//! The host names a file ([`SqliteConfig::new`]) and nothing else: no URL,
//! no connect options (invariant 56). [`SqliteConfig::open`] opens it once,
//! on one connection held for the store's life, and hands out every store
//! the file holds on that connection ([`SqliteStore::grant_store`],
//! [`SqliteStore::signing_key_store`], [`SqliteStore::session_store`],
//! [`SqliteStore::policy_store`], [`SqliteStore::pending_store`]); there
//! is no pool (D79).
//!
//! The file is the host's one instance's alone, by SQLite's own lock: the
//! connection sets `locking_mode = EXCLUSIVE` before `journal_mode = WAL`,
//! and the open takes the lock before it returns, so a second janiform on
//! the same file is refused at its open, at once
//! ([`SqliteError::HeldElsewhere`]; D81). While a store is open nothing in
//! the process may open a descriptor on the database file, whose lock the
//! store holds: closing any descriptor on a file drops every POSIX lock
//! the process holds on it. The mode check below uses `stat`, never
//! `open`.
//!
//! Each call of a store is one `BEGIN IMMEDIATE` transaction (D80), taken
//! in turn on the one connection, so the calls are linearizable by
//! construction. A call that has not been given the connection within the
//! deadline ([`DEFAULT_SQLITE_CONNECTION_DEADLINE`]) answers
//! [`SqliteError::Deadline`]. A call that fails is rolled back, and so is
//! one whose future was dropped mid-transaction, before the next call
//! begins; an error is never answered as an answer of the contract (53),
//! and names the operation and SQLite's extended result code, never a
//! value of the call or SQLite's message (54). `synchronous = FULL`: a
//! step that answered has reached the disk (D82).
//!
//! The file is created by the open when it is not there, new at mode
//! 0600, and only where its parent directory exists (ADR-0021 D91); an
//! existing file, or a `-wal` beside it, that its group or others may
//! read or write is refused ([`SqliteError::Mode`]). A name that begins
//! `file:` is refused before anything else
//! ([`SqliteError::NotAPath`]): SQLite would read it as a URI whose query
//! sets the open, `immutable=1` included, which reads past the lock. The
//! schema records its version and its floor, as the Postgres store's
//! does; a store never migrates by itself (ADR-0021 D91).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteLockingMode, SqliteSynchronous};
use sqlx::{ConnectOptions as _, Connection as _, Row as _, SqliteConnection};
use tokio::sync::{Mutex, OwnedMutexGuard};

mod grants;
mod keys;
mod pending;
mod policies;
mod schema;
mod sessions;
#[cfg(feature = "workspaces")]
mod workspaces;

pub use grants::SqliteGrantStore;
pub use keys::SqliteSigningKeyStore;
pub use pending::SqlitePendingStore;
pub use policies::SqlitePolicyStore;
pub use sessions::SqliteSessionStore;
#[cfg(feature = "workspaces")]
pub use workspaces::SqliteWorkspaceStore;

/// The version of the schema this janiform's SQLite stores read and
/// write. The file records its version and its floor, the oldest janiform
/// version that can run on it, and a store opens a file when floor ≤ this
/// version ≤ the file's version (ADR-0021 D91). Version 2 adds the session
/// and policy stores, keeping version 1's floor, and version 3 a person
/// digest on every session for the lookup by person, raising the floor to
/// 3, since an older janiform could not keep the digest: no older
/// janiform opens a file at version 3. A version that only adds, and
/// needs nothing kept that an older janiform cannot keep, keeps the floor
/// (D91): version 4 adds the pending store's table (ADR-0024)
/// and nothing else, so it keeps version 3's floor, and a version-3
/// janiform still opens a file at version 4. Version 5 gives each pending
/// authorization its creation time (D18b) and raises the floor to 5, as
/// version 3 did: an older janiform could put a pending authorization with
/// none, so no older janiform opens a file at version 5. Version 6 adds an
/// index on a session's expiry (janiform#123), and version 7 the order of
/// the issuance limit's give-ways (janiform#191); neither does anything
/// else, so both keep version 5's floor. Version 8 adds the workspace
/// store's tables (ADR-0030), with the feature `workspaces` or without it,
/// and keeps that floor too.
pub const SQLITE_SCHEMA_VERSION: i32 = 8;

/// How long a store's call waits for the one connection, behind the calls
/// queued before it, unless the host sets it
/// ([`SqliteConfig::with_connection_deadline`]). A call not given the
/// connection by then answers [`SqliteError::Deadline`] (ADR-0019 D79).
pub const DEFAULT_SQLITE_CONNECTION_DEADLINE: Duration = Duration::from_secs(5);

/// How long a grant or session store's `export` or `import` may take in
/// all, from its wait for the one connection to its commit, unless the
/// host sets it ([`SqliteConfig::with_export_deadline`]; ADR-0023 D102,
/// D105). It stands in place of the connection deadline for those two
/// calls alone: a read or a write of a whole store holds the connection
/// as long as the store is large, and every other call waits behind it.
/// Ten minutes, as generous as a migration's bound on Postgres; not
/// measured.
pub const DEFAULT_SQLITE_EXPORT_DEADLINE: Duration = Duration::from_secs(10 * 60);

/// The statement every transaction of the store begins with. Named, not
/// SQLite's default: a plain `BEGIN` is deferred, and takes the write
/// lock only at its first write (ADR-0019 D80).
const BEGIN: &str = "BEGIN IMMEDIATE";

/// Where janiform's embedded store lives (#72; ADR-0019): a path to a
/// file, and how long a call waits for the store's one connection.
///
/// The path is a path, never a URI: one that begins `file:` is refused
/// ([`SqliteError::NotAPath`]). A relative path is made absolute against
/// the current directory when the store opens, so no name reaches SQLite
/// as anything but a file: `:memory:` is a file of that name.
#[derive(Debug, Clone)]
pub struct SqliteConfig {
    path: PathBuf,
    deadline: Duration,
    export_deadline: Duration,
}

/// The SQLite store failed, or could not be opened (#72). It carries the
/// operation and SQLite's extended result code, never a value of the call
/// or SQLite's message, which can echo values (invariant 54).
#[derive(Debug, thiserror::Error)]
pub enum SqliteError {
    /// A statement or the connection failed; `code` says what. After
    /// [`SqliteStore::close`] it is [`SqliteCode::Closed`]. Once the
    /// connection was lost it is [`SqliteCode::ConnectionLost`]: the store
    /// does not open another, and every later call answers this until the
    /// host opens the file again. An `export` or `import` past its own
    /// bound ([`SqliteConfig::with_export_deadline`]) answers
    /// [`SqliteCode::TimedOut`].
    #[error("sqlite store: {operation} failed: {code}")]
    Backend {
        /// The store operation, or `open`, `migrate` or `close`.
        operation: &'static str,
        /// SQLite's extended result code, or the kind of failure.
        code: SqliteCode,
    },
    /// Another process holds the file: a second janiform, a `sqlite3`
    /// shell, a backup tool. Refused at open, at once (ADR-0019 D81).
    #[error("sqlite store: another process holds the file; one janiform holds it at a time")]
    HeldElsewhere,
    /// The path begins `file:`, which SQLite would read as a URI whose
    /// query sets the open (invariant 56). Refused before the file is
    /// looked at.
    #[error("sqlite store: the path begins \"file:\", which SQLite reads as a URI, not a path")]
    NotAPath,
    /// The file, or the `-wal` beside it, may be read or written by its
    /// group or others. It holds the signing keys' private seeds, so it is
    /// its owner's alone: mode 0600 (ADR-0019 D82).
    #[error("sqlite store: the {file} may be read or written by its group or others; it must be mode 0600")]
    Mode {
        /// `database` or `-wal`.
        file: &'static str,
    },
    /// The file holds some of janiform's tables and records no version:
    /// it is neither new nor migrated, and the store refuses it
    /// (ADR-0021 D91).
    #[error("sqlite store: the file holds janiform tables but records no schema version")]
    NotMigrated,
    /// The file's floor is above [`SQLITE_SCHEMA_VERSION`]: a later
    /// janiform made a breaking change, and this one is too old to run on
    /// it. Refused by the store and by `migrate`, which leaves it as it is.
    #[error(
        "sqlite store: the file is at version {version} with floor {floor}; \
         this janiform is at version {}, too old for the floor",
        SQLITE_SCHEMA_VERSION
    )]
    BelowFloor {
        /// The version the file records.
        version: i32,
        /// The floor the file records.
        floor: i32,
    },
    /// The file is at a version older than [`SQLITE_SCHEMA_VERSION`]: it
    /// has not been migrated to this janiform yet, and a store never
    /// migrates at open.
    #[error(
        "sqlite store: the file is at version {version}; this janiform is at version {}, \
         so the file is not migrated yet; stop every instance and run \
         SqliteConfig::migrate()",
        SQLITE_SCHEMA_VERSION
    )]
    Behind {
        /// The version the file records.
        version: i32,
    },
    /// A call waited for the store's one connection past the deadline
    /// ([`SqliteConfig::with_connection_deadline`]) and was not run.
    #[error("sqlite store: {operation} was not given the connection within its deadline")]
    Deadline {
        /// The store operation.
        operation: &'static str,
    },
    /// The file could not be looked at or created: its directory does
    /// not exist (`NotFound`; the store creates a file only where its
    /// parent directory exists), the path is not UTF-8, which SQLite
    /// needs (`InvalidInput`), or the system refused.
    #[error("sqlite store: {operation} could not reach the file: {kind:?}")]
    File {
        /// `open` or `migrate`.
        operation: &'static str,
        /// What the system answered.
        kind: std::io::ErrorKind,
    },
}

/// Whether a store at [`SQLITE_SCHEMA_VERSION`] may run on a file that
/// records `version` and `floor`: floor ≤ the store's version ≤ the
/// file's (ADR-0021 D91).
fn admits(version: i32, floor: i32) -> Result<(), SqliteError> {
    admits_at(SQLITE_SCHEMA_VERSION, version, floor)
}

/// [`admits`] for a store at `code`, so a case can ask what a store of
/// another version would be told.
fn admits_at(code: i32, version: i32, floor: i32) -> Result<(), SqliteError> {
    if code < floor {
        return Err(SqliteError::BelowFloor { version, floor });
    }
    if code > version {
        return Err(SqliteError::Behind { version });
    }
    Ok(())
}

impl SqliteConfig {
    /// The store in the file at `path`, with the default deadlines.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            deadline: DEFAULT_SQLITE_CONNECTION_DEADLINE,
            export_deadline: DEFAULT_SQLITE_EXPORT_DEADLINE,
        }
    }

    /// Each call waits at most `deadline` for the store's one connection,
    /// in place of [`DEFAULT_SQLITE_CONNECTION_DEADLINE`]. The grant and
    /// session stores' `export` and `import` are bounded by
    /// [`SqliteConfig::with_export_deadline`] instead.
    pub fn with_connection_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Each `export` and `import` of the grant and session stores takes at
    /// most `deadline` in all, from its wait for the one connection to its
    /// commit, in place of [`DEFAULT_SQLITE_EXPORT_DEADLINE`] (ADR-0023
    /// D105). The connection deadline does not bound them: a whole store's
    /// read or write can outlast it. One past it answers
    /// [`SqliteError::Backend`] with [`SqliteCode::TimedOut`]; one cut off in
    /// its transaction is rolled back before the next call begins, as a
    /// dropped call is, so an import that timed out wrote nothing, unless
    /// its commit had already reached SQLite, which a second import's
    /// `NotEmpty` tells.
    pub fn with_export_deadline(mut self, deadline: Duration) -> Self {
        self.export_deadline = deadline;
        self
    }

    /// Opens the file, once for every store it holds: the stores the
    /// answer hands out share its one connection (ADR-0019 D79).
    ///
    /// A file that is not there is created, new at mode 0600, when its
    /// parent directory exists, and given the schema at
    /// [`SQLITE_SCHEMA_VERSION`]; the store logs one line at `info` naming
    /// the path and the version (ADR-0021 D91). So a mistyped path starts
    /// on a fresh, empty store. An existing file is opened when floor ≤
    /// this version ≤ its version.
    ///
    /// The open takes SQLite's exclusive lock before it returns, and the
    /// store holds it until [`SqliteStore::close`] or the last handle is
    /// dropped. A handle dropped without `close` lets the connection go
    /// on its own thread after the drop has returned, so a host that opens
    /// the file again in the same process awaits `close` first.
    ///
    /// # Errors
    ///
    /// [`SqliteError::NotAPath`], [`SqliteError::File`],
    /// [`SqliteError::Mode`], [`SqliteError::HeldElsewhere`],
    /// [`SqliteError::NotMigrated`], [`SqliteError::Behind`] (run
    /// [`SqliteConfig::migrate`]), [`SqliteError::BelowFloor`], or
    /// [`SqliteError::Backend`].
    pub async fn open(&self) -> Result<SqliteStore, SqliteError> {
        let path = file_path(&self.path, "open")?;
        let resolved = prepare(&path, "open", true)?;
        let mut conn = connect(&resolved, "open").await?;
        match first_read(&mut conn).await {
            Ok(made) => {
                if made {
                    tracing::info!(
                        target: "janiform::sqlite",
                        path = %path.display(),
                        version = SQLITE_SCHEMA_VERSION,
                        "created a new SQLite store",
                    );
                }
                Ok(SqliteStore {
                    db: Db::new(conn, self.deadline, self.export_deadline),
                })
            }
            Err(e) => {
                // Awaited, so the file is free when the error is answered.
                let _ = conn.close().await;
                Err(e)
            }
        }
    }

    /// Brings an existing file to [`SQLITE_SCHEMA_VERSION`]; the host calls
    /// it at deploy, with every instance stopped: under the file's lock
    /// nothing can migrate it beside a running janiform (ADR-0021 D91).
    /// Each version the file has not recorded runs in order, in a
    /// transaction of its own that also records the new version and
    /// floor. A file at this version or a later one is left as it is, so
    /// a second call changes nothing. It never drops or rewrites data,
    /// and it never creates the file: a file not there is created by
    /// [`SqliteConfig::open`].
    ///
    /// # Errors
    ///
    /// [`SqliteError::NotAPath`], [`SqliteError::File`] (`NotFound` for a
    /// file not there), [`SqliteError::Mode`],
    /// [`SqliteError::HeldElsewhere`] while a janiform holds it,
    /// [`SqliteError::NotMigrated`], [`SqliteError::BelowFloor`] for a
    /// file whose floor is above this version (it is left untouched), or
    /// [`SqliteError::Backend`].
    pub async fn migrate(&self) -> Result<(), SqliteError> {
        let path = file_path(&self.path, "migrate")?;
        let resolved = prepare(&path, "migrate", false)?;
        let mut conn = connect(&resolved, "migrate").await?;
        let migrated = run_migrate(&mut conn).await;
        let closed = conn.close().await;
        migrated?;
        closed.map_err(|e| backend("migrate", Fail::Sql(e)))
    }
}

/// `path` as SQLite will be given it: refused if it begins `file:`, which
/// SQLite reads as a URI (it matches those five bytes exactly, so `FILE:`
/// is a plain name); refused if it is not UTF-8, which SQLite needs; and
/// made absolute, so no other special name (`:memory:`, the empty name)
/// reaches SQLite.
fn file_path(path: &Path, operation: &'static str) -> Result<PathBuf, SqliteError> {
    if path.as_os_str().as_encoded_bytes().starts_with(b"file:") {
        return Err(SqliteError::NotAPath);
    }
    if path.to_str().is_none() {
        return Err(SqliteError::File {
            operation,
            kind: std::io::ErrorKind::InvalidInput,
        });
    }
    std::path::absolute(path).map_err(|e| SqliteError::File {
        operation,
        kind: e.kind(),
    })
}

/// The `-wal` beside the database at `path`.
fn wal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

/// Fails unless `meta`'s mode gives its group and others nothing.
fn owner_only(meta: &std::fs::Metadata, file: &'static str) -> Result<(), SqliteError> {
    use std::os::unix::fs::PermissionsExt as _;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(SqliteError::Mode { file });
    }
    Ok(())
}

/// Before SQLite sees the file: creates it, new at mode 0600, when it is
/// not there and `create` is set; checks an existing one, and a `-wal`
/// beside it, with `stat` on the path, never by opening it (ADR-0019 D81,
/// D82). Answers the path with every symlink resolved, the one SQLite is
/// to be given: SQLite resolves a link itself and keeps its `-wal` beside
/// the target, so the `-wal` checked is the one beside the target.
/// Resolving reads links and directories, never the file.
fn prepare(path: &Path, operation: &'static str, create: bool) -> Result<PathBuf, SqliteError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = |e: std::io::Error| SqliteError::File {
        operation,
        kind: e.kind(),
    };
    match std::fs::metadata(path) {
        Ok(meta) => owner_only(&meta, "database")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            // `create_new`: a file made by another between the `stat` and
            // here is not taken over. The descriptor is closed before
            // SQLite opens the file, while no lock is held on it.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(file)?;
        }
        Err(e) => return Err(file(e)),
    }
    let resolved = std::fs::canonicalize(path).map_err(file)?;
    if resolved.to_str().is_none() {
        return Err(SqliteError::File {
            operation,
            kind: std::io::ErrorKind::InvalidInput,
        });
    }
    match std::fs::metadata(wal_path(&resolved)) {
        Ok(meta) => owner_only(&meta, "-wal")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(file(e)),
    }
    Ok(resolved)
}

/// The connect options: the file, and every setting an answer relies on,
/// set by the store and taken from nobody (invariant 56). sqlx sends the
/// pragmas in the order of its own list, `locking_mode` before
/// `journal_mode`, so SQLite never creates a `-shm` (D82); its
/// `journal_mode` reads the file, so the exclusive lock is taken at
/// connect.
fn options(path: &Path) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .read_only(false)
        .immutable(false)
        .shared_cache(false)
        .locking_mode(SqliteLockingMode::Exclusive)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .pragma("secure_delete", "ON")
        // `secure_delete` zeroes the pages it rewrites, not the frames
        // already in the `-wal`: at the first write after a checkpoint,
        // SQLite truncates the `-wal` to that write's frames, so a
        // replaced ring or a deleted row is gone from it then (D82).
        .pragma("journal_size_limit", "0")
        // Refused at once, not after sqlx's default of five seconds.
        .busy_timeout(Duration::ZERO)
        // The store's statements are its own business, not the host's
        // log's.
        .disable_statement_logging()
}

// SQLite's primary result codes the store tells apart, as `primary_code`
// answers them.
/// Another connection holds the lock the call needs.
const SQLITE_BUSY: i64 = 5;
/// The operating system answered an I/O error.
const SQLITE_IOERR: i64 = 10;
/// The file is malformed.
const SQLITE_CORRUPT: i64 = 11;
/// The file is not a database.
const SQLITE_NOTADB: i64 = 26;

/// Whether `e` is SQLite refusing the file because another holds its lock
/// (`SQLITE_BUSY` and its extended codes).
fn busy(e: &sqlx::Error) -> bool {
    primary_code(e) == Some(SQLITE_BUSY)
}

/// The primary result code of a SQLite error: the low byte of the
/// extended code.
fn primary_code(e: &sqlx::Error) -> Option<i64> {
    match e {
        sqlx::Error::Database(e) => e
            .code()
            .and_then(|c| c.parse::<i64>().ok())
            .map(|c| c & 0xff),
        _ => None,
    }
}

/// A failure while opening the file named for the host:
/// [`SqliteError::HeldElsewhere`] when another holds it.
fn open_error(operation: &'static str, fail: Fail) -> SqliteError {
    match &fail {
        Fail::Sql(e) if busy(e) => SqliteError::HeldElsewhere,
        _ => backend(operation, fail),
    }
}

async fn connect(path: &Path, operation: &'static str) -> Result<SqliteConnection, SqliteError> {
    options(path)
        .connect()
        .await
        .map_err(|e| open_error(operation, Fail::Sql(e)))
}

/// Sends `sql`, a statement janiform wrote with no value in it.
async fn raw(conn: &mut SqliteConnection, sql: &'static str) -> Result<(), Fail> {
    sqlx::raw_sql(sql).execute(&mut *conn).await?;
    Ok(())
}

/// Commits the transaction `answered` was made in, or rolls it back if it
/// failed; a failed commit is rolled back too.
async fn finish<T>(
    conn: &mut SqliteConnection,
    answered: Result<T, SqliteError>,
    operation: &'static str,
) -> Result<T, SqliteError> {
    match answered {
        Ok(value) => match raw(conn, "COMMIT").await {
            Ok(()) => Ok(value),
            Err(fail) => {
                let _ = raw(conn, "ROLLBACK").await;
                Err(open_error(operation, fail))
            }
        },
        Err(e) => {
            let _ = raw(conn, "ROLLBACK").await;
            Err(e)
        }
    }
}

/// Whether any of janiform's tables is in the file.
async fn any_janiform_table(conn: &mut SqliteConnection) -> Result<bool, Fail> {
    for table in schema::TABLES {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = $1")
                .bind(*table)
                .fetch_optional(&mut *conn)
                .await?;
        if found.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The version and floor the file records, or `None` when it has no
/// version table.
async fn recorded(conn: &mut SqliteConnection) -> Result<Option<(i32, i32)>, Fail> {
    let table: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_version'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    if table.is_none() {
        return Ok(None);
    }
    let found: Option<(i32, i32)> =
        sqlx::query_as("SELECT version, floor FROM schema_version WHERE id = 1")
            .fetch_optional(&mut *conn)
            .await?;
    Ok(Some(found.unwrap_or((0, 0))))
}

/// Runs `version`'s statements, then its Rust step if it has one, and
/// records it, with `floor`, all on the caller's transaction.
async fn apply(
    conn: &mut SqliteConnection,
    version: &schema::SchemaVersion,
    floor: i32,
) -> Result<(), Fail> {
    for statement in version.statements {
        raw(conn, statement).await?;
    }
    match version.backfill {
        None => {}
        Some(schema::Backfill::SessionPersons) => backfill_session_persons(conn).await?,
    }
    sqlx::query(
        "INSERT INTO schema_version (id, version, floor) VALUES (1, $1, $2) \
         ON CONFLICT (id) DO UPDATE SET version = excluded.version, floor = excluded.floor",
    )
    .bind(version.version)
    .bind(floor)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Version 3's step: gives every session with no person digest the
/// digest of its issuer's and subject's bytes as stored
/// (`sql_encode::person_key`), the bytes Postgres's version 3 hashes in
/// SQL. It reads the rows before it writes any, and runs in the
/// migration's transaction, so a failure leaves the file at version 2.
async fn backfill_session_persons(conn: &mut SqliteConnection) -> Result<(), Fail> {
    let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT digest, issuer, subject FROM sessions WHERE person_h IS NULL")
            .fetch_all(&mut *conn)
            .await?;
    for (digest, issuer, subject) in rows {
        sqlx::query("UPDATE sessions SET person_h = $1 WHERE digest = $2")
            .bind(crate::sql_encode::person_key(&issuer, &subject))
            .bind(digest)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// The open's own read, in a `BEGIN IMMEDIATE` transaction, before the
/// open returns: it takes the file's lock, so a second janiform fails at
/// its open (ADR-0019 D81). A file with no janiform table is given the
/// schema at [`SQLITE_SCHEMA_VERSION`] (ADR-0021 D91), and the answer is
/// `true`; one that records a version is checked against it.
async fn first_read(conn: &mut SqliteConnection) -> Result<bool, SqliteError> {
    raw(conn, BEGIN).await.map_err(|f| open_error("open", f))?;
    let answered = async {
        let fail = |f| open_error("open", f);
        match recorded(conn).await.map_err(fail)? {
            Some((version, floor)) => admits(version, floor).map(|()| false),
            None if any_janiform_table(conn).await.map_err(fail)? => Err(SqliteError::NotMigrated),
            None => {
                raw(conn, schema::VERSION_TABLE).await.map_err(fail)?;
                let mut floor = 0;
                for version in schema::VERSIONS {
                    floor = floor.max(version.floor);
                    apply(conn, version, floor).await.map_err(fail)?;
                }
                Ok(true)
            }
        }
    }
    .await;
    finish(conn, answered, "open").await
}

/// Runs every version the file has not recorded, each in a transaction of
/// its own, as [`SqliteConfig::migrate`] says.
async fn run_migrate(conn: &mut SqliteConnection) -> Result<(), SqliteError> {
    loop {
        raw(conn, BEGIN)
            .await
            .map_err(|f| open_error("migrate", f))?;
        let answered = async {
            let fail = |f| open_error("migrate", f);
            let (version, floor) = match recorded(conn).await.map_err(fail)? {
                Some(found) => found,
                None if any_janiform_table(conn).await.map_err(fail)? => {
                    return Err(SqliteError::NotMigrated)
                }
                None => {
                    raw(conn, schema::VERSION_TABLE).await.map_err(fail)?;
                    (0, 0)
                }
            };
            if SQLITE_SCHEMA_VERSION < floor {
                return Err(SqliteError::BelowFloor { version, floor });
            }
            let Some(next) = schema::VERSIONS.iter().find(|v| v.version > version) else {
                return Ok(false);
            };
            apply(conn, next, floor.max(next.floor))
                .await
                .map_err(fail)?;
            Ok(true)
        }
        .await;
        if !finish(conn, answered, "migrate").await? {
            return Ok(());
        }
    }
}

/// A file opened by [`SqliteConfig::open`]: the one connection, and the
/// stores the file holds, each a handle onto it (ADR-0019 D79). Clones
/// share the connection.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    db: Db,
}

impl SqliteStore {
    /// The grant store in this file, on its one connection. Its admission
    /// caps are the memory store's defaults until set
    /// ([`SqliteGrantStore::with_caps`] and the others).
    pub fn grant_store(&self) -> SqliteGrantStore {
        SqliteGrantStore::new(self.db.clone())
    }

    /// The key store in this file, on its one connection. The ring it
    /// holds carries the private seeds, unencrypted: they are in the file,
    /// and in every copy of it (ADR-0012).
    pub fn signing_key_store(&self) -> SqliteSigningKeyStore {
        SqliteSigningKeyStore::new(self.db.clone())
    }

    /// The session store in this file, on its one connection. It keeps
    /// each session under the digest of its id, never the id (ADR-0021
    /// D92).
    pub fn session_store(&self) -> SqliteSessionStore {
        SqliteSessionStore::new(self.db.clone())
    }

    /// The policy store in this file, on its one connection, with no
    /// probes ([`SqlitePolicyStore::with_probes`]). It answers
    /// [`crate::PolicyStoreError::Empty`] until a set is put in force.
    pub fn policy_store(&self) -> SqlitePolicyStore {
        SqlitePolicyStore::new(self.db.clone())
    }

    /// The pending store in this file, on its one connection (ADR-0024):
    /// pending logins and pending authorizations, each under the kind and
    /// digest of its key, never the bearer value. It reads the machine's
    /// clock for every row's lifetime, and its caps are
    /// [`crate::MAX_PENDING_LOGINS`] and
    /// [`crate::MAX_PENDING_AUTHORIZATIONS`] until set
    /// ([`SqlitePendingStore::with_caps`]).
    pub fn pending_store(&self) -> SqlitePendingStore {
        SqlitePendingStore::new(self.db.clone())
    }

    /// The workspace store in this file, on its one connection (ADR-0030):
    /// workspaces, their members and who may join them. It reads the
    /// machine's clock. With the feature `workspaces`.
    #[cfg(feature = "workspaces")]
    pub fn workspace_store(&self) -> SqliteWorkspaceStore {
        SqliteWorkspaceStore::new(self.db.clone())
    }

    /// Closes the connection, once every call queued before has run, and
    /// waits until SQLite has let the file go: when it answers, the file
    /// can be opened again, in this process or another (ADR-0019 D79).
    /// Every later call of a store from this file answers
    /// [`SqliteError::Backend`] with [`SqliteCode::Closed`]. A second `close`
    /// does nothing, and neither does one after the connection was lost:
    /// later calls still answer [`SqliteCode::ConnectionLost`].
    ///
    /// # Errors
    ///
    /// [`SqliteError::Backend`] when the driver's close fails.
    pub async fn close(&self) -> Result<(), SqliteError> {
        let mut state = self.db.state.lock().await;
        let Some(conn) = state.conn.take() else {
            return Ok(());
        };
        state.gone = Some(Gone::Closed);
        state.open = false;
        conn.close()
            .await
            .map_err(|e| backend("close", Fail::Sql(e)))
    }
}

/// What a store's call failed on, before it is named for the host.
#[derive(Debug)]
pub(crate) enum Fail {
    /// sqlx reported an error.
    Sql(sqlx::Error),
    /// A stored value could not be read back as what it should be.
    Decode(&'static str),
    /// A value to be written is past what its column holds.
    OutOfRange(&'static str),
    /// The connection is gone.
    Gone(Gone),
}

/// Why the store's one connection is gone (ADR-0019 D79).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Gone {
    /// The host closed the store.
    Closed,
    /// The connection was lost.
    Lost,
}

impl From<sqlx::Error> for Fail {
    fn from(e: sqlx::Error) -> Self {
        Fail::Sql(e)
    }
}

impl From<crate::sql_encode::Undecodable> for Fail {
    fn from(e: crate::sql_encode::Undecodable) -> Self {
        Fail::Decode(e.0)
    }
}

impl From<crate::sql_encode::OutOfRange> for Fail {
    fn from(e: crate::sql_encode::OutOfRange) -> Self {
        Fail::OutOfRange(e.0)
    }
}

impl Fail {
    /// Whether the connection is lost after this failure (ADR-0019 D79):
    /// the driver's worker thread has ended, or SQLite answered an I/O or
    /// corruption code (`SQLITE_IOERR`, `SQLITE_CORRUPT`, `SQLITE_NOTADB`).
    fn loses_connection(&self) -> bool {
        match self {
            Fail::Sql(sqlx::Error::WorkerCrashed) => true,
            Fail::Sql(e) => matches!(
                primary_code(e),
                Some(SQLITE_IOERR | SQLITE_CORRUPT | SQLITE_NOTADB)
            ),
            _ => false,
        }
    }
}

/// What failed under a [`SqliteError::Backend`]: SQLite's extended result
/// code, or the kind of a failure on janiform's side of it. Never a value
/// of the call or SQLite's message (invariant 54). Shown as `sqlite code
/// 13`, `io NotFound`, `connection lost`, `decode an instant`, `out of
/// range: a lifetime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqliteCode {
    /// SQLite answered this extended result code: 13 is `SQLITE_FULL`, and
    /// 2067 is `SQLITE_CONSTRAINT_UNIQUE`. The low byte is the primary
    /// code.
    Extended(i32),
    /// The driver reported a database error with no result code.
    Database,
    /// The driver's I/O failed. An I/O failure SQLite reports is
    /// [`SqliteCode::Extended`] (`SQLITE_IOERR`, 10, and its extended
    /// codes).
    Io(std::io::ErrorKind),
    /// The driver broke its own protocol.
    Protocol,
    /// The connection could not be configured.
    Configuration,
    /// The driver's worker thread ended.
    WorkerCrashed,
    /// A row the statement must return was not there.
    RowNotFound,
    /// The driver could not decode a column.
    Decode,
    /// A value the store holds could not be read as what it names (`an
    /// instant`, `a grant's state`).
    Undecodable(&'static str),
    /// A value to be written is past what the store can hold (`a lifetime`,
    /// `a count`): one the call gave, or one worked out for the write, such
    /// as the number after a stored one. The call wrote nothing, and no
    /// stored row is at fault.
    OutOfRange(&'static str),
    /// A value to be written could not be encoded.
    Encode,
    /// A transaction could not begin.
    BeginFailed,
    /// The host closed the store ([`SqliteStore::close`]).
    Closed,
    /// An earlier failure lost the store's one connection. Every later
    /// call answers this until the host opens the file again.
    ConnectionLost,
    /// An `export` or `import` ran past its bound
    /// ([`SqliteConfig::with_export_deadline`]).
    TimedOut,
    /// A failure of the driver of no kind above.
    Other,
}

impl std::fmt::Display for SqliteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SqliteCode::Extended(code) => write!(f, "sqlite code {code}"),
            SqliteCode::Database => f.write_str("database"),
            SqliteCode::Io(kind) => write!(f, "io {kind:?}"),
            SqliteCode::Protocol => f.write_str("protocol"),
            SqliteCode::Configuration => f.write_str("configuration"),
            SqliteCode::WorkerCrashed => f.write_str("worker crashed"),
            SqliteCode::RowNotFound => f.write_str("row not found"),
            SqliteCode::Decode => f.write_str("decode"),
            SqliteCode::Undecodable(what) => write!(f, "decode {what}"),
            SqliteCode::OutOfRange(what) => write!(f, "out of range: {what}"),
            SqliteCode::Encode => f.write_str("encode"),
            SqliteCode::BeginFailed => f.write_str("begin failed"),
            SqliteCode::Closed => f.write_str("closed"),
            SqliteCode::ConnectionLost => f.write_str("connection lost"),
            SqliteCode::TimedOut => f.write_str("timed out"),
            SqliteCode::Other => f.write_str("other"),
        }
    }
}

/// `fail` named for the host: the operation and a code, nothing more
/// (invariant 54).
fn backend(operation: &'static str, fail: Fail) -> SqliteError {
    let code = match fail {
        Fail::Decode(what) => SqliteCode::Undecodable(what),
        Fail::OutOfRange(what) => SqliteCode::OutOfRange(what),
        Fail::Gone(Gone::Closed) => SqliteCode::Closed,
        Fail::Gone(Gone::Lost) => SqliteCode::ConnectionLost,
        Fail::Sql(e) => match e {
            // The driver writes SQLite's `int` as text, so it always parses.
            sqlx::Error::Database(e) => match e.code().and_then(|c| c.parse().ok()) {
                Some(code) => SqliteCode::Extended(code),
                None => SqliteCode::Database,
            },
            sqlx::Error::Io(e) => SqliteCode::Io(e.kind()),
            sqlx::Error::Protocol(_) => SqliteCode::Protocol,
            sqlx::Error::Configuration(_) => SqliteCode::Configuration,
            sqlx::Error::WorkerCrashed => SqliteCode::WorkerCrashed,
            sqlx::Error::RowNotFound => SqliteCode::RowNotFound,
            sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => SqliteCode::Decode,
            sqlx::Error::Encode(_) => SqliteCode::Encode,
            sqlx::Error::BeginFailed => SqliteCode::BeginFailed,
            _ => SqliteCode::Other,
        },
    };
    SqliteError::Backend { operation, code }
}

/// Whether `e` is SQLite's answer to a `ROLLBACK` with no transaction
/// open: the transaction it would end had ended already.
fn no_transaction(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Database(e) => {
            e.code().as_deref() == Some("1") && e.message().contains("no transaction is active")
        }
        _ => false,
    }
}

/// The store's one connection and what is known of it (ADR-0019 D79).
#[derive(Debug)]
pub(crate) struct State {
    /// The connection, until it is closed or lost.
    conn: Option<SqliteConnection>,
    /// Whether a transaction may be open on it: set before `BEGIN`, and
    /// cleared once its `COMMIT` or `ROLLBACK` has answered. A call whose
    /// future was dropped leaves it set, and the next call rolls back
    /// first.
    open: bool,
    /// Why `conn` is gone.
    gone: Option<Gone>,
}

/// The one connection of a file, shared by every store it holds, the
/// deadline a call waits for it, and the bound on a whole store's export
/// or import. No pool (ADR-0019 D79).
#[derive(Debug, Clone)]
pub(crate) struct Db {
    state: Arc<Mutex<State>>,
    deadline: Duration,
    export_deadline: Duration,
}

/// One call's transaction, handed to its body and back: the connection,
/// held for the call, on which [`Db::transact`] has sent `BEGIN
/// IMMEDIATE`. It derefs to the connection. Dropped mid-call (a caller
/// that stopped waiting), it gives the connection back with the
/// transaction marked open, and the next call rolls it back before its
/// own `BEGIN`.
pub(crate) struct Tx {
    guard: OwnedMutexGuard<State>,
}

impl std::ops::Deref for Tx {
    type Target = SqliteConnection;

    fn deref(&self) -> &SqliteConnection {
        self.guard
            .conn
            .as_ref()
            .expect("a Tx is made only while the connection is held")
    }
}

impl std::ops::DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut SqliteConnection {
        self.guard
            .conn
            .as_mut()
            .expect("a Tx is made only while the connection is held")
    }
}

impl Tx {
    /// Refuses `operation` when the connection is gone, with the reason
    /// kept for it.
    fn held(&self, operation: &'static str) -> Result<(), SqliteError> {
        if self.guard.conn.is_some() {
            return Ok(());
        }
        let why = self.guard.gone.unwrap_or(Gone::Closed);
        Err(backend(operation, Fail::Gone(why)))
    }

    /// `fail` named for the host, and the connection given up first when
    /// `fail` loses it: the store does not open another (ADR-0019 D79).
    fn fail(&mut self, operation: &'static str, fail: Fail) -> SqliteError {
        if fail.loses_connection() {
            self.lose();
        }
        backend(operation, fail)
    }

    /// Gives the connection up: every later call answers `connection
    /// lost`, and the host opens the file again.
    fn lose(&mut self) {
        self.guard.conn = None;
        self.guard.open = false;
        self.guard.gone = Some(Gone::Lost);
    }

    /// Rolls the open transaction back. One that SQLite had already ended
    /// (`SQLITE_FULL` and some others end it themselves) is ended; a
    /// rollback that fails otherwise leaves the connection in a state no
    /// call can rely on, and it is given up.
    async fn rollback(&mut self) {
        match raw(self, "ROLLBACK").await {
            Ok(()) => self.guard.open = false,
            Err(Fail::Sql(e)) if no_transaction(&e) => self.guard.open = false,
            Err(_) => self.lose(),
        }
    }
}

impl Db {
    fn new(conn: SqliteConnection, deadline: Duration, export_deadline: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                conn: Some(conn),
                open: false,
                gone: None,
            })),
            deadline,
            export_deadline,
        }
    }

    /// Runs `body` in a `BEGIN IMMEDIATE` transaction of its own on the
    /// one connection, commits it, and answers what it answered. The wait
    /// for the connection is bounded by the deadline
    /// ([`SqliteError::Deadline`]); a transaction a dropped call left open
    /// is rolled back first; a body that fails, or a commit that fails, is
    /// rolled back and answers [`SqliteError::Backend`] for `operation`,
    /// never a commit after an error (ADR-0019 D79, D80).
    pub(crate) async fn transact<T, F, Fut>(
        &self,
        operation: &'static str,
        body: F,
    ) -> Result<T, SqliteError>
    where
        F: FnOnce(Tx) -> Fut,
        Fut: Future<Output = (Tx, Result<T, Fail>)>,
    {
        self.run(operation, self.deadline, body).await
    }

    /// [`Db::transact`] for a whole store's `export` or `import`
    /// (ADR-0023 D102, D105): the call, from its wait for the connection
    /// to its commit, is bounded by the export deadline
    /// ([`SqliteConfig::with_export_deadline`]) in place of the connection
    /// deadline, and one past it answers `timed out`. Its future is then
    /// dropped, mid-transaction or not, and the next call rolls back what
    /// it left open, as for any dropped call.
    pub(crate) async fn transact_whole<T, F, Fut>(
        &self,
        operation: &'static str,
        body: F,
    ) -> Result<T, SqliteError>
    where
        F: FnOnce(Tx) -> Fut,
        Fut: Future<Output = (Tx, Result<T, Fail>)>,
    {
        // The wait for the connection is under the one bound too, so a
        // call past it answers `timed out` wherever it was.
        tokio::time::timeout(
            self.export_deadline,
            self.run(operation, Duration::MAX, body),
        )
        .await
        .unwrap_or_else(|_| {
            Err(SqliteError::Backend {
                operation,
                code: SqliteCode::TimedOut,
            })
        })
    }

    /// Whether the file holds a workspace, deleted ones included: a deleted
    /// workspace keeps its row (ADR-0030). The table is there in every
    /// build, with the feature `workspaces` or without it.
    pub(crate) async fn holds_workspaces(&self) -> Result<bool, SqliteError> {
        self.transact("holds_workspaces", |mut tx| async move {
            let found = sqlx::query_scalar::<_, i64>("SELECT 1 FROM workspaces LIMIT 1")
                .fetch_optional(&mut *tx)
                .await;
            (tx, found.map(|row| row.is_some()).map_err(Fail::Sql))
        })
        .await
    }

    /// [`Db::transact`], its wait for the connection bounded by `wait`.
    async fn run<T, F, Fut>(
        &self,
        operation: &'static str,
        wait: Duration,
        body: F,
    ) -> Result<T, SqliteError>
    where
        F: FnOnce(Tx) -> Fut,
        Fut: Future<Output = (Tx, Result<T, Fail>)>,
    {
        let guard = tokio::time::timeout(wait, self.state.clone().lock_owned())
            .await
            .map_err(|_| SqliteError::Deadline { operation })?;
        let mut tx = Tx { guard };
        tx.held(operation)?;
        if tx.guard.open {
            tx.rollback().await;
            tx.held(operation)?;
        }
        // Set before it is sent: a call dropped while `BEGIN` is in flight
        // leaves it set, and the next call's `ROLLBACK` finds out.
        tx.guard.open = true;
        if let Err(fail) = raw(&mut tx, BEGIN).await {
            // A `BEGIN` SQLite refused opened nothing.
            tx.guard.open = false;
            return Err(tx.fail(operation, fail));
        }
        let (mut tx, answered) = body(tx).await;
        match answered {
            Ok(value) => match raw(&mut tx, "COMMIT").await {
                Ok(()) => {
                    tx.guard.open = false;
                    Ok(value)
                }
                Err(fail) => {
                    let e = tx.fail(operation, fail);
                    if tx.guard.conn.is_some() {
                        tx.rollback().await;
                    }
                    Err(e)
                }
            },
            Err(fail) => {
                // Rolled back before anything else: SQLite keeps some
                // failed transactions open with their earlier statements
                // applied, and the next call must not commit them.
                if tx.guard.conn.is_some() {
                    tx.rollback().await;
                }
                Err(tx.fail(operation, fail))
            }
        }
    }
}

/// Reads column `i` of `row`.
pub(crate) fn col<'r, T>(row: &'r sqlx::sqlite::SqliteRow, i: usize) -> Result<T, Fail>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(i).map_err(Fail::Sql)
}

#[cfg(test)]
mod tests;
