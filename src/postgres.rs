//! The Postgres stores (#25 increment 6; ADR-0012, as amended): grants,
//! signing keys, sessions and policies (ADR-0021 D90), pending logins
//! and authorizations (ADR-0024), and, with the feature `workspaces`,
//! workspaces (ADR-0030), behind the `postgres` feature, which is off by
//! default.
//!
//! The host gives a URL; janiform builds and owns the connection pool and
//! its TLS ([`PostgresConfig`]; the maintainer's O2). The schema is
//! janiform's own. A schema that holds no janiform table is given the
//! schema at [`POSTGRES_SCHEMA_VERSION`] by the first store that connects
//! to it, which logs one line naming it (ADR-0021 D91); after that the
//! host calls [`PostgresConfig::migrate`] at each upgrade, and a store
//! never migrates by itself. The schema records its version and its floor,
//! and a store runs on it when floor ≤ the store's version ≤ the schema's
//! (O4; ADR-0021 D91). The stores answer only from the poll: a change
//! notice (`LISTEN/NOTIFY`) is a later change (O3), and invariant 47 is
//! unchanged.
//!
//! Each call of a store is one transaction, at the isolation level, with
//! the timeouts and the `search_path` it sets for itself (invariant 56),
//! retried a bounded number of times on a serialization failure or a
//! deadlock, and answered as an error otherwise, never as an answer of the
//! contract (53). An error names the operation and the SQLSTATE, never a
//! value of the call or the server's text (54).
//!
//! Locks: a call that takes both advisory transaction locks (keyed by a
//! digest of the schema and the id) takes the client's before the
//! principal's; the rows its decision reads are locked after them; and
//! every writer of the revocation list takes the list's counter row
//! last. The counter row is what keeps a poll's cursor from passing an
//! entry it did not return (invariant 51): every writer of the list takes
//! its numbers from it, and holds its lock until commit, so numbers
//! commit in order.
//!
//! That order is not total. Forgetting dead rows locks them first:
//! `take_code` deletes dead codes (skipping a row another call holds) and
//! dead grants before its advisory locks; `revoke_grant`, `revoke_token`
//! and a reused refresh token delete dead list entries with no advisory
//! lock, and `revoke_subject` and `revoke_client` just after theirs.
//! `revoke_grant` and `rotate_refresh` lock a grant's row with no
//! advisory lock, and `charge_issuance` locks only the issuance row. So
//! two calls can deadlock: `take_code`, holding a dead grant's row while
//! it waits on the principal's lock, against `revoke_subject`, holding
//! that lock while it waits on the row. Postgres ends one with 40P01, and
//! that call is run again, as every deadlock's victim is.
//!
//! The session and policy stores (ADR-0021 D90) take no advisory lock and
//! share no row with the grant store: a session call touches its own row
//! alone, and a policy replacement locks the one policies row and nothing
//! else, so neither joins a cycle above. Nor does the pending store: its
//! calls touch `pending` and `pending_kinds` alone, which no other store
//! takes. Among its own calls the order is not total either. Every call
//! deletes the dead rows of both kinds. `put` locks its kind's row of
//! `pending_kinds` first and deletes the dead after; `bind`, `mark_stale`,
//! `unmark_stale` and `remove` lock their kind's row `FOR SHARE`, delete
//! the dead, and then lock their own row; `take` locks its kind's row
//! `FOR SHARE`, deletes its own row, and deletes the dead last. The shared
//! kind locks never wait on each other. So a `take`,
//! holding its row while its delete of the dead waits on a dead row, can
//! deadlock against a `bind`, holding that dead row while it waits on the
//! take's row. A `take` of one kind can deadlock the same way against a
//! `put` of the other kind, whose kind lock it does not share: the put's
//! delete of the dead can wait on the take's own row, if that row has
//! expired, while the take's delete of the dead waits on a dead row the
//! put's delete already holds. `bind`, `mark_stale`, `unmark_stale` and
//! `remove` hold their kind's share lock over their own delete of the dead,
//! so each can meet a `put` of the other kind the same way: each delete of
//! the dead holding a dead row the other waits on. Postgres ends one with
//! 40P01 and that call is run again, as above.
//!
//! The workspace store (ADR-0030) shares no row with the others. A change to
//! a workspace first takes an advisory lock on it, keyed as those above are
//! but with a prefix of its own. A read of one workspace that leaves out what
//! has ended takes the same lock shared. A new offer to someone and their accept
//! of one first take a lock on that person, whose key is two `integer`s and so
//! is never one of the others'. A read of the offers to them takes that one
//! shared, and no workspace's. A move of a generation locks the row of that
//! person or of everyone. So two changes to one of them run one after the other.
//! If the key of a workspace were also that of a client or a principal, a call
//! of one store would wait for one of the other, and no more. After those locks a
//! call waits only for the row of an invitation, an offer or a receipt, or for
//! another insert of one id, digest or name. Its sweep of what has run out
//! comes last. It clears one workspace, whose lock it takes shared if that is
//! free and not at all if it isn't, and it skips the rows it would wait for. So
//! no call waits for anything while it holds rows it has swept.
//! `src/postgres/workspaces.rs` says in which order a call waits for these locks,
//! what the exceptions are, and why no deadlock follows from them.
//!
//! A call of that store that refuses, or answers that there was nothing to
//! change, rolls back. The other stores commit such a call.

use std::time::Duration;

use sha2::Digest as _;
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{AssertSqlSafe, ConnectOptions as _, Connection as _, PgConnection, PgPool, Row as _};

mod grants;
mod keys;
mod pending;
mod policies;
mod schema;
mod sessions;
#[cfg(feature = "workspaces")]
mod workspaces;

pub use grants::PostgresGrantStore;
pub use keys::PostgresSigningKeyStore;
pub use pending::PostgresPendingStore;
pub use policies::PostgresPolicyStore;
pub use sessions::PostgresSessionStore;
#[cfg(feature = "workspaces")]
pub use workspaces::PostgresWorkspaceStore;

/// The version of the schema this janiform's Postgres stores read and
/// write. A store that creates an empty schema, and
/// [`PostgresConfig::migrate`], record in the schema's `schema_version`
/// table its version and its floor, the oldest janiform version that can
/// run on it. A store runs on a schema when floor ≤ this
/// version ≤ the schema's version: a newer schema an older janiform can
/// still use is accepted, so the application can be rolled back. An
/// ordinary version only adds and keeps the floor; a breaking version
/// raises it (ADR-0021 D91). Version 2 adds the session and policy
/// stores, keeping version 1's floor, and version 3 a person digest on
/// every session for the lookup by person, raising the floor to 3, since
/// an older janiform could not keep the digest: no older janiform runs on
/// a schema at version 3. Version 4 adds the pending store (ADR-0024) and
/// keeps the floor at 3. Version 5 gives each pending authorization its
/// creation time (D18b) and raises the floor to 5, as version 3 did: an
/// older janiform could put a pending authorization with none, so no older
/// janiform runs on a schema at version 5. Version 6 adds an index on a
/// session's expiry (janiform#123), version 7 the order of the issuance
/// limit's give-ways (janiform#191), and version 8 the workspace store's
/// tables (ADR-0030), with the feature `workspaces` or without it; all three
/// keep the floor at 5.
pub const POSTGRES_SCHEMA_VERSION: i32 = 8;

/// The schema janiform's tables live in unless the host names another
/// ([`PostgresConfig::with_schema`]).
pub const DEFAULT_POSTGRES_SCHEMA: &str = "janiform";

/// The most connections each store's pool opens unless the host sets it
/// ([`PostgresConfig::with_max_connections`]).
pub const DEFAULT_POSTGRES_MAX_CONNECTIONS: u32 = 5;

/// How long one statement of a store's call may run before Postgres
/// cancels it, unless the host sets it
/// ([`PostgresConfig::with_statement_timeout`]). The call then fails: the
/// trait says a store bounds its own calls (ADR-0012).
pub const DEFAULT_POSTGRES_STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a store's call waits for a row or advisory lock before
/// Postgres refuses it, unless the host sets it
/// ([`PostgresConfig::with_lock_timeout`]).
pub const DEFAULT_POSTGRES_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a store's call waits for a connection from its pool, unless
/// the host sets it ([`PostgresConfig::with_acquire_timeout`]).
pub const DEFAULT_POSTGRES_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one attempt of a store's call may take, from waiting for its
/// connection to its commit or rollback, unless the host sets it
/// ([`PostgresConfig::with_call_timeout`]). Janiform sets no timeout on a
/// store's call, and the `GrantStore` trait leaves the bound to a store
/// that can stall (ADR-0012); the statement and lock timeouts are the
/// server's, and do not end a call whose connection stops answering.
pub const DEFAULT_POSTGRES_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a grant or session store's `export` or `import` may take, its
/// one transaction and each of its statements, unless the host sets it
/// ([`PostgresConfig::with_export_timeout`]; ADR-0023 D102, D105). It
/// stands in place of the statement and call timeouts for those two calls
/// alone, since a read or a write of a whole store can run past either.
/// Ten minutes, as generous as `migrate`'s bound; not measured.
pub const DEFAULT_POSTGRES_EXPORT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How long each of `migrate`'s transactions may be open, or idle
/// between statements, once it holds the migrate lock, before the server
/// ends it ([`PostgresConfig::migrate`]): generous for a real migration,
/// and a bound on how long a `migrate` whose client has gone keeps the
/// next one waiting. Not the call timeout: `migrate` runs on a connection
/// of its own, outside [`Db::transact`], and no call timeout applies to
/// it.
const MIGRATE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How many times a call runs its transaction when Postgres answers a
/// serialization failure (`40001`) or a deadlock (`40P01`), before it
/// answers the error.
const ATTEMPTS: usize = 3;

/// How janiform reaches a Postgres database for its stores (#25 increment
/// 6): a connection URL, and the schema its tables live in.
///
/// The URL is libpq's form, `postgres://user:password@host:port/database`
/// with query parameters such as `sslmode`. Janiform builds the pool and
/// the TLS from it, with sqlx: the one place janiform reads the
/// environment or a file, and only with this feature (the multi-instance
/// runbook).
///
/// sqlx starts every URL from the `PG*` environment variables (`PGHOST`,
/// `PGHOSTADDR`, `PGPORT`, `PGUSER`, `PGDATABASE`, `PGPASSWORD`,
/// `PGSSLMODE`, `PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`, `PGAPPNAME`,
/// `PGOPTIONS`), whatever the URL names, and then sets each field the URL
/// names in place of its variable, with two differences: the URL's
/// `options` are added after `PGOPTIONS`, not put in its place, and a
/// variable whose field the URL leaves out stays, so `PGSSLCERT` and
/// `PGSSLKEY` give a client certificate the URL never named. With no
/// password from the URL or `PGPASSWORD`, sqlx reads it from
/// `PGPASSFILE` or `~/.pgpass`. So no URL keeps the environment out; a
/// URL with a password reads no password file.
///
/// TLS: a URL that names no `sslmode` is connected with `verify-full`,
/// whatever `PGSSLMODE` says: the server's certificate is checked against
/// the platform's roots, and any root the URL's `sslrootcert` or
/// `PGSSLROOTCERT` names, and against the host name. A Unix socket gets
/// `PGSSLMODE`'s mode, or `prefer`, whether the URL names its directory,
/// `PGHOST` does, or neither names a host and sqlx finds one where
/// Postgres puts it by default. A URL that names `sslmode` gets what
/// it names, `disable` included, except that effective `verify-ca` needs
/// a rustls provider already installed by the host. Without one,
/// [`PostgresError::VerifyCaProviderMissing`] is returned before any
/// connection, on TCP or Unix sockets. Select `verify-full`, or explicitly
/// configure the host's provider for intentional chain-only verification.
///
/// A query parameter sqlx does not read (libpq's `sslpassword`, say) is
/// refused, [`PostgresError::UrlParameter`]: sqlx would log its value. The
/// error gives its position in the query and repeats none of the URL.
///
/// Each attempt of a store's call, from waiting for its connection to its
/// commit or rollback, is bounded by the call timeout
/// ([`DEFAULT_POSTGRES_CALL_TIMEOUT`], [`PostgresConfig::with_call_timeout`]).
/// The `GrantStore` trait puts the bound on a store that can stall, and a
/// connection whose server stops answering is one: the server's statement
/// and lock timeouts do not end that wait (ADR-0012). An attempt past the
/// bound is [`PostgresError::Backend`] with [`PostgresCode::TimedOut`], never an
/// answer of the contract and never run again, since its commit may have
/// reached the server; its connection is closed, not returned to the
/// pool. The server bounds the transaction too: each call sets its
/// `idle_in_transaction_session_timeout` and `transaction_timeout` to the
/// call timeout, so the server ends a session whose client has gone,
/// and releases its locks, at most that long after, rather than when TCP
/// notices. `transaction_timeout` needs Postgres 17 or later.
///
/// `Debug` shows the schema and the settings, never the URL, which can
/// carry a password.
#[derive(Clone)]
pub struct PostgresConfig {
    url: String,
    schema: String,
    max_connections: u32,
    statement_timeout: Duration,
    lock_timeout: Duration,
    acquire_timeout: Duration,
    call_timeout: Duration,
    export_timeout: Duration,
    /// [`MIGRATE_TIMEOUT`]; shortened only by tests.
    migrate_timeout: Duration,
}

impl std::fmt::Debug for PostgresConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresConfig")
            .field("url", &"<redacted>")
            .field("schema", &self.schema)
            .field("max_connections", &self.max_connections)
            .field("statement_timeout", &self.statement_timeout)
            .field("lock_timeout", &self.lock_timeout)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("call_timeout", &self.call_timeout)
            .field("export_timeout", &self.export_timeout)
            .field("migrate_timeout", &self.migrate_timeout)
            .finish()
    }
}

/// A Postgres store failed, or could not be opened (#25 increment 6). It
/// carries the operation and the backend's code, never a value of the
/// call, the URL, or the server's message, which can echo values
/// (invariant 54).
#[derive(Debug, thiserror::Error)]
pub enum PostgresError {
    /// A statement, the connection or the pool failed. `code` is the
    /// SQLSTATE for an error the server reported (`SQLSTATE 40001`), or
    /// the kind of a client-side failure (`io ConnectionRefused`, `tls`,
    /// `pool timed out`, `decode an instant`, `out of range: a lifetime`).
    #[error("postgres store: {operation} failed: {code}")]
    Backend {
        /// The store operation, or `connect` or `migrate`.
        operation: &'static str,
        /// The SQLSTATE, or the kind of failure.
        code: PostgresCode,
    },
    /// The URL is not a Postgres connection URL sqlx can read.
    #[error("postgres store: the connection URL could not be read")]
    Url,
    /// The effective `verify-ca` mode needs a rustls provider already
    /// installed by the host. SQLx uses that provider for its chain-only
    /// verifier; Janiform refuses before connecting rather than letting
    /// SQLx install a provider or panic on ambiguous provider features.
    /// Select `verify-full`, or explicitly install the host's provider
    /// before constructing stores. This guard also covers Unix sockets.
    #[error("postgres store: verify-ca requires the host to install its rustls provider; use verify-full or configure the host provider explicitly")]
    VerifyCaProviderMissing,
    /// The URL's query names a parameter sqlx does not read, libpq's
    /// `sslpassword` for one. sqlx would log it, with its value, at
    /// `warn`, so it is refused before sqlx reads the URL. It carries the
    /// parameter's position, never its name or its value: a `&` in a
    /// password that is not written `%26` ends the password there, and
    /// what follows it is then a parameter's name.
    #[error(
        "postgres store: parameter {position} of the connection URL's query is not one sqlx reads"
    )]
    UrlParameter {
        /// The parameter's position in the query, from 1. An empty one, as
        /// between the two of `&&`, is not counted.
        position: usize,
    },
    /// The schema name is not a plain identifier: 1 to 63 bytes of `a-z`,
    /// `0-9` and `_`, not starting with a digit or `pg_`.
    #[error("postgres store: the schema name is not a plain lowercase identifier")]
    SchemaName,
    /// The schema holds tables with janiform's table names and records no
    /// version: it is neither new nor migrated, and the stores and
    /// `migrate` refuse it (ADR-0021 D91). The tables may be the host's
    /// own, in a schema shared with janiform.
    #[error(
        "postgres store: schema {schema} holds tables with janiform's names but records no \
         schema version"
    )]
    NotMigrated {
        /// The schema name.
        schema: String,
    },
    /// The schema holds no janiform table, and the role the URL names may
    /// not create the schema or its tables, so the store could not give
    /// it the schema at [`POSTGRES_SCHEMA_VERSION`] (ADR-0021 D91). The
    /// host runs [`PostgresConfig::migrate`] once with a role that may, or
    /// grants this one `CREATE`.
    #[error(
        "postgres store: schema {schema} holds no janiform tables and this role may not \
         create them; run migrate() with a role that may, or grant this one CREATE"
    )]
    CannotCreate {
        /// The schema name.
        schema: String,
    },
    /// The schema's floor is above [`POSTGRES_SCHEMA_VERSION`]: a later
    /// janiform made a breaking change, and this one is too old to run on
    /// it. Refused by the stores and by `migrate`, which leaves it as it
    /// is.
    #[error(
        "postgres store: schema {schema} is at version {version} with floor {floor}; \
         this janiform is at version {}, too old for the floor",
        POSTGRES_SCHEMA_VERSION
    )]
    BelowFloor {
        /// The schema name.
        schema: String,
        /// The version the schema records.
        version: i32,
        /// The floor the schema records.
        floor: i32,
    },
    /// The schema is at a version older than [`POSTGRES_SCHEMA_VERSION`]:
    /// it has not been migrated to this janiform yet, and a store never
    /// migrates at connect.
    #[error(
        "postgres store: schema {schema} is at version {version}; this janiform is at \
         version {}, so the schema is not migrated yet; run migrate() at deploy",
        POSTGRES_SCHEMA_VERSION
    )]
    Behind {
        /// The schema name.
        schema: String,
        /// The version the schema records.
        version: i32,
    },
}

/// Whether a store at [`POSTGRES_SCHEMA_VERSION`] may run on a schema
/// that records `version` and `floor`: floor ≤ the store's version ≤ the
/// schema's (ADR-0021 D91).
fn admits(name: &str, version: i32, floor: i32) -> Result<(), PostgresError> {
    admits_at(POSTGRES_SCHEMA_VERSION, name, version, floor)
}

/// [`admits`] for a store at `code`, so a case can ask what a store of
/// another version would be told.
fn admits_at(code: i32, name: &str, version: i32, floor: i32) -> Result<(), PostgresError> {
    if code < floor {
        return Err(PostgresError::BelowFloor {
            schema: name.to_string(),
            version,
            floor,
        });
    }
    if code > version {
        return Err(PostgresError::Behind {
            schema: name.to_string(),
            version,
        });
    }
    Ok(())
}

impl PostgresConfig {
    /// A database at `url`, with janiform's tables in the schema
    /// [`DEFAULT_POSTGRES_SCHEMA`] and the default pool and timeouts.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            schema: DEFAULT_POSTGRES_SCHEMA.to_string(),
            max_connections: DEFAULT_POSTGRES_MAX_CONNECTIONS,
            statement_timeout: DEFAULT_POSTGRES_STATEMENT_TIMEOUT,
            lock_timeout: DEFAULT_POSTGRES_LOCK_TIMEOUT,
            acquire_timeout: DEFAULT_POSTGRES_ACQUIRE_TIMEOUT,
            call_timeout: DEFAULT_POSTGRES_CALL_TIMEOUT,
            export_timeout: DEFAULT_POSTGRES_EXPORT_TIMEOUT,
            migrate_timeout: MIGRATE_TIMEOUT,
        }
    }

    /// Janiform's tables in the schema `name` instead of
    /// [`DEFAULT_POSTGRES_SCHEMA`]. The name is checked when the stores
    /// connect or migrate: 1 to 63 bytes of `a-z`, `0-9` and `_`, not
    /// starting with a digit or `pg_` ([`PostgresError::SchemaName`]).
    ///
    /// The schema should be janiform's own. A table there with one of
    /// janiform's table names, such as a host's own `sessions`, makes the
    /// stores refuse it ([`PostgresError::NotMigrated`]), and a schema with
    /// none of them is given janiform's tables beside whatever else it
    /// holds, so `public` or a schema the host's application shares is a
    /// poor choice.
    pub fn with_schema(mut self, name: impl Into<String>) -> Self {
        self.schema = name.into();
        self
    }

    /// At most `n` connections in each store's pool, at least 1, in place
    /// of [`DEFAULT_POSTGRES_MAX_CONNECTIONS`].
    pub fn with_max_connections(mut self, n: u32) -> Self {
        self.max_connections = n.max(1);
        self
    }

    /// Each statement bounded by `timeout`, in place of
    /// [`DEFAULT_POSTGRES_STATEMENT_TIMEOUT`]; at least 1 ms.
    pub fn with_statement_timeout(mut self, timeout: Duration) -> Self {
        self.statement_timeout = timeout;
        self
    }

    /// Each wait for a lock bounded by `timeout`, in place of
    /// [`DEFAULT_POSTGRES_LOCK_TIMEOUT`]; at least 1 ms.
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Each wait for a pooled connection bounded by `timeout`, in place
    /// of [`DEFAULT_POSTGRES_ACQUIRE_TIMEOUT`].
    pub fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Each attempt of a store's call, from waiting for its connection to
    /// its commit or rollback, bounded by `timeout`, in place of
    /// [`DEFAULT_POSTGRES_CALL_TIMEOUT`]. An attempt past it fails, is not
    /// run again, and closes its connection; the server ends a
    /// transaction left idle, or open, that long.
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }

    /// Each `export` and `import` of the grant and session stores bounded
    /// by `timeout`, in place of [`DEFAULT_POSTGRES_EXPORT_TIMEOUT`]
    /// (ADR-0023 D105): its statements, its transaction on the server, and
    /// the attempt from the wait for a connection to the commit, where
    /// every other call has the statement and call timeouts. The lock
    /// timeout still bounds each wait for a lock. One past it fails with
    /// [`PostgresCode::TimedOut`], or the server's SQLSTATE for a statement
    /// or transaction it ended, and is not run again; an import that timed
    /// out after its commit reached the server was written, which a second
    /// import's `NotEmpty` tells. The bound is per attempt: a deadlock or a
    /// serialization failure runs the whole call again, up to three
    /// attempts in all, each with its own bound, so one call can take up
    /// to three times `timeout`.
    pub fn with_export_timeout(mut self, timeout: Duration) -> Self {
        self.export_timeout = timeout;
        self
    }

    /// Brings janiform's schema to [`POSTGRES_SCHEMA_VERSION`]; the host
    /// calls it at each upgrade, with a role that may change the schema
    /// (ADR-0021 D91). A store never migrates by itself: one on an older
    /// schema refuses to connect ([`PostgresError::Behind`]). Each version
    /// the schema has not recorded runs in order, in a transaction of its
    /// own that also records the new version and floor. A schema that
    /// holds no janiform table is given every version at once, in one
    /// transaction, as a store's first connect gives it: a host whose
    /// stores' role may not create tables runs it once before their first
    /// start. A schema at this version or a later one is left as it is,
    /// so a second call changes nothing. It never drops or rewrites data.
    /// Concurrent calls, and a store creating an empty schema, are
    /// serialized by an advisory lock, which `migrate` waits for with no
    /// timeout, whatever `lock_timeout`, `statement_timeout` or
    /// `transaction_timeout` the role or the database sets: the second
    /// waits until the first is done. (A store waits for it under its own
    /// timeouts, as in any call.) The lock timeout bounds every other lock
    /// `migrate` takes.
    /// Once it holds the lock, each transaction is bounded by the server
    /// at 10 minutes, open or idle between statements
    /// (`transaction_timeout`, `idle_in_transaction_session_timeout`), so a
    /// `migrate` whose client has gone frees the lock for the next one. No
    /// statement has a bound of its own: neither the role's
    /// `statement_timeout` nor the store's applies.
    ///
    /// # Errors
    ///
    /// [`PostgresError::SchemaName`], [`PostgresError::Url`],
    /// [`PostgresError::UrlParameter`],
    /// [`PostgresError::VerifyCaProviderMissing`],
    /// [`PostgresError::BelowFloor`] for a schema whose floor is above this
    /// janiform's version (it is left untouched),
    /// [`PostgresError::NotMigrated`] for one that holds tables with
    /// janiform's names and no version, [`PostgresError::CannotCreate`], or
    /// [`PostgresError::Backend`].
    pub async fn migrate(&self) -> Result<(), PostgresError> {
        let schema = Schema::new(&self.schema)?;
        let options = self.options()?;
        let fail = |e| backend("migrate", Fail::Sql(e));
        let mut conn = PgConnection::connect_with(&options).await.map_err(fail)?;
        loop {
            let mut tx = conn
                .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE")
                .await
                .map_err(fail)?;
            // First, so no later statement resolves a function or an
            // operator through the role's `search_path`, where a schema
            // others may write could shadow `pg_catalog`'s (CVE-2018-1058).
            // `SET` calls no function; the calls after it are qualified
            // too.
            sqlx::raw_sql("SET LOCAL search_path = pg_catalog")
                .execute(&mut *tx)
                .await
                .map_err(fail)?;
            // The advisory lock before the lock timeout, and with none:
            // a second `migrate` waits for the first however long it
            // runs, as the doc says, whatever the session's default. Nor
            // does a session's own `transaction_timeout` or
            // `statement_timeout` end the wait. The last stays off: a
            // version's statement may be long, and once the lock is held
            // the transaction's bound covers it. The idle bound is set
            // already here: it does not count the wait for the lock, and a
            // client that goes as the lock is given to it is ended by it.
            sqlx::query(
                "SELECT pg_catalog.set_config('lock_timeout', '0', true), \
                 pg_catalog.set_config('transaction_timeout', '0', true), \
                 pg_catalog.set_config('statement_timeout', '0', true), \
                 pg_catalog.set_config('idle_in_transaction_session_timeout', $1, true)",
            )
            .bind(millis(self.migrate_timeout))
            .execute(&mut *tx)
            .await
            .map_err(fail)?;
            sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
                .bind(schema.lock(b"migrate"))
                .execute(&mut *tx)
                .await
                .map_err(fail)?;
            // Holding the lock, the transaction is bounded by the server:
            // a holder whose client has gone, idle or mid-statement, is
            // ended, and the next `migrate` gets the lock. Set after the
            // lock, so the wait for it is not counted.
            sqlx::query(
                "SELECT pg_catalog.set_config('lock_timeout', $1, true), \
                 pg_catalog.set_config('transaction_timeout', $2, true)",
            )
            .bind(millis(self.lock_timeout))
            .bind(millis(self.migrate_timeout))
            .execute(&mut *tx)
            .await
            .map_err(fail)?;
            let (version, floor) = match found(&mut tx, &schema).await.map_err(fail)? {
                Found::At { version, floor } => (version, floor),
                Found::Unversioned => {
                    return Err(PostgresError::NotMigrated {
                        schema: self.schema.clone(),
                    })
                }
                Found::Empty => {
                    // Every version at once, as a store's first connect
                    // gives it, so a store connecting beside this call
                    // never finds the schema part way up.
                    create(&mut tx, &schema)
                        .await
                        .map_err(|f| backend("migrate", f))?;
                    tx.commit().await.map_err(fail)?;
                    break;
                }
            };
            if POSTGRES_SCHEMA_VERSION < floor {
                return Err(PostgresError::BelowFloor {
                    schema: self.schema.clone(),
                    version,
                    floor,
                });
            }
            let Some(next) = schema::VERSIONS.iter().find(|v| v.version > version) else {
                tx.commit().await.map_err(fail)?;
                break;
            };
            for statement in next.statements {
                sqlx::raw_sql(schema.sql(statement))
                    .execute(&mut *tx)
                    .await
                    .map_err(fail)?;
            }
            sqlx::query(schema.sql(
                "INSERT INTO $S.schema_version (id, version, floor) VALUES (1, $1, $2)
                 ON CONFLICT (id) DO UPDATE SET version = $1, floor = $2",
            ))
            .bind(next.version)
            .bind(floor.max(next.floor))
            .execute(&mut *tx)
            .await
            .map_err(fail)?;
            tx.commit().await.map_err(fail)?;
        }
        conn.close().await.map_err(fail)?;
        Ok(())
    }

    /// Connects a grant store: a pool of its own, onto a schema at
    /// [`POSTGRES_SCHEMA_VERSION`] or later, with a floor no higher than
    /// it. A schema that holds no janiform table, or is not there, is
    /// given the schema at this version first, and the store logs one
    /// line at `info` naming the database, the schema and the version
    /// (ADR-0021 D91); so a mistyped schema name starts on a fresh, empty
    /// store. A schema at an older version is refused until
    /// [`PostgresConfig::migrate`] brings it up.
    /// Its admission caps are the memory store's defaults until set
    /// ([`PostgresGrantStore::with_caps`] and the others).
    ///
    /// # Errors
    ///
    /// [`PostgresError::SchemaName`], [`PostgresError::Url`],
    /// [`PostgresError::UrlParameter`],
    /// [`PostgresError::VerifyCaProviderMissing`],
    /// [`PostgresError::NotMigrated`], [`PostgresError::CannotCreate`] for
    /// an empty schema the role may not create in,
    /// [`PostgresError::Behind`] (run [`PostgresConfig::migrate`]),
    /// [`PostgresError::BelowFloor`], or [`PostgresError::Backend`] when
    /// the database cannot be reached.
    pub async fn grant_store(&self) -> Result<PostgresGrantStore, PostgresError> {
        Ok(PostgresGrantStore::new(self.connect().await?))
    }

    /// Connects a key store: a pool of its own, onto a schema as
    /// [`PostgresConfig::grant_store`] says.
    /// The ring it holds carries the private seeds, unencrypted: a host
    /// that keeps its keys here has them in this database and in every
    /// backup of it (ADR-0012).
    ///
    /// # Errors
    ///
    /// As [`PostgresConfig::grant_store`].
    pub async fn signing_key_store(&self) -> Result<PostgresSigningKeyStore, PostgresError> {
        Ok(PostgresSigningKeyStore::new(self.connect().await?))
    }

    /// Connects a session store: a pool of its own, onto a schema as
    /// [`PostgresConfig::grant_store`] says. It keeps each session
    /// under the digest of its id, never the id (ADR-0021 D92).
    ///
    /// # Errors
    ///
    /// As [`PostgresConfig::grant_store`].
    pub async fn session_store(&self) -> Result<PostgresSessionStore, PostgresError> {
        Ok(PostgresSessionStore::new(self.connect().await?))
    }

    /// Connects a policy store: a pool of its own, onto a schema as
    /// [`PostgresConfig::grant_store`] says, and with no probes
    /// ([`PostgresPolicyStore::with_probes`]). It answers
    /// [`crate::PolicyStoreError::Empty`] until a set is put in force.
    ///
    /// # Errors
    ///
    /// As [`PostgresConfig::grant_store`].
    pub async fn policy_store(&self) -> Result<PostgresPolicyStore, PostgresError> {
        Ok(PostgresPolicyStore::new(self.connect().await?))
    }

    /// Connects a pending store: a pool of its own, onto a schema as
    /// [`PostgresConfig::grant_store`] says (ADR-0024). It keeps pending
    /// logins and pending authorizations under the kind and digest of
    /// their key, never the bearer value; every row's lifetime is on the
    /// database's clock, `now()` in the call's transaction; and its caps
    /// are [`crate::MAX_PENDING_LOGINS`] and
    /// [`crate::MAX_PENDING_AUTHORIZATIONS`] until set
    /// ([`PostgresPendingStore::with_caps`]).
    ///
    /// # Errors
    ///
    /// As [`PostgresConfig::grant_store`].
    pub async fn pending_store(&self) -> Result<PostgresPendingStore, PostgresError> {
        Ok(PostgresPendingStore::new(self.connect().await?))
    }

    /// Connects a workspace store: a pool of its own, onto a schema as
    /// [`PostgresConfig::grant_store`] says (ADR-0030). What has an end is
    /// judged on the database's clock. It keeps the issuer and subject of each
    /// member, of each person blocked, and of whom an offer or an event is
    /// for, and an invitation under the digest of its secret, never the
    /// secret. `Janiform::export` doesn't carry it yet.
    ///
    /// # Errors
    ///
    /// As [`PostgresConfig::grant_store`].
    #[cfg(feature = "workspaces")]
    pub async fn workspace_store(&self) -> Result<PostgresWorkspaceStore, PostgresError> {
        Ok(PostgresWorkspaceStore::new(self.connect().await?))
    }

    /// The connect options from the URL, with janiform's TLS default.
    fn options(&self) -> Result<PgConnectOptions, PostgresError> {
        // Parsed once, and the one parse handed to sqlx: janiform reads
        // the query sqlx reads, its keys decoded, and a fragment is no
        // part of it.
        let url = url::Url::parse(&self.url).map_err(|_| PostgresError::Url)?;
        if let Some(before) = url.query_pairs().position(|(key, _)| !sqlx_reads(&key)) {
            return Err(PostgresError::UrlParameter {
                position: before + 1,
            });
        }
        let options = PgConnectOptions::from_url(&url).map_err(|_| PostgresError::Url)?;
        let options = if names_sslmode(&url) {
            options
        } else {
            unnamed_sslmode(options)
        };
        // SQLx's chain-only verifier calls rustls's ambient-provider
        // builder, unlike verify-full's explicit-provider builder. Read
        // only the presence of the host's choice; never install one.
        // Check after all URL/environment/default resolution, for both
        // TCP and Unix sockets: SQLx upgrades either kind of stream.
        if matches!(options.get_ssl_mode(), PgSslMode::VerifyCa)
            && rustls::crypto::CryptoProvider::get_default().is_none()
        {
            return Err(PostgresError::VerifyCaProviderMissing);
        }
        // sqlx's statement log carries no bound value, but the store's
        // statements are its own business, not the host's log's.
        Ok(options.disable_statement_logging())
    }

    /// A store's pool, as this config bounds it.
    fn pool_options(&self) -> PgPoolOptions {
        PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(self.acquire_timeout)
    }

    /// A store's `Db` on `pool`, with this config's timeouts.
    fn db(&self, schema: Schema, pool: PgPool) -> Db {
        Db {
            pool,
            schema,
            statement_timeout: millis(self.statement_timeout),
            lock_timeout: millis(self.lock_timeout),
            idle_timeout: millis(self.call_timeout),
            transaction_timeout: millis(self.call_timeout),
            call_timeout: self.call_timeout,
            export_bound: millis(self.export_timeout),
            export_timeout: self.export_timeout,
        }
    }

    async fn connect(&self) -> Result<Db, PostgresError> {
        let schema = Schema::new(&self.schema)?;
        let options = self.options()?;
        let pool = self
            .pool_options()
            .connect_with(options)
            .await
            .map_err(|e| backend("connect", Fail::Sql(e)))?;
        let db = self.db(schema, pool);
        db.check_version(&self.schema).await?;
        Ok(db)
    }
}

/// Whether `url`'s query names `sslmode` (or sqlx's `ssl-mode`), read as
/// sqlx reads it: the decoded pairs of the query, not the fragment.
fn names_sslmode(url: &url::Url) -> bool {
    url.query_pairs()
        .any(|(key, _)| key == "sslmode" || key == "ssl-mode")
}

/// `options`, from a URL that names no `sslmode`, with janiform's TLS
/// default: `verify-full` over TCP, and over a Unix socket the mode the
/// options already have.
///
/// sqlx connects to a socket when the options name one, and also when
/// their host starts with `/`: it leaves a directory from `PGHOST`, or one
/// it found itself for a URL and an environment naming no host, in the
/// host, where [`PgConnectOptions::get_socket`] does not show it.
fn unnamed_sslmode(options: PgConnectOptions) -> PgConnectOptions {
    if options.get_socket().is_some() || options.get_host().starts_with('/') {
        options
    } else {
        options.ssl_mode(PgSslMode::VerifyFull)
    }
}

/// The query parameters sqlx 0.9 reads, the arms of
/// `PgConnectOptions::parse_from_url`. It logs any other at `warn` with
/// its value, and the URL is refused first ([`PostgresError::UrlParameter`]).
const SQLX_PARAMETERS: &[&str] = &[
    "sslmode",
    "ssl-mode",
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslcert",
    "ssl-cert",
    "sslkey",
    "ssl-key",
    "statement-cache-capacity",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "password",
    "application_name",
    "options",
];

/// Whether sqlx reads the query parameter `key`: one of
/// [`SQLX_PARAMETERS`], or `options[…]`, one server setting.
fn sqlx_reads(key: &str) -> bool {
    SQLX_PARAMETERS.contains(&key) || key.starts_with("options[")
}

/// A `set_config` value in milliseconds, at least 1 (0 would turn the
/// bound off).
fn millis(d: Duration) -> String {
    d.as_millis().clamp(1, i32::MAX as u128).to_string()
}

/// A checked schema name, and the SQL that names it.
#[derive(Debug, Clone)]
pub(crate) struct Schema {
    name: String,
    quoted: String,
}

impl Schema {
    fn new(name: &str) -> Result<Self, PostgresError> {
        let plain = !name.is_empty()
            && name.len() <= 63
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && !name.starts_with("pg_")
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !plain {
            return Err(PostgresError::SchemaName);
        }
        Ok(Self {
            name: name.to_string(),
            quoted: format!("\"{name}\""),
        })
    }

    /// `template` with each `$S` replaced by the quoted schema name. The
    /// name is a checked identifier, and every value is bound, so the
    /// result is SQL janiform wrote.
    pub(crate) fn sql(&self, template: &str) -> AssertSqlSafe<String> {
        AssertSqlSafe(template.replace("$S", &self.quoted))
    }

    /// The advisory lock key of `what` in this schema: two schemas in one
    /// database never share a key but by a 64-bit collision, which only
    /// serializes two calls that need not be.
    pub(crate) fn lock(&self, what: &[u8]) -> i64 {
        let mut h = sha2::Sha256::new();
        h.update(b"janiform lock\0");
        h.update(self.name.as_bytes());
        h.update(b"\0");
        h.update(what);
        let d = h.finalize();
        i64::from_be_bytes(d[..8].try_into().expect("a digest is 32 bytes"))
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
    /// The attempt ran past the call timeout.
    TimedOut,
    /// The store refused the schema, with the error the host is answered.
    Refused(PostgresError),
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
    /// A serialization failure or a deadlock: the transaction rolled back,
    /// and running it again is safe.
    fn retryable(&self) -> bool {
        match self {
            Fail::Sql(sqlx::Error::Database(e)) => {
                matches!(e.code().as_deref(), Some("40001") | Some("40P01"))
            }
            _ => false,
        }
    }
}

/// What failed under a [`PostgresError::Backend`]: the SQLSTATE the
/// server reported, or the kind of a failure on janiform's side of the
/// connection. Never a value of the call, the URL or the server's
/// message (invariant 54). Shown as `SQLSTATE 40001`, `io
/// ConnectionRefused`, `pool timed out`, `decode an instant`, `out of
/// range: a lifetime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostgresCode {
    /// The server reported an error with this SQLSTATE (`40001`).
    Sqlstate(String),
    /// The server reported an error with no SQLSTATE.
    Database,
    /// The connection's I/O failed.
    Io(std::io::ErrorKind),
    /// TLS failed.
    Tls,
    /// The server answered outside the protocol.
    Protocol,
    /// The connection could not be configured.
    Configuration,
    /// No pooled connection came within the pool's timeout.
    PoolTimedOut,
    /// The pool was closed.
    PoolClosed,
    /// The driver's worker crashed.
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
    /// The call ran past its bound ([`DEFAULT_POSTGRES_CALL_TIMEOUT`]).
    TimedOut,
    /// A failure of the driver of no kind above.
    Other,
}

impl std::fmt::Display for PostgresCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PostgresCode::Sqlstate(code) => write!(f, "SQLSTATE {code}"),
            PostgresCode::Database => f.write_str("database"),
            PostgresCode::Io(kind) => write!(f, "io {kind:?}"),
            PostgresCode::Tls => f.write_str("tls"),
            PostgresCode::Protocol => f.write_str("protocol"),
            PostgresCode::Configuration => f.write_str("configuration"),
            PostgresCode::PoolTimedOut => f.write_str("pool timed out"),
            PostgresCode::PoolClosed => f.write_str("pool closed"),
            PostgresCode::WorkerCrashed => f.write_str("worker crashed"),
            PostgresCode::RowNotFound => f.write_str("row not found"),
            PostgresCode::Decode => f.write_str("decode"),
            PostgresCode::Undecodable(what) => write!(f, "decode {what}"),
            PostgresCode::OutOfRange(what) => write!(f, "out of range: {what}"),
            PostgresCode::Encode => f.write_str("encode"),
            PostgresCode::BeginFailed => f.write_str("begin failed"),
            PostgresCode::TimedOut => f.write_str("timed out"),
            PostgresCode::Other => f.write_str("other"),
        }
    }
}

/// `fail` named for the host: the operation and a code, nothing more
/// (invariant 54).
fn backend(operation: &'static str, fail: Fail) -> PostgresError {
    let code = match fail {
        Fail::Refused(e) => return e,
        Fail::Decode(what) => PostgresCode::Undecodable(what),
        Fail::OutOfRange(what) => PostgresCode::OutOfRange(what),
        Fail::TimedOut => PostgresCode::TimedOut,
        Fail::Sql(e) => match e {
            sqlx::Error::Database(e) => match e.code() {
                Some(code) => PostgresCode::Sqlstate(code.into_owned()),
                None => PostgresCode::Database,
            },
            sqlx::Error::Io(e) => PostgresCode::Io(e.kind()),
            sqlx::Error::Tls(_) => PostgresCode::Tls,
            sqlx::Error::Protocol(_) => PostgresCode::Protocol,
            sqlx::Error::Configuration(_) => PostgresCode::Configuration,
            sqlx::Error::PoolTimedOut => PostgresCode::PoolTimedOut,
            sqlx::Error::PoolClosed => PostgresCode::PoolClosed,
            sqlx::Error::WorkerCrashed => PostgresCode::WorkerCrashed,
            sqlx::Error::RowNotFound => PostgresCode::RowNotFound,
            sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => PostgresCode::Decode,
            sqlx::Error::Encode(_) => PostgresCode::Encode,
            sqlx::Error::BeginFailed => PostgresCode::BeginFailed,
            _ => PostgresCode::Other,
        },
    };
    PostgresError::Backend { operation, code }
}

/// What a schema holds of janiform's, read before a store runs on it or
/// `migrate` changes it (ADR-0021 D91).
#[derive(Debug)]
enum Found {
    /// No relation of any of janiform's table names ([`schema::TABLES`]),
    /// or no schema of that name: a store that does not exist yet.
    Empty,
    /// Some of janiform's tables and no recorded version.
    Unversioned,
    /// The version and floor the schema records.
    At {
        /// The version the schema records.
        version: i32,
        /// The floor the schema records.
        floor: i32,
    },
}

/// Reads what `schema` holds of janiform's ([`Found`]), on the caller's
/// transaction. A version table with no row is a janiform table and no
/// recorded version.
///
/// Whether the tables are there is read from the catalogs by a query,
/// which sees what was committed before it began, and not by resolving
/// the name (`to_regclass`): a schema looked up and not found is cached
/// as missing by the backend until it next takes in the catalog's
/// changes, which waiting on an advisory lock does not make it do, so a
/// store that found the schema empty, and then waited on the migrate lock
/// while another made it, would still not find it.
async fn found(conn: &mut PgConnection, schema: &Schema) -> Result<Found, sqlx::Error> {
    let (versioned, any): (bool, bool) = sqlx::query_as(
        "SELECT \
         EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c \
                 JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relname = 'schema_version'), \
         EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c \
                 JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relname = ANY($2))",
    )
    .bind(&schema.name)
    .bind(schema::TABLES)
    .fetch_one(&mut *conn)
    .await?;
    if !versioned {
        return Ok(if any {
            Found::Unversioned
        } else {
            Found::Empty
        });
    }
    let row: Option<(i32, i32)> =
        sqlx::query_as(schema.sql("SELECT version, floor FROM $S.schema_version WHERE id = 1"))
            .fetch_optional(&mut *conn)
            .await?;
    Ok(match row {
        Some((version, floor)) => Found::At { version, floor },
        None => Found::Unversioned,
    })
}

/// Gives an empty schema ([`Found::Empty`]) janiform's tables at
/// [`POSTGRES_SCHEMA_VERSION`], on the caller's transaction, which holds
/// the migrate lock: the schema, unless it is there, then every version's
/// statements in order, then the last version and the highest floor,
/// which it answers (ADR-0021 D91). A role that may not create the schema
/// or a table in it is [`PostgresError::CannotCreate`].
async fn create(conn: &mut PgConnection, schema: &Schema) -> Result<(i32, i32), Fail> {
    let refused = |e: sqlx::Error| match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("42501") => {
            Fail::Refused(PostgresError::CannotCreate {
                schema: schema.name.clone(),
            })
        }
        _ => Fail::Sql(e),
    };
    let there: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1)",
    )
    .bind(&schema.name)
    .fetch_one(&mut *conn)
    .await?;
    if !there {
        // Only when it is not there: Postgres checks the right to create
        // a schema in the database before it looks for one, so `IF NOT
        // EXISTS` would refuse a role that may create in a schema made
        // for it.
        sqlx::raw_sql(schema.sql("CREATE SCHEMA $S"))
            .execute(&mut *conn)
            .await
            .map_err(refused)?;
    }
    sqlx::raw_sql(schema.sql(schema::VERSION_TABLE))
        .execute(&mut *conn)
        .await
        .map_err(refused)?;
    let (mut version, mut floor) = (0, 0);
    for v in schema::VERSIONS {
        for statement in v.statements {
            sqlx::raw_sql(schema.sql(statement))
                .execute(&mut *conn)
                .await
                .map_err(refused)?;
        }
        version = v.version;
        floor = floor.max(v.floor);
    }
    sqlx::query(
        schema.sql("INSERT INTO $S.schema_version (id, version, floor) VALUES (1, $1, $2)"),
    )
    .bind(version)
    .bind(floor)
    .execute(&mut *conn)
    .await
    .map_err(refused)?;
    Ok((version, floor))
}

/// One store's pool, onto one checked schema, with its timeouts.
#[derive(Debug)]
pub(crate) struct Db {
    pool: PgPool,
    pub(crate) schema: Schema,
    statement_timeout: String,
    lock_timeout: String,
    /// `idle_in_transaction_session_timeout`, from the call timeout.
    idle_timeout: String,
    /// `transaction_timeout`, from the call timeout.
    transaction_timeout: String,
    call_timeout: Duration,
    /// The statement, idle and transaction timeouts of an export or an
    /// import, from the export timeout.
    export_bound: String,
    /// The attempt timeout of an export or an import.
    export_timeout: Duration,
}

/// The bounds one call's transaction runs under: the server's on each
/// statement, on a transaction left idle and on the whole transaction,
/// and the client's on the attempt.
struct Bounds<'a> {
    statement: &'a str,
    idle: &'a str,
    transaction: &'a str,
    attempt: Duration,
}

/// One call's transaction, handed to its body and back: a pooled
/// connection on which [`Db::transact`] has sent `BEGIN`. It derefs to
/// the connection. Dropped while its transaction may still be open (a
/// call past its timeout, a `COMMIT` or `ROLLBACK` that failed, a caller
/// that stopped waiting), it detaches the connection from the pool and
/// closes it: a connection in an unknown state, or whose server stopped
/// answering, is never handed to another call.
pub(crate) struct Tx {
    conn: Option<PoolConnection<sqlx::Postgres>>,
    /// Whether the transaction may still be open on the server.
    open: bool,
}

impl std::ops::Deref for Tx {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        self.conn
            .as_ref()
            .expect("a Tx holds its connection until dropped")
    }
}

impl std::ops::DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        self.conn
            .as_mut()
            .expect("a Tx holds its connection until dropped")
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if self.open {
                // Out of the pool, its slot freed; dropping it closes
                // the socket.
                drop(conn.detach());
            }
        }
    }
}

/// How a call's transaction begins.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Mode {
    /// Read Committed, read-write: every writer, and the reads that need
    /// no snapshot beyond one statement, or that wait for a lock first.
    Write,
    /// Repeatable Read, read-only: the poll of the revocation list, whose
    /// counter and entries are read in one snapshot; a policy store's
    /// `current`, whose generation and sources are; an export; and each read
    /// of the workspace store that looks at no end.
    Snapshot,
}

impl Db {
    /// `template` with the schema filled in.
    pub(crate) fn sql(&self, template: &str) -> AssertSqlSafe<String> {
        self.schema.sql(template)
    }

    /// Runs `body` in a transaction of its own that sets its isolation
    /// level, its timeouts and its `search_path` (invariant 56), commits
    /// it, and answers what it answered. A serialization failure or a
    /// deadlock runs it again, [`ATTEMPTS`] times at most; every other
    /// failure, and the last of those, is [`PostgresError::Backend`] for
    /// `operation`. A body that fails leaves its transaction rolled back.
    ///
    /// Each attempt, from the wait for a connection to the commit or the
    /// rollback, is bounded by the call timeout. An attempt past it is
    /// `timed out` and is never run again: its `COMMIT` may have reached
    /// the server. Its [`Tx`] is dropped open, so its connection is
    /// closed, not returned to the pool.
    pub(crate) async fn transact<T, F, Fut>(
        &self,
        operation: &'static str,
        mode: Mode,
        body: F,
    ) -> Result<T, PostgresError>
    where
        F: FnMut(Tx) -> Fut,
        Fut: std::future::Future<Output = (Tx, Result<T, Fail>)>,
    {
        let bounds = Bounds {
            statement: &self.statement_timeout,
            idle: &self.idle_timeout,
            transaction: &self.transaction_timeout,
            attempt: self.call_timeout,
        };
        self.run(operation, mode, bounds, body).await
    }

    /// [`Db::transact`] for a whole store's `export` or `import`
    /// (ADR-0023 D102, D105): its statements, its transaction on the
    /// server and each attempt are bounded by the export timeout
    /// ([`PostgresConfig::with_export_timeout`]) in place of the statement
    /// and call timeouts. The lock timeout is the same.
    pub(crate) async fn transact_whole<T, F, Fut>(
        &self,
        operation: &'static str,
        mode: Mode,
        body: F,
    ) -> Result<T, PostgresError>
    where
        F: FnMut(Tx) -> Fut,
        Fut: std::future::Future<Output = (Tx, Result<T, Fail>)>,
    {
        let bounds = Bounds {
            statement: &self.export_bound,
            idle: &self.export_bound,
            transaction: &self.export_bound,
            attempt: self.export_timeout,
        };
        self.run(operation, mode, bounds, body).await
    }

    /// Whether the schema holds a workspace, deleted ones included: a
    /// deleted workspace keeps its row (ADR-0030). The table is there in
    /// every build, with the feature `workspaces` or without it.
    pub(crate) async fn holds_workspaces(&self) -> Result<bool, PostgresError> {
        self.transact("holds_workspaces", Mode::Write, move |mut tx| async move {
            let found = sqlx::query_scalar(self.sql("SELECT EXISTS (SELECT 1 FROM $S.workspaces)"))
                .fetch_one(&mut *tx)
                .await;
            (tx, found.map_err(Fail::Sql))
        })
        .await
    }

    /// [`Db::transact`] under `bounds`.
    async fn run<T, F, Fut>(
        &self,
        operation: &'static str,
        mode: Mode,
        bounds: Bounds<'_>,
        mut body: F,
    ) -> Result<T, PostgresError>
    where
        F: FnMut(Tx) -> Fut,
        Fut: std::future::Future<Output = (Tx, Result<T, Fail>)>,
    {
        let begin = match mode {
            Mode::Write => "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE",
            Mode::Snapshot => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            let attempt_once = async {
                let mut tx = Tx {
                    conn: Some(self.pool.acquire().await?),
                    open: true,
                };
                sqlx::raw_sql(begin).execute(&mut *tx).await?;
                // Qualified: this statement is resolved through the
                // role's `search_path`, before it pins its own, and a
                // schema ahead of `pg_catalog` there could shadow
                // `set_config` (CVE-2018-1058). The last two are the
                // server's own bound on the transaction, so a caller
                // partitioned away while it holds a row lock does not hold
                // it until TCP notices: idle between statements, or open
                // in all, for longer than the call timeout, and the server
                // ends the session (25P03, 25P04), rolling it back.
                // `transaction_timeout` is Postgres 17's.
                sqlx::query(
                    "SELECT pg_catalog.set_config('search_path', 'pg_catalog', true), \
                     pg_catalog.set_config('statement_timeout', $1, true), \
                     pg_catalog.set_config('lock_timeout', $2, true), \
                     pg_catalog.set_config('idle_in_transaction_session_timeout', $3, true), \
                     pg_catalog.set_config('transaction_timeout', $4, true)",
                )
                .bind(bounds.statement)
                .bind(&self.lock_timeout)
                .bind(bounds.idle)
                .bind(bounds.transaction)
                .execute(&mut *tx)
                .await?;
                let (mut tx, answered) = body(tx).await;
                match answered {
                    Ok(value) => {
                        // A COMMIT that fails leaves `open` set, and its
                        // connection is closed; one the server refused
                        // (40001, 40P01) rolled back, and runs again.
                        sqlx::raw_sql("COMMIT").execute(&mut *tx).await?;
                        tx.open = false;
                        Ok(value)
                    }
                    Err(fail) => {
                        // This hands the connection back clean. A failed
                        // rollback closes the connection, and the body's
                        // failure is the one to answer.
                        if sqlx::raw_sql("ROLLBACK").execute(&mut *tx).await.is_ok() {
                            tx.open = false;
                        }
                        Err(fail)
                    }
                }
            };
            let Ok(outcome): Result<Result<T, Fail>, _> =
                tokio::time::timeout(bounds.attempt, attempt_once).await
            else {
                return Err(backend(operation, Fail::TimedOut));
            };
            match outcome {
                Ok(value) => return Ok(value),
                Err(fail) if fail.retryable() && attempt < ATTEMPTS => continue,
                Err(fail) => return Err(backend(operation, fail)),
            }
        }
    }

    /// Fails unless the schema's floor ≤ [`POSTGRES_SCHEMA_VERSION`] ≤ its
    /// version ([`admits`]). An empty schema ([`Found::Empty`]) is given
    /// the schema at this version first, under the migrate lock, and the
    /// store logs one line at `info` naming the database, the schema and
    /// the version (ADR-0021 D91). The lock is taken only for an empty
    /// schema, and what it holds is read again once the lock is held, so
    /// of several stores that find it empty at once, one creates it and
    /// the others run on what it made.
    async fn check_version(&self, name: &str) -> Result<(), PostgresError> {
        let refuse = || {
            Fail::Refused(PostgresError::NotMigrated {
                schema: name.to_string(),
            })
        };
        let (version, floor, created) = self
            .transact("connect", Mode::Write, move |mut tx| async move {
                let opened: Result<(i32, i32, Option<String>), Fail> = async {
                    match found(&mut tx, &self.schema).await? {
                        Found::At { version, floor } => return Ok((version, floor, None)),
                        Found::Unversioned => return Err(refuse()),
                        Found::Empty => {}
                    }
                    // The re-check below sees a schema another transaction
                    // committed while this one waited on the lock only
                    // because `Mode::Write` is READ COMMITTED; under a
                    // snapshot it would still read the schema as empty.
                    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
                        .bind(self.schema.lock(b"migrate"))
                        .execute(&mut *tx)
                        .await?;
                    match found(&mut tx, &self.schema).await? {
                        Found::At { version, floor } => Ok((version, floor, None)),
                        Found::Unversioned => Err(refuse()),
                        Found::Empty => {
                            let (version, floor) = create(&mut tx, &self.schema).await?;
                            let database: String =
                                sqlx::query_scalar("SELECT pg_catalog.current_database()::text")
                                    .fetch_one(&mut *tx)
                                    .await?;
                            Ok((version, floor, Some(database)))
                        }
                    }
                }
                .await;
                (tx, opened)
            })
            .await?;
        if let Some(database) = created {
            tracing::info!(
                target: "janiform::postgres",
                database = %database,
                schema = %name,
                version,
                "created a new Postgres store",
            );
        }
        admits(name, version, floor)
    }
}

/// Reads column `i` of `row`.
pub(crate) fn col<'r, T>(row: &'r sqlx::postgres::PgRow, i: usize) -> Result<T, Fail>
where
    T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(i).map_err(Fail::Sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;
    use std::sync::Arc;

    // From `src/postgres/tests/`, where this module's own files are.
    #[path = "../../../tests/common/case_schemas.rs"]
    mod case_schemas;
    #[cfg(feature = "workspaces")]
    mod workspaces;

    /// Every field of every event this thread's subscriber sees, as text.
    #[derive(Clone, Default)]
    struct Logged(std::sync::Arc<std::sync::Mutex<String>>);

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

    impl Logged {
        fn text(&self) -> String {
            self.0.lock().unwrap().clone()
        }
    }

    /// `logged` as this thread's subscriber, with a global registry set
    /// too, as `src/revocations.rs` and `src/cimd/flow.rs` set it and for
    /// their reason: no callsite's interest is cached as never by a thread
    /// with no subscriber. A second set fails, and is ignored.
    fn capture(logged: &Logged) -> tracing::subscriber::DefaultGuard {
        use tracing_subscriber::layer::SubscriberExt;
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()))
    }

    #[test]
    fn a_schema_name_is_a_plain_lowercase_identifier() {
        for good in [
            "janiform",
            "_j",
            "jf_test_0123456789abcdef",
            &"a".repeat(63),
        ] {
            assert!(Schema::new(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "Janiform",
            "jani form",
            "jani\"form",
            "0janiform",
            "pg_janiform",
            "janiform;drop",
            "ja-niform",
            "janifôrm",
            &"a".repeat(64),
        ] {
            assert!(
                matches!(Schema::new(bad), Err(PostgresError::SchemaName)),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_schema_is_quoted_into_every_statement() {
        let s = Schema::new("jf").unwrap();
        assert_eq!(
            s.sql("SELECT 1 FROM $S.codes, $S.grants").0,
            "SELECT 1 FROM \"jf\".codes, \"jf\".grants"
        );
    }

    /// A store runs on a schema when floor ≤ its version ≤ the schema's,
    /// and the refusal names which bound and both numbers (ADR-0021 D91).
    #[test]
    fn a_store_runs_between_the_floor_and_the_schema_s_version() {
        let code = POSTGRES_SCHEMA_VERSION;
        assert!(admits("jf", code, code).is_ok());
        assert!(admits("jf", code + 1, code).is_ok(), "an older janiform");
        let e = admits("jf", code + 1, code + 1).unwrap_err();
        assert!(
            matches!(e, PostgresError::BelowFloor { version, floor, .. }
                if version == code + 1 && floor == code + 1),
            "{e:?}"
        );
        let shown = e.to_string();
        assert!(
            shown.contains(&format!("floor {}", code + 1))
                && shown.contains(&format!("version {code}")),
            "{shown}"
        );
        let e = admits("jf", code - 1, code - 1).unwrap_err();
        assert!(
            matches!(e, PostgresError::Behind { version, .. } if version == code - 1),
            "{e:?}"
        );
        let shown = e.to_string();
        assert!(
            shown.contains(&format!("version {}", code - 1))
                && shown.contains(&format!("version {code}"))
                && shown.contains("run migrate()"),
            "{shown}"
        );
    }

    #[test]
    fn two_schemas_never_share_a_lock_key() {
        let (a, b) = (Schema::new("a").unwrap(), Schema::new("b").unwrap());
        assert_ne!(a.lock(b"client"), b.lock(b"client"));
        assert_ne!(a.lock(b"client"), a.lock(b"principal"));
        assert_eq!(a.lock(b"client"), Schema::new("a").unwrap().lock(b"client"));
    }

    #[test]
    fn an_sslmode_named_in_the_url_is_seen_and_one_left_out_is_not() {
        let names = |u: &str| names_sslmode(&url::Url::parse(u).unwrap());
        assert!(names("postgres://h/db?sslmode=disable"));
        assert!(names("postgres://h/db?a=1&ssl-mode=require"));
        assert!(names("postgres://h/db?ssl%6Dode=disable"), "decoded");
        assert!(!names("postgres://h/db"));
        assert!(!names("postgres://h/db?application_name=sslmode"));
        assert!(!names("postgres://h/db?xsslmode=disable"));
        assert!(!names("postgres://h/db?a=1#&sslmode=disable"), "fragment");
        assert!(!names("postgres://h/db#?sslmode=disable"), "fragment");
    }

    #[test]
    fn a_url_naming_no_sslmode_is_verified_in_full_and_one_naming_it_gets_it() {
        let verify = PostgresConfig::new("postgres://u@db.test/jf")
            .options()
            .unwrap();
        assert!(matches!(verify.get_ssl_mode(), PgSslMode::VerifyFull));
        let off = PostgresConfig::new("postgres://u@db.test/jf?sslmode=disable")
            .options()
            .unwrap();
        assert!(matches!(off.get_ssl_mode(), PgSslMode::Disable));
        let socket = PostgresConfig::new("postgres://u@%2Fvar%2Frun%2Fpostgresql/jf")
            .options()
            .unwrap();
        assert!(socket.get_socket().is_some());
        assert!(!matches!(socket.get_ssl_mode(), PgSslMode::VerifyFull));
    }

    /// A socket directory `PGHOST` names is a Unix socket too. sqlx keeps
    /// it as the host, as `host` does here, so the test sets no variable of
    /// the process.
    #[test]
    fn a_socket_directory_kept_as_the_host_is_not_verified_in_full() {
        let with_host = |host: &str| {
            let options = PgConnectOptions::new_without_pgpass()
                .host(host)
                .ssl_mode(PgSslMode::Prefer);
            assert!(options.get_socket().is_none(), "{host}");
            unnamed_sslmode(options).get_ssl_mode()
        };
        let socket = with_host("/var/run/postgresql");
        assert!(matches!(socket, PgSslMode::Prefer), "{socket:?}");
        for host in ["db.test", "127.0.0.1", "::1", ""] {
            let tcp = with_host(host);
            assert!(matches!(tcp, PgSslMode::VerifyFull), "{host}: {tcp:?}");
        }
    }

    #[cfg(unix)]
    const SOCKET_CASE: &str = "JANIFORM_PG_SOCKET_CASE";
    #[cfg(unix)]
    const SOCKET_PORT: &str = "JANIFORM_PG_SOCKET_PORT";

    /// Not a case of its own: the client the case below starts as a separate
    /// process, with its own libpq environment. It connects by the URL of
    /// its case and sends no query. Run without the variables, as by
    /// `--include-ignored`, it does nothing.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "a helper the test below runs as a separate process"]
    async fn child_connects_by_the_url_of_its_case() {
        let (Ok(case), Ok(port)) = (std::env::var(SOCKET_CASE), std::env::var(SOCKET_PORT)) else {
            return;
        };
        // A password in the URL, so that sqlx reads no `.pgpass`.
        let url = match case.as_str() {
            "hostaddr" => "postgres:///jf?user=u&password=p&hostaddr=127.0.0.1".to_string(),
            "PGHOSTADDR" => "postgres:///jf?user=u&password=p".to_string(),
            "a named host" => format!("postgres://u:p@127.0.0.1:{port}/jf"),
            _ => panic!("unknown case {case}"),
        };
        let options = PostgresConfig::new(url).options().unwrap();
        // sqlx looks in other directories before `/tmp`: never connect to
        // another server's socket of the same port.
        if case != "a named host" {
            let found = std::fs::canonicalize(options.get_host()).unwrap();
            assert_eq!(found, std::fs::canonicalize("/tmp").unwrap());
        }
        let _ = PgConnection::connect_with(&options).await;
    }

    /// With no host in the URL or in `PGHOST`, sqlx connects to a local
    /// socket it finds, and `hostaddr` and `PGHOSTADDR` are not used; naming
    /// a TCP host in the URL keeps it from choosing a socket by itself. The
    /// listeners, a socket and a TCP one at the same port, are the test's.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_socket_sqlx_finds_wins_over_hostaddr() {
        struct Remove(String);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port().to_string();
        let path = format!("/tmp/.s.PGSQL.{port}");
        let unix = tokio::net::UnixListener::bind(&path).unwrap();
        let _remove = Remove(path);

        for (case, expected) in [
            ("hostaddr", "socket"),
            ("PGHOSTADDR", "socket"),
            ("a named host", "tcp"),
        ] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            for key in std::env::vars_os().map(|(key, _)| key) {
                if key.to_string_lossy().starts_with("PG") {
                    child.env_remove(key);
                }
            }
            if case == "PGHOSTADDR" {
                child.env("PGHOSTADDR", "127.0.0.1");
            }
            let mut child = child
                .args(["--ignored", "--exact"])
                .arg("postgres::tests::child_connects_by_the_url_of_its_case")
                .env(SOCKET_CASE, case)
                .env(SOCKET_PORT, &port)
                // sqlx looks for the socket of this port.
                .env("PGPORT", &port)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let reached = tokio::time::timeout(Duration::from_secs(15), async {
                tokio::select! {
                    accepted = unix.accept() => accepted.map(|_| "socket"),
                    accepted = tcp.accept() => accepted.map(|_| "tcp"),
                }
            })
            .await;
            let _ = child.kill();
            child.wait().unwrap();
            let reached = reached.expect("the child connected to neither").unwrap();
            assert_eq!(reached, expected, "{case}");
        }
    }

    /// The query janiform reads for `sslmode` is the one sqlx reads: an
    /// `sslmode` in the fragment names none, so the URL is verified in
    /// full, and one whose key is percent-encoded is named.
    #[test]
    fn an_sslmode_in_the_fragment_names_none_and_an_encoded_one_is_named() {
        for url in [
            "postgres://u@db.test/jf?application_name=jf#&sslmode=verify-full",
            "postgres://u@db.test/jf?application_name=jf#&sslmode=disable",
            "postgres://u@db.test/jf#?sslmode=disable",
        ] {
            let options = PostgresConfig::new(url).options().unwrap();
            assert!(
                matches!(options.get_ssl_mode(), PgSslMode::VerifyFull),
                "{url}: {:?}",
                options.get_ssl_mode()
            );
        }
        let encoded = PostgresConfig::new("postgres://u@db.test/jf?ssl%6Dode=disable")
            .options()
            .unwrap();
        assert!(
            matches!(encoded.get_ssl_mode(), PgSslMode::Disable),
            "{:?}",
            encoded.get_ssl_mode()
        );
    }

    /// A parameter sqlx does not read is refused before sqlx reads the
    /// URL, so sqlx never logs its value; the refusal gives its position,
    /// and neither its name nor its value. The control shows the capture
    /// sees sqlx's `warn`.
    #[test]
    fn a_url_parameter_sqlx_does_not_read_is_refused_and_never_shown() {
        let logged = Logged::default();
        let _guard = capture(&logged);
        let secret = "SYNTHETIC-SECRET";
        let url = format!("postgres://u@db.test/jf?sslmode=verify-full&sslpassword={secret}");
        let e = match PostgresConfig::new(url).options() {
            Ok(_) => panic!("a URL naming sslpassword was accepted"),
            Err(e) => e,
        };
        assert!(
            matches!(e, PostgresError::UrlParameter { position: 2 }),
            "{e:?}"
        );
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("sslpassword"), "{shown}");
        assert!(!shown.contains(secret), "{shown}");
        let text = logged.text();
        assert!(!text.contains(secret), "{text}");
        // The control: sqlx itself, given such a URL, logs the value.
        let _ = PgConnectOptions::from_str("postgres://u@db.test/jf?jf-control=CONTROL-VALUE");
        let text = logged.text();
        assert!(text.contains("CONTROL-VALUE"), "{text}");
    }

    /// Every parameter sqlx reads is accepted.
    #[test]
    fn every_parameter_sqlx_reads_is_accepted() {
        let url = "postgres://u@db.test/jf?sslmode=disable&ssl-mode=disable\
                   &sslrootcert=/r.pem&ssl-root-cert=/r.pem&ssl-ca=/r.pem\
                   &sslcert=/c.pem&ssl-cert=/c.pem&sslkey=/k.pem&ssl-key=/k.pem\
                   &statement-cache-capacity=10&host=db.test&hostaddr=127.0.0.1\
                   &port=5432&dbname=jf&user=u&password=p&application_name=jf\
                   &options=-c%20geqo%3Doff&options%5Bgeqo%5D=off";
        let got = PostgresConfig::new(url).options();
        assert!(got.is_ok(), "{:?}", got.err());
    }

    #[test]
    fn a_config_s_debug_never_shows_the_url() {
        let config = PostgresConfig::new("postgres://u:hunter2@db.test/jf");
        let shown = format!("{config:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("db.test"),
            "{shown}"
        );
    }

    #[test]
    fn an_error_carries_the_operation_and_the_code_and_nothing_else() {
        let e = backend(
            "take_code",
            Fail::Sql(sqlx::Error::Protocol("digest 0xdead".into())),
        );
        assert_eq!(e.to_string(), "postgres store: take_code failed: protocol");
        let e = backend(
            "use_assertion",
            Fail::Sql(sqlx::Error::Configuration("password=hunter2".into())),
        );
        assert!(!e.to_string().contains("hunter2"), "{e}");
        let e = backend("load", Fail::Decode("the key ring"));
        assert_eq!(
            e.to_string(),
            "postgres store: load failed: decode the key ring"
        );
    }

    /// Reads what `stream` has, into `buf`; 0 once the peer has closed it.
    async fn read_some(stream: &tokio::net::TcpStream, buf: &mut Vec<u8>) -> usize {
        let mut chunk = [0u8; 4096];
        loop {
            stream.readable().await.unwrap();
            match stream.try_read(&mut chunk) {
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    return n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return 0,
            }
        }
    }

    /// A Postgres on the loopback that answers one connection's startup
    /// and then reads and never answers. sqlx's `establish` waits for the
    /// startup to be answered by an `AuthenticationOk` (`R`, 0, for a
    /// server that asks no password), takes a `BackendKeyData` (`K`), and
    /// stops at the first `ReadyForQuery` (`Z`, idle); it needs no
    /// `ParameterStatus`. Answers its port, a receiver told once the
    /// startup is answered, and one told when the client closes the
    /// socket.
    async fn stalls_after_startup() -> (
        u16,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ready_tx, ready) = tokio::sync::oneshot::channel();
        let (closed_tx, closed) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            // The startup message: its length, itself included, then the
            // rest (`sslmode=disable`, so no SSLRequest comes first).
            let mut buf = Vec::new();
            while buf.len() < 4
                || buf.len() < u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize
            {
                if read_some(&stream, &mut buf).await == 0 {
                    return;
                }
            }
            let mut reply: &[u8] =
                b"R\0\0\0\x08\0\0\0\0K\0\0\0\x0c\0\0\0\x01\0\0\0\x02Z\0\0\0\x05I";
            while !reply.is_empty() {
                stream.writable().await.unwrap();
                match stream.try_write(reply) {
                    Ok(n) => reply = &reply[n..],
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("{e}"),
                }
            }
            let _ = ready_tx.send(());
            let mut rest = Vec::new();
            while read_some(&stream, &mut rest).await > 0 {}
            let _ = closed_tx.send(());
        });
        (port, ready, closed)
    }

    /// A call whose server stops answering on an open connection is
    /// bounded by the call timeout: it answers the backend error, `timed
    /// out`, not a contract answer, and its connection is closed, not
    /// returned to the pool (ADR-0012; invariant 53). The store is built
    /// on a lazy pool, since `grant_store()` reads the schema's version
    /// at connect, which this server never answers: the call's is the
    /// first query. The pool's acquire timeout is a minute, so only the
    /// call timeout can end it.
    #[tokio::test]
    async fn a_call_whose_server_stops_answering_times_out_and_its_connection_is_closed() {
        use crate::GrantStore as _;
        let (port, ready, closed) = stalls_after_startup().await;
        let config =
            PostgresConfig::new(format!("postgres://u@127.0.0.1:{port}/jf?sslmode=disable"))
                .with_acquire_timeout(Duration::from_secs(60))
                .with_call_timeout(Duration::from_millis(200));
        let pool = config
            .pool_options()
            .connect_lazy_with(config.options().unwrap());
        let store = PostgresGrantStore::new(config.db(Schema::new("jf").unwrap(), pool.clone()));
        let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let started = std::time::Instant::now();
        let got = store
            .use_assertion(
                &crate::ClientId::new("c"),
                "j",
                t + Duration::from_secs(60),
                t,
            )
            .await;
        let took = started.elapsed();
        let e = got.expect_err("a stalled call is an error, not Fresh or Replayed");
        assert!(
            e.to_string().contains("use_assertion failed: timed out"),
            "{e}"
        );
        assert!(took < Duration::from_secs(1), "{took:?}");
        ready
            .await
            .expect("the startup was answered, so the call stalled on an open connection");
        assert_eq!(
            (pool.size(), pool.num_idle()),
            (0, 0),
            "the stalled connection is not in the pool"
        );
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .expect("the client closed the socket within a second")
            .expect("the server saw it close");
    }

    /// A connect that fails names neither the URL's password nor its host
    /// (invariant 54), for the pool and for `migrate`. Nothing listens on
    /// port 1 of the loopback, so no database is needed.
    #[tokio::test]
    async fn a_failed_connect_names_no_password_and_no_host() {
        let config = PostgresConfig::new("postgres://u:hunter2@127.0.0.1:1/jf?sslmode=disable")
            .with_acquire_timeout(Duration::from_secs(1));
        let pool = config.grant_store().await.unwrap_err().to_string();
        assert!(
            pool.starts_with("postgres store: connect failed: "),
            "{pool}"
        );
        let migrate = config.migrate().await.unwrap_err().to_string();
        assert!(
            migrate.starts_with("postgres store: migrate failed: "),
            "{migrate}"
        );
        for shown in [pool, migrate] {
            assert!(
                !shown.contains("hunter2") && !shown.contains("127.0.0.1"),
                "{shown}"
            );
        }
    }

    #[test]
    fn a_millisecond_bound_is_never_zero() {
        assert_eq!(millis(Duration::ZERO), "1");
        assert_eq!(millis(Duration::from_secs(5)), "5000");
        assert_eq!(millis(Duration::MAX), i32::MAX.to_string());
    }

    /// A database error with `code`, or none, as sqlx reports one from
    /// the server.
    #[derive(Debug)]
    struct Coded(Option<&'static str>);

    impl std::fmt::Display for Coded {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "coded {:?}", self.0)
        }
    }

    impl std::error::Error for Coded {}

    impl sqlx::error::DatabaseError for Coded {
        fn message(&self) -> &str {
            "coded"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.0.map(std::borrow::Cow::Borrowed)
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

    fn coded(code: Option<&'static str>) -> Fail {
        Fail::Sql(sqlx::Error::Database(Box::new(Coded(code))))
    }

    /// A serialization failure (40001) and a deadlock (40P01) are run
    /// again, and nothing else is: not another code of their classes, a
    /// lock timeout, a session the server ended, a database error with no
    /// code, nor a failure of the client's (review 3129, P2-6).
    #[test]
    fn only_a_serialization_failure_or_a_deadlock_is_run_again() {
        assert!(coded(Some("40001")).retryable());
        assert!(coded(Some("40P01")).retryable());
        for code in [
            "40000", "40002", "40003", "4000", "400011", "40p01", "55P03", "25P03", "57P01",
            "23505",
        ] {
            assert!(!coded(Some(code)).retryable(), "{code}");
        }
        assert!(!coded(None).retryable());
        assert!(!Fail::TimedOut.retryable());
        assert!(!Fail::Decode("x").retryable());
        assert!(!Fail::Sql(sqlx::Error::PoolTimedOut).retryable());
        assert!(!Fail::Sql(sqlx::Error::Protocol("40001".into())).retryable());
    }

    /// A failure reaches the host as a typed code, shown as the text the
    /// code was before it was typed (janiform#106, item 5): a SQLSTATE
    /// apart from a client-side kind of the same letters.
    #[test]
    fn a_backend_code_is_typed_and_shown_as_before() {
        let code = |fail| match backend("op", fail) {
            PostgresError::Backend { operation, code } => {
                assert_eq!(operation, "op");
                code
            }
            other => panic!("{other:?}"),
        };
        for (fail, typed, shown) in [
            (
                coded(Some("40001")),
                PostgresCode::Sqlstate("40001".into()),
                "SQLSTATE 40001",
            ),
            (coded(None), PostgresCode::Database, "database"),
            (Fail::TimedOut, PostgresCode::TimedOut, "timed out"),
            (
                Fail::Decode("an instant"),
                PostgresCode::Undecodable("an instant"),
                "decode an instant",
            ),
            (
                crate::sql_encode::OutOfRange("an instant").into(),
                PostgresCode::OutOfRange("an instant"),
                "out of range: an instant",
            ),
            (
                Fail::Sql(sqlx::Error::PoolTimedOut),
                PostgresCode::PoolTimedOut,
                "pool timed out",
            ),
            (
                Fail::Sql(sqlx::Error::Io(
                    std::io::ErrorKind::ConnectionRefused.into(),
                )),
                PostgresCode::Io(std::io::ErrorKind::ConnectionRefused),
                "io ConnectionRefused",
            ),
            (
                Fail::Sql(sqlx::Error::Protocol("40001".into())),
                PostgresCode::Protocol,
                "protocol",
            ),
        ] {
            let got = code(fail);
            assert_eq!(got, typed);
            assert_eq!(got.to_string(), shown);
        }
    }

    /// The server's bounds on a call's transaction are the call timeout.
    /// A lazy pool still spawns its maintenance task, so this needs a runtime.
    #[tokio::test]
    async fn the_server_s_transaction_bounds_are_the_call_timeout() {
        let config = PostgresConfig::new("postgres://u@db.test/jf?sslmode=disable")
            .with_call_timeout(Duration::from_millis(1234));
        let pool = config
            .pool_options()
            .connect_lazy_with(config.options().unwrap());
        let db = config.db(Schema::new("jf").unwrap(), pool);
        assert_eq!(
            (db.idle_timeout.as_str(), db.transaction_timeout.as_str()),
            ("1234", "1234")
        );
    }

    /// An export's and an import's bounds are the export timeout, for each
    /// statement, the transaction on the server and the attempt, apart from
    /// the statement and call timeouts every other call has (ADR-0023
    /// D105); the default is ten minutes.
    #[tokio::test]
    async fn an_export_s_bounds_are_the_export_timeout() {
        let config = PostgresConfig::new("postgres://u@db.test/jf?sslmode=disable")
            .with_statement_timeout(Duration::from_millis(5))
            .with_call_timeout(Duration::from_millis(10))
            .with_export_timeout(Duration::from_millis(4321));
        let pool = config
            .pool_options()
            .connect_lazy_with(config.options().unwrap());
        let db = config.db(Schema::new("jf").unwrap(), pool);
        assert_eq!(db.export_bound, "4321");
        assert_eq!(db.export_timeout, Duration::from_millis(4321));
        assert_eq!(
            (db.statement_timeout.as_str(), db.call_timeout),
            ("5", Duration::from_millis(10))
        );
        assert_eq!(
            PostgresConfig::new("postgres://u@db.test/jf").export_timeout,
            DEFAULT_POSTGRES_EXPORT_TIMEOUT
        );
        assert_eq!(DEFAULT_POSTGRES_EXPORT_TIMEOUT, Duration::from_secs(600));
    }

    /// A ring that can't be encoded, here for a key made before 1970, is the
    /// call's own fault: its code says so, and blames no stored ring. It
    /// fails before the store takes a connection, so no database is needed.
    #[tokio::test]
    async fn a_ring_that_cannot_be_encoded_is_not_called_undecodable() {
        use crate::keys::{KeyState, SigningKey};
        use crate::SigningKeyStore as _;
        let config = PostgresConfig::new("postgres://u@db.test/jf?sslmode=disable");
        let pool = config
            .pool_options()
            .connect_lazy_with(config.options().unwrap());
        let keys = PostgresSigningKeyStore::new(config.db(Schema::new("jf").unwrap(), pool));
        let t = std::time::SystemTime::UNIX_EPOCH - Duration::from_secs(1);
        let key = SigningKey::new([7; 32], t, KeyState::Current { since: t });
        let ring = crate::KeyRing::checked(1, vec![key]).unwrap();
        let e = keys.replace(0, ring).await.unwrap_err();
        assert_eq!(
            std::error::Error::source(&e).unwrap().to_string(),
            "postgres store: replace failed: encode"
        );
    }

    // ----- Against a real database (`pg_`) -----
    //
    // These need `JANIFORM_POSTGRES_URL`, as `tests/postgres_store.rs`
    // does, and fail without it; nextest runs them in that file's test
    // group (`.config/nextest.toml`). They reach what a test from outside
    // the crate cannot: a `Db` whose fields are set, and a call's body.

    fn pg_url() -> String {
        std::env::var("JANIFORM_POSTGRES_URL").expect(
            "JANIFORM_POSTGRES_URL is not set. The Postgres tests need a database the role may \
             create schemas in, for example \
             postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable; with the \
             `postgres` feature on they fail without one, rather than skip",
        )
    }

    /// A `Db` on its own pool at `JANIFORM_POSTGRES_URL`, onto a schema
    /// name no table needs, with the call timeout at its default.
    async fn pg_db() -> (Db, PgPool) {
        let config = PostgresConfig::new(pg_url());
        let pool = config
            .pool_options()
            .connect_with(config.options().unwrap())
            .await
            .unwrap();
        (config.db(Schema::new("jf").unwrap(), pool.clone()), pool)
    }

    /// A call's transaction runs with the server's bounds at the call
    /// timeout, as a config sets it, read inside the call's body (review
    /// 3129, P2-2). Unlike the two below, it sets no field of `Db`, so it
    /// also builds, and fails, on a store that sets neither bound.
    #[tokio::test]
    async fn pg_a_call_s_transaction_carries_the_server_s_bounds() {
        let config = PostgresConfig::new(pg_url()).with_call_timeout(Duration::from_millis(1234));
        let pool = config
            .pool_options()
            .connect_with(config.options().unwrap())
            .await
            .unwrap();
        let db = config.db(Schema::new("jf").unwrap(), pool);
        let shown = db
            .transact("bounds", Mode::Write, |mut tx| async move {
                let r: Result<(String, String), Fail> = async {
                    Ok(sqlx::query_as(
                        "SELECT pg_catalog.current_setting('idle_in_transaction_session_timeout'), \
                         pg_catalog.current_setting('transaction_timeout')",
                    )
                    .fetch_one(&mut *tx)
                    .await?)
                }
                .await;
                (tx, r)
            })
            .await
            .unwrap();
        assert_eq!(shown, ("1234ms".to_string(), "1234ms".to_string()));
    }

    /// An export's or an import's transaction runs with each of the
    /// server's bounds at the export timeout, read inside its body, where a
    /// call's has the statement and call timeouts (ADR-0023 D105).
    #[tokio::test]
    async fn pg_an_export_s_transaction_carries_the_export_timeout() {
        let config = PostgresConfig::new(pg_url())
            .with_statement_timeout(Duration::from_millis(1234))
            .with_call_timeout(Duration::from_millis(2345))
            .with_export_timeout(Duration::from_millis(4321));
        let pool = config
            .pool_options()
            .connect_with(config.options().unwrap())
            .await
            .unwrap();
        let db = config.db(Schema::new("jf").unwrap(), pool);
        let read = |tx: Tx| async move {
            let mut tx = tx;
            let r: Result<(String, String, String), Fail> = async {
                Ok(sqlx::query_as(
                    "SELECT pg_catalog.current_setting('statement_timeout'), \
                     pg_catalog.current_setting('idle_in_transaction_session_timeout'), \
                     pg_catalog.current_setting('transaction_timeout')",
                )
                .fetch_one(&mut *tx)
                .await?)
            }
            .await;
            (tx, r)
        };
        let whole = db
            .transact_whole("export", Mode::Snapshot, read)
            .await
            .unwrap();
        assert_eq!(whole, ("4321ms".into(), "4321ms".into(), "4321ms".into()));
        let call = db.transact("bounds", Mode::Write, read).await.unwrap();
        assert_eq!(call, ("1234ms".into(), "2345ms".into(), "2345ms".into()));
    }

    /// The `idle_in_transaction_session_timeout` a call sets for its own
    /// transaction ends that transaction: a body that sleeps past it, on
    /// the call's connection, finds the session ended by the server,
    /// 25P03, and the connection is not returned to the pool (review 3129,
    /// P2-2). The call timeout stays at its default, 10 s, so only the
    /// server can have ended it.
    #[tokio::test]
    async fn pg_a_transaction_left_idle_is_ended_by_the_server() {
        let (mut db, pool) = pg_db().await;
        db.idle_timeout = millis(Duration::from_millis(200));
        let got = db
            .transact("idle", Mode::Write, |mut tx| async move {
                let r: Result<(), Fail> = async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    sqlx::query("SELECT 1").execute(&mut *tx).await?;
                    Ok(())
                }
                .await;
                (tx, r)
            })
            .await;
        let e = got.expect_err("a session the server ended is an error");
        assert!(e.to_string().contains("SQLSTATE 25P03"), "{e}");
        assert_eq!((pool.size(), pool.num_idle()), (0, 0));
    }

    /// A `migrate` waits for another holding the migrate lock past its own
    /// lock timeout, and then runs: the lock is taken before the timeout
    /// is set (review 3129, P3). A side connection holds the lock for a
    /// second, five times the 200 ms lock timeout.
    #[tokio::test]
    async fn pg_migrate_waits_for_another_past_the_lock_timeout() {
        let url = pg_url();
        let name = format!("jf_test_{:016x}", rand::random::<u64>());
        let config = PostgresConfig::new(&url)
            .with_schema(&name)
            .with_lock_timeout(Duration::from_millis(200));
        let mut side = PgConnection::connect(&url).await.unwrap();
        let mut held = side.begin().await.unwrap();
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(Schema::new(&name).unwrap().lock(b"migrate"))
            .execute(&mut *held)
            .await
            .unwrap();
        let waiting = tokio::spawn({
            let config = config.clone();
            async move { config.migrate().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished(), "{:?}", waiting.await);
        held.commit().await.unwrap();
        waiting
            .await
            .unwrap()
            .expect("the migrate that waited for the lock ran once it was free");
        config.grant_store().await.unwrap();
    }

    /// The wait for the migrate lock is not idle time: a `migrate` waits
    /// for another past its own migrate timeout, though the idle bound is
    /// set before the lock. A side connection holds the lock for 3 s, and
    /// the migrate timeout is 2 s.
    #[tokio::test]
    async fn pg_migrate_waits_for_another_past_the_migrate_timeout() {
        let url = pg_url();
        let name = format!("jf_test_{:016x}", rand::random::<u64>());
        let mut config = PostgresConfig::new(&url).with_schema(&name);
        config.migrate_timeout = Duration::from_secs(2);
        let mut side = PgConnection::connect(&url).await.unwrap();
        let mut held = side.begin().await.unwrap();
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(Schema::new(&name).unwrap().lock(b"migrate"))
            .execute(&mut *held)
            .await
            .unwrap();
        let waiting = tokio::spawn({
            let config = config.clone();
            async move { config.migrate().await }
        });
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!waiting.is_finished(), "{:?}", waiting.await);
        held.commit().await.unwrap();
        waiting
            .await
            .unwrap()
            .expect("the migrate that waited for the lock ran once it was free");
        config.grant_store().await.unwrap();
    }

    /// `url` with a session default of `statement_timeout` at 500 ms, as a
    /// role or a database can set one, checked on a connection of its own.
    async fn pg_url_with_a_statement_timeout(url: &str) -> String {
        let sep = if url.contains('?') { '&' } else { '?' };
        let short = format!("{url}{sep}options=-c%20statement_timeout%3D500");
        let mut raw = PgConnection::connect(&short).await.unwrap();
        let shown: String =
            sqlx::query_scalar("SELECT pg_catalog.current_setting('statement_timeout')")
                .fetch_one(&mut raw)
                .await
                .unwrap();
        assert_eq!(shown, "500ms");
        short
    }

    /// A `migrate` waits for the migrate lock past a `statement_timeout`
    /// the session starts with, and then runs. A side connection holds the
    /// lock for three times that timeout.
    #[tokio::test]
    async fn pg_migrate_waits_for_another_past_the_session_s_statement_timeout() {
        let url = pg_url();
        let name = format!("jf_test_{:016x}", rand::random::<u64>());
        let config =
            PostgresConfig::new(pg_url_with_a_statement_timeout(&url).await).with_schema(&name);
        let mut side = PgConnection::connect(&url).await.unwrap();
        let mut held = side.begin().await.unwrap();
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(Schema::new(&name).unwrap().lock(b"migrate"))
            .execute(&mut *held)
            .await
            .unwrap();
        let waiting = tokio::spawn({
            let config = config.clone();
            async move { config.migrate().await }
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!waiting.is_finished(), "{:?}", waiting.await);
        held.commit().await.unwrap();
        waiting
            .await
            .unwrap()
            .expect("the migrate that waited for the lock ran once it was free");
        config.grant_store().await.unwrap();
    }

    /// Holding the migrate lock, a statement of `migrate` runs past a
    /// `statement_timeout` the session starts with. The statement is made
    /// long by a side connection holding `schema_version` exclusively for
    /// three times that timeout, under the 5 s lock timeout.
    #[tokio::test]
    async fn pg_a_migrate_statement_runs_past_the_session_s_statement_timeout() {
        let url = pg_url();
        let name = format!("jf_test_{:016x}", rand::random::<u64>());
        let config =
            PostgresConfig::new(pg_url_with_a_statement_timeout(&url).await).with_schema(&name);
        config.migrate().await.unwrap();
        let mut side = PgConnection::connect(&url).await.unwrap();
        let mut held = side.begin().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "LOCK TABLE \"{name}\".schema_version IN ACCESS EXCLUSIVE MODE"
        )))
        .execute(&mut *held)
        .await
        .unwrap();
        let waiting = tokio::spawn(async move { config.migrate().await });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!waiting.is_finished(), "{:?}", waiting.await);
        held.commit().await.unwrap();
        waiting
            .await
            .unwrap()
            .expect("the statement ran to its end once the table was free");
    }

    /// Holding the migrate lock, a `migrate` transaction is ended by the
    /// server at the migrate timeout, before its lock timeout: a side
    /// connection holds `schema_version` exclusively, `migrate` waits on
    /// it with a 10 s lock timeout and a 300 ms migrate timeout, and fails
    /// with 25P04, not 55P03 (the coordinator's addition to review 3129,
    /// P3).
    #[tokio::test]
    async fn pg_a_migrate_holding_the_lock_is_bounded_by_the_migrate_timeout() {
        let url = pg_url();
        let name = format!("jf_test_{:016x}", rand::random::<u64>());
        let mut config = PostgresConfig::new(&url)
            .with_schema(&name)
            .with_lock_timeout(Duration::from_secs(10));
        config.migrate().await.unwrap();
        config.migrate_timeout = Duration::from_millis(300);
        let mut side = PgConnection::connect(&url).await.unwrap();
        let mut held = side.begin().await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!(
            "LOCK TABLE \"{name}\".schema_version IN ACCESS EXCLUSIVE MODE"
        )))
        .execute(&mut *held)
        .await
        .unwrap();
        let started = std::time::Instant::now();
        let e = config
            .migrate()
            .await
            .expect_err("a migrate past its migrate timeout is an error");
        let took = started.elapsed();
        assert!(
            e.to_string().contains("migrate failed: SQLSTATE 25P04"),
            "{e}"
        );
        assert!(took < Duration::from_secs(5), "{took:?}");
        held.rollback().await.unwrap();
    }

    /// A body answering a serialization failure is run again, each time
    /// in a transaction of its own, up to [`ATTEMPTS`], 3, times: twice
    /// and then an answer is that answer, and every attempt failing is
    /// the last failure, after exactly 3 (review 3129, P2-6). A
    /// failure of another kind is not run again.
    #[tokio::test]
    async fn pg_a_serialization_failure_is_run_again_up_to_the_attempts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (db, _pool) = pg_db().await;
        let run = |fails: usize, code: &'static str| {
            let db = &db;
            async move {
                let tries = AtomicUsize::new(0);
                let tries = &tries;
                let got = db
                    .transact("retry", Mode::Write, |mut tx| async move {
                        let n = tries.fetch_add(1, Ordering::SeqCst) + 1;
                        let r: Result<i32, Fail> = async {
                            let one: i32 =
                                sqlx::query_scalar("SELECT 1").fetch_one(&mut *tx).await?;
                            if n <= fails {
                                return Err(coded(Some(code)));
                            }
                            Ok(one)
                        }
                        .await;
                        (tx, r)
                    })
                    .await;
                (got, tries.load(Ordering::SeqCst))
            }
        };
        // Three, written out: a mutant of `ATTEMPTS` is to fail here.
        let (got, tries) = run(2, "40001").await;
        assert_eq!((got.ok(), tries), (Some(1), 3));
        let (got, tries) = run(3, "40P01").await;
        let e = got.expect_err("every attempt failed");
        assert!(e.to_string().contains("SQLSTATE 40P01"), "{e}");
        assert_eq!(tries, 3);
        let (got, tries) = run(1, "23505").await;
        assert!(got.is_err());
        assert_eq!(tries, 1, "a failure of another kind is not run again");
    }

    /// The `transaction_timeout` a call sets for its own transaction ends
    /// that transaction: a statement running past it, with the statement
    /// timeout at its default, 5 s, finds the session ended by the
    /// server, 25P04 (review 3129, P2-2).
    #[tokio::test]
    async fn pg_a_transaction_open_too_long_is_ended_by_the_server() {
        let (mut db, pool) = pg_db().await;
        db.transaction_timeout = millis(Duration::from_millis(200));
        let got = db
            .transact("open", Mode::Write, |mut tx| async move {
                let r: Result<(), Fail> = async {
                    sqlx::query("SELECT pg_catalog.pg_sleep(1)")
                        .execute(&mut *tx)
                        .await?;
                    Ok(())
                }
                .await;
                (tx, r)
            })
            .await;
        let e = got.expect_err("a session the server ended is an error");
        assert!(e.to_string().contains("SQLSTATE 25P04"), "{e}");
        assert_eq!((pool.size(), pool.num_idle()), (0, 0));
    }

    /// A fresh schema at `JANIFORM_POSTGRES_URL` as the janiform at
    /// `version` made it: the tables and rows of every version up to it,
    /// recording it and version 1's floor. Answers the config onto it.
    async fn pg_made_at(version: i32) -> PostgresConfig {
        let url = pg_url();
        let name = format!("jf_test_{:016x}", rand::random::<u64>());
        let schema = Schema::new(&name).unwrap();
        let mut conn = PgConnection::connect(&url).await.unwrap();
        sqlx::raw_sql(schema.sql("CREATE SCHEMA $S"))
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::raw_sql(schema.sql(schema::VERSION_TABLE))
            .execute(&mut conn)
            .await
            .unwrap();
        for v in &schema::VERSIONS[..usize::try_from(version).unwrap()] {
            for statement in v.statements {
                sqlx::raw_sql(schema.sql(statement))
                    .execute(&mut conn)
                    .await
                    .unwrap();
            }
        }
        sqlx::query(
            schema.sql("INSERT INTO $S.schema_version (id, version, floor) VALUES (1, $1, 1)"),
        )
        .bind(version)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        PostgresConfig::new(url)
            .with_schema(name)
            .with_max_connections(2)
    }

    /// A schema at version 1 is refused by every store and names
    /// `migrate`, which records the latest version with its floor, 5, and
    /// keeps what the schema held; then the new stores run on it
    /// (ADR-0021 D91, "What proves it").
    #[tokio::test]
    async fn pg_a_schema_at_version_1_migrates_to_the_latest_and_keeps_what_it_held() {
        use crate::keys::{KeyRing, KeyState, SigningKey};
        use crate::{PolicyStore as _, SigningKeyStore as _};
        let config = pg_made_at(1).await;
        // A ring the version-1 schema held, written as version 1's store
        // writes it, so the migration is seen to keep a row and not only
        // the empty one (review 3222).
        let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let keys = KeyRing::checked(
            7,
            vec![
                SigningKey::new([0xa0; 32], t, KeyState::Current { since: t }),
                SigningKey::new([0x01; 32], t, KeyState::Retired { at: t }),
            ],
        )
        .expect("one Current, distinct seeds");
        {
            let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
            sqlx::query(
                Schema::new(&config.schema)
                    .unwrap()
                    .sql("UPDATE $S.key_ring SET generation = 7, ring = $1 WHERE id = 1"),
            )
            .bind(serde_json::to_string(&keys).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
            conn.close().await.unwrap();
        }
        for got in [
            config.grant_store().await.map(|_| ()).unwrap_err(),
            config.signing_key_store().await.map(|_| ()).unwrap_err(),
            config.session_store().await.map(|_| ()).unwrap_err(),
            config.policy_store().await.map(|_| ()).unwrap_err(),
        ] {
            assert!(
                matches!(got, PostgresError::Behind { version: 1, .. }),
                "{got:?}"
            );
        }
        config.migrate().await.unwrap();
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        let recorded: (i32, i32) = sqlx::query_as(
            Schema::new(&config.schema)
                .unwrap()
                .sql("SELECT version, floor FROM $S.schema_version"),
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(recorded, (POSTGRES_SCHEMA_VERSION, 5));
        assert_eq!(
            config
                .signing_key_store()
                .await
                .unwrap()
                .load()
                .await
                .unwrap(),
            keys
        );
        let got = config.policy_store().await.unwrap().current().await;
        assert!(
            matches!(got, Err(crate::PolicyStoreError::Empty)),
            "{got:?}"
        );
        config.session_store().await.unwrap();
    }

    /// The grant and key stores on a schema made at version 1 and migrated
    /// to the latest version each pass their contract, the restart case
    /// included: no later version takes anything version 1's stores read or
    /// write (ADR-0021 D91, "What proves it").
    #[tokio::test]
    async fn pg_the_version_1_contracts_pass_on_a_migrated_schema() {
        async fn migrated() -> Result<PostgresConfig, PostgresError> {
            let config = pg_made_at(1).await;
            case_schemas::opened(&pg_url(), &config.schema).await;
            config.migrate().await?;
            Ok(config)
        }
        async fn grants(
            config: &PostgresConfig,
        ) -> Result<[Arc<dyn crate::GrantStore>; 2], PostgresError> {
            let caps = |s: PostgresGrantStore| {
                Arc::new(
                    s.with_caps(6, 5)
                        .with_principal_code_cap(3)
                        .with_principal_total_code_cap(4),
                ) as Arc<dyn crate::GrantStore>
            };
            Ok([
                caps(config.grant_store().await?),
                caps(config.grant_store().await?),
            ])
        }
        async fn keys(
            config: &PostgresConfig,
        ) -> Result<[Arc<dyn crate::SigningKeyStore>; 2], PostgresError> {
            let a: Arc<dyn crate::SigningKeyStore> = Arc::new(config.signing_key_store().await?);
            let b: Arc<dyn crate::SigningKeyStore> = Arc::new(config.signing_key_store().await?);
            Ok([a, b])
        }
        let caps = crate::ContractCaps {
            codes_per_client: 6,
            codes_per_principal: 3,
            codes_per_principal_total: 4,
            grants: 5,
        };
        let got = crate::grant_store_contract(
            || async {
                let config = migrated().await?;
                let handles = grants(&config).await?;
                Ok::<_, PostgresError>(
                    crate::ContractStores::new(handles)
                        .with_reopen(move || async move { grants(&config).await }),
                )
            },
            caps,
        )
        .await;
        assert_eq!(got, Ok(crate::ContractRun { not_run: vec![] }));
        let got = crate::signing_key_store_contract(|| async {
            let config = migrated().await?;
            let handles = keys(&config).await?;
            Ok::<_, PostgresError>(
                crate::ContractStores::new(handles)
                    .with_reopen(move || async move { keys(&config).await }),
            )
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

    /// The people the version-3 cases keep sessions for: plain ids, ids
    /// that hold a NUL and non-ASCII text, empty ids, and an issuer longer
    /// than 255 bytes, whose length takes two bytes of the eight.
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

    /// The person digest Postgres computes in SQL, with the expression
    /// version 3 fills the column with, is byte for byte the one Rust
    /// computes (`sql_encode::person_key`), the grant store's key of the
    /// same principal, and the independent oracle's, for every id shape
    /// the version-3 cases use.
    #[tokio::test]
    async fn pg_person_key_in_sql_is_the_rust_one() {
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        for (issuer, subject) in people() {
            let got: Vec<u8> = sqlx::query_scalar(AssertSqlSafe(format!(
                "SELECT {} FROM (SELECT $1::bytea AS issuer, $2::bytea AS subject) AS t",
                schema::PERSON_KEY_SQL
            )))
            .bind(issuer.as_bytes())
            .bind(subject.as_bytes())
            .fetch_one(&mut conn)
            .await
            .unwrap();
            let rust = crate::sql_encode::person_key(issuer.as_bytes(), subject.as_bytes());
            assert_eq!(got, rust, "{issuer:?} {subject:?}");
            assert_eq!(got, person_oracle(issuer.as_bytes(), subject.as_bytes()));
            assert_eq!(got, grants::principal_key(&issuer, &subject));
        }
        conn.close().await.unwrap();
    }

    /// Writes a session of `issuer` and `subject` under the digest of
    /// `name` as version 2's store writes one, with the statement it runs:
    /// no person digest.
    async fn pg_save_as_version_2(
        conn: &mut PgConnection,
        schema: &Schema,
        name: &str,
        issuer: &str,
        subject: &str,
    ) {
        sqlx::query(schema.sql(
            "INSERT INTO $S.sessions \
             (digest, issuer, subject, expires_s, expires_ns, auth_s, auth_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (digest) DO UPDATE SET \
             issuer = EXCLUDED.issuer, subject = EXCLUDED.subject, \
             expires_s = EXCLUDED.expires_s, expires_ns = EXCLUDED.expires_ns, \
             auth_s = EXCLUDED.auth_s, auth_ns = EXCLUDED.auth_ns",
        ))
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

    async fn pg_found(
        store: &PostgresSessionStore,
        issuer: &str,
        subject: &str,
    ) -> std::collections::HashSet<crate::SessionDigest> {
        crate::SessionStore::sessions_of(
            store,
            &crate::IssuerId::new(issuer),
            &crate::SubjectId::new(subject),
        )
        .await
        .unwrap()
        .into_iter()
        .collect()
    }

    fn pg_digests(names: &[&str]) -> std::collections::HashSet<crate::SessionDigest> {
        names
            .iter()
            .map(|n| crate::SessionDigest::of(&crate::SessionId::new(*n)))
            .collect()
    }

    /// A session row's issuer, subject and person digest, as stored.
    type PersonRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

    /// A schema at version 2 holding sessions as version 2 wrote them is
    /// refused by the session store until `migrate` brings it through
    /// version 3 to the latest, with version 3's floor; the migration's SQL
    /// gives every session the
    /// person digest of its own issuer and subject, as the independent
    /// oracle and Rust compute it; the lookup then finds each person's
    /// sessions, and each still loads as it was (ADR-0021 D90, D91).
    #[tokio::test]
    async fn pg_a_schema_at_version_2_migrates_to_3_and_its_sessions_get_their_person() {
        let config = pg_made_at(2).await;
        let schema = Schema::new(&config.schema).unwrap();
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        for (i, (issuer, subject)) in people().iter().enumerate() {
            for n in 0..2 {
                pg_save_as_version_2(&mut conn, &schema, &format!("p{i}-{n}"), issuer, subject)
                    .await;
            }
        }
        let e = config.session_store().await.map(|_| ()).unwrap_err();
        assert!(
            matches!(e, PostgresError::Behind { version: 2, .. }),
            "{e:?}"
        );
        config.migrate().await.unwrap();
        let recorded: (i32, i32) =
            sqlx::query_as(schema.sql("SELECT version, floor FROM $S.schema_version"))
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(recorded, (POSTGRES_SCHEMA_VERSION, 5));
        let rows: Vec<PersonRow> =
            sqlx::query_as(schema.sql("SELECT issuer, subject, person_h FROM $S.sessions"))
                .fetch_all(&mut conn)
                .await
                .unwrap();
        assert_eq!(rows.len(), 2 * people().len());
        for (issuer, subject, person) in rows {
            let want = person_oracle(&issuer, &subject);
            assert_eq!(person.as_ref(), Some(&want), "{issuer:?} {subject:?}");
            assert_eq!(
                want,
                crate::sql_encode::person_key(&issuer, &subject),
                "Rust and the migration's SQL"
            );
        }
        conn.close().await.unwrap();
        let sessions = config.session_store().await.unwrap();
        for (i, (issuer, subject)) in people().iter().enumerate() {
            let (a, b) = (format!("p{i}-0"), format!("p{i}-1"));
            assert_eq!(
                pg_found(&sessions, issuer, subject).await,
                pg_digests(&[&a, &b]),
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
    }

    /// The lookup by person takes the person digest only for candidates:
    /// two rows written straight to the table under the person digest of
    /// the person looked up, one of another issuer with the same subject
    /// and one of the same issuer with another subject, are not answered;
    /// only the row of that issuer and subject is (ADR-0021 D91; review
    /// 3233).
    #[tokio::test]
    async fn pg_the_lookup_answers_no_row_that_has_the_person_s_digest_and_not_their_ids() {
        let config = pg_made_at(2).await;
        config.migrate().await.unwrap();
        let schema = Schema::new(&config.schema).unwrap();
        let (issuer, subject) = ("https://idp.test", "alice");
        let person = person_oracle(issuer.as_bytes(), subject.as_bytes());
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        for (name, row_issuer, row_subject) in [
            ("genuine", issuer, subject),
            ("other-issuer", "https://other.test", subject),
            ("other-subject", issuer, "mallory"),
        ] {
            sqlx::query(schema.sql(
                "INSERT INTO $S.sessions \
                 (digest, issuer, subject, person_h, expires_s, expires_ns, auth_s, auth_ns) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            ))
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
            .execute(&mut conn)
            .await
            .unwrap();
        }
        conn.close().await.unwrap();
        let sessions = config.session_store().await.unwrap();
        assert_eq!(
            pg_found(&sessions, issuer, subject).await,
            pg_digests(&["genuine"])
        );
    }

    // ----- The pending store (ADR-0024), version 4 -----

    /// The pending store agrees with the model on every generated sequence
    /// of calls, ticks and races, answer by answer and, after every step,
    /// row by row, as the memory and SQLite stores do (ADR-0024, "The
    /// model"). The store is on a `ManualClock` the model test advances,
    /// which only janiform's own tests can give it, so the run is here. Its
    /// pool holds two connections, so the two calls of a race run on two
    /// connections at once. It runs 64 sequences, as the SQLite store's
    /// run does: each step is a dozen transactions.
    #[test]
    fn pg_the_pending_store_agrees_with_the_model() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let config = rt.block_on(pg_made_at(POSTGRES_SCHEMA_VERSION));
        let db = rt.block_on(config.connect()).unwrap();
        let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let clock = Arc::new(crate::ManualClock::new(t));
        let pending = pending::PostgresPendingStore::with_clock(db, clock.clone()).with_caps(
            crate::pending_model::LOGIN_CAP,
            crate::pending_model::AUTHORIZATION_CAP,
        );
        crate::pending_model::agrees_with_the_model_in(&rt, Arc::new(pending), clock, 64).unwrap();
    }

    /// A schema at version 3 holding a session and a key ring is refused by
    /// every store until `migrate` brings it to the latest version, with
    /// version 5's floor; the session and the ring are then as they were, the
    /// pending table is empty, and the pending store runs on it (ADR-0024,
    /// Consequences; ADR-0021 D91).
    #[tokio::test]
    async fn pg_a_schema_at_version_3_migrates_to_the_latest_and_keeps_what_it_held() {
        use crate::keys::{KeyRing, KeyState, SigningKey};
        use crate::{PendingStore as _, SessionStore as _, SigningKeyStore as _};
        let config = pg_made_at(3).await;
        let schema = Schema::new(&config.schema).unwrap();
        let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let keys = KeyRing::checked(
            3,
            vec![SigningKey::new(
                [0xb0; 32],
                t,
                KeyState::Current { since: t },
            )],
        )
        .expect("one Current");
        let session = crate::SessionRecord {
            digest: crate::SessionDigest::of(&crate::SessionId::new("v3-session")),
            issuer: crate::IssuerId::new("https://idp.test"),
            subject: crate::SubjectId::new("alice"),
            expires_at: t + Duration::from_secs(3600),
            auth_time: Some(t),
        };
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        // The schema floor version 3 records, as a version-3 janiform made it.
        sqlx::query(schema.sql("UPDATE $S.schema_version SET floor = 3"))
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(schema.sql("UPDATE $S.key_ring SET generation = 3, ring = $1 WHERE id = 1"))
            .bind(serde_json::to_string(&keys).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        let row = crate::sql_encode::session_columns(&session).unwrap();
        sqlx::query(schema.sql(
            "INSERT INTO $S.sessions \
             (digest, issuer, subject, person_h, expires_s, expires_ns, auth_s, auth_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        ))
        .bind(row.digest)
        .bind(row.issuer)
        .bind(row.subject)
        .bind(row.person.as_slice())
        .bind(row.expires.0)
        .bind(row.expires.1)
        .bind(row.auth.0)
        .bind(row.auth.1)
        .execute(&mut conn)
        .await
        .unwrap();
        for got in [
            config.session_store().await.map(|_| ()).unwrap_err(),
            config.signing_key_store().await.map(|_| ()).unwrap_err(),
            config.pending_store().await.map(|_| ()).unwrap_err(),
        ] {
            assert!(
                matches!(got, PostgresError::Behind { version: 3, .. }),
                "{got:?}"
            );
        }
        config.migrate().await.unwrap();
        let recorded: (i32, i32) =
            sqlx::query_as(schema.sql("SELECT version, floor FROM $S.schema_version"))
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(recorded, (POSTGRES_SCHEMA_VERSION, 5));
        let pending_rows: i64 = sqlx::query_scalar(schema.sql("SELECT count(*) FROM $S.pending"))
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(pending_rows, 0);
        conn.close().await.unwrap();
        assert_eq!(
            config
                .signing_key_store()
                .await
                .unwrap()
                .load()
                .await
                .unwrap(),
            keys
        );
        assert_eq!(
            config
                .session_store()
                .await
                .unwrap()
                .load(session.digest)
                .await
                .unwrap(),
            Some(session)
        );
        let pending = config.pending_store().await.unwrap();
        let key = crate::PendingKey::of(crate::PendingKind::Login, "after-migrate");
        let login = crate::PendingRow::Login(crate::PendingLogin {
            nonce: crate::PendingSecret::new("n"),
            verifier: crate::PendingSecret::new("v"),
            authorization: None,
        });
        assert_eq!(
            pending
                .put(key, login.clone(), Duration::from_secs(600))
                .await
                .unwrap(),
            crate::PendingPut::Created
        );
        assert_eq!(
            pending.take(key).await.unwrap(),
            crate::PendingTake::Taken(login)
        );
    }

    /// A schema at version 5 migrates to the latest with its floor, 5, and
    /// the Postgres store then forgets the expired as the shipped stores
    /// do, on two pools (janiform#123; ADR-0021 D91).
    #[tokio::test]
    async fn pg_a_schema_at_version_5_migrates_and_a_save_forgets_expired_sessions() {
        let config = pg_made_at(5).await;
        let schema = Schema::new(&config.schema).unwrap();
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        // The floor version 5 records, as a version-5 janiform made it.
        sqlx::query(schema.sql("UPDATE $S.schema_version SET floor = 5"))
            .execute(&mut conn)
            .await
            .unwrap();
        let got = config.session_store().await.map(|_| ()).unwrap_err();
        assert!(
            matches!(got, PostgresError::Behind { version: 5, .. }),
            "{got:?}"
        );
        config.migrate().await.unwrap();
        let recorded: (i32, i32) =
            sqlx::query_as(schema.sql("SELECT version, floor FROM $S.schema_version"))
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(recorded, (POSTGRES_SCHEMA_VERSION, 5));
        crate::session::contract::a_save_forgets_the_oldest_expired([
            std::sync::Arc::new(config.session_store().await.unwrap()),
            std::sync::Arc::new(config.session_store().await.unwrap()),
        ])
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    /// A save skips an expired session another transaction holds, and does
    /// not wait for it; a later save forgets it (janiform#123).
    #[tokio::test]
    async fn pg_a_save_does_not_wait_for_an_expired_session_another_call_holds() {
        use crate::SessionStore as _;
        let config = pg_made_at(5).await;
        config.migrate().await.unwrap();
        let schema = Schema::new(&config.schema).unwrap();
        let store = config.session_store().await.unwrap();
        let at = |secs| std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let rec = |name: &str, expires_at| crate::SessionRecord {
            digest: crate::SessionDigest::of(&crate::SessionId::new(name)),
            subject: crate::SubjectId::new("erin"),
            issuer: crate::IssuerId::new("https://idp.test"),
            expires_at,
            auth_time: None,
        };
        let (old, new) = (rec("old", at(1_000)), rec("new", at(9_000)));
        store.save(old.clone(), at(0)).await.unwrap();
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        let mut held = conn.begin().await.unwrap();
        sqlx::query(schema.sql("SELECT 1 FROM $S.sessions WHERE digest = $1 FOR UPDATE"))
            .bind(old.digest.as_bytes().as_slice())
            .execute(&mut *held)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), store.save(new.clone(), at(5_000)))
            .await
            .expect("the save waited for a row another call holds")
            .unwrap();
        assert_eq!(store.load(old.digest).await.unwrap(), Some(old.clone()));
        held.rollback().await.unwrap();
        store.save(new, at(5_000)).await.unwrap();
        assert_eq!(store.load(old.digest).await.unwrap(), None);
        conn.close().await.unwrap();
    }

    /// A schema at version 4 holding a pending login and a pending
    /// authorization is refused by every store until `migrate` brings it
    /// to the latest version, with version 5's floor. The login is then taken as it was
    /// put. The authorization has no creation time, which nothing on the
    /// row can supply, so its take is an error and it stays held, to die
    /// at its `expires_at` like any row (ADR-0021 D91; ADR-0024 Q4; D18b).
    #[tokio::test]
    async fn pg_a_schema_at_version_4_migrates_and_a_pending_authorization_with_no_creation_time_is_refused(
    ) {
        use crate::{PendingKey, PendingKind, PendingStore as _, PendingTake};
        let config = pg_made_at(4).await;
        let schema = Schema::new(&config.schema).unwrap();
        let login = crate::PendingRow::Login(crate::PendingLogin {
            nonce: crate::PendingSecret::new("nonce-held-at-4"),
            verifier: crate::PendingSecret::new("verifier-held-at-4"),
            authorization: None,
        });
        let login_key = PendingKey::of(PendingKind::Login, "held-at-4");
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
            created: std::time::SystemTime::UNIX_EPOCH,
            principal: None,
            stale: false,
            document: None,
        });
        let authorization_key = PendingKey::of(PendingKind::Authorization, "held-at-4");
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        // The schema floor version 4 records, as a version-4 janiform made
        // it, and each row as one wrote it: no creation time.
        sqlx::query(schema.sql("UPDATE $S.schema_version SET floor = 3"))
            .execute(&mut conn)
            .await
            .unwrap();
        let alive = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3_600;
        for (key, row) in [(login_key, &login), (authorization_key, &authorization)] {
            sqlx::query(schema.sql(
                "INSERT INTO $S.pending (kind, key, issuer, subject, stale, fields, \
                 expires_s, expires_ns) VALUES ($1, $2, NULL, NULL, false, $3, $4, 0)",
            ))
            .bind(i16::try_from(crate::sql_encode::pending::kind_column(key.kind())).unwrap())
            .bind(key.digest().as_slice())
            .bind(crate::sql_encode::pending::fields(row))
            .bind(i64::try_from(alive).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        }
        let got = config.pending_store().await.map(|_| ()).unwrap_err();
        assert!(
            matches!(got, PostgresError::Behind { version: 4, .. }),
            "{got:?}"
        );
        config.migrate().await.unwrap();
        let recorded: (i32, i32) =
            sqlx::query_as(schema.sql("SELECT version, floor FROM $S.schema_version"))
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(recorded, (POSTGRES_SCHEMA_VERSION, 5));
        let pending = config.pending_store().await.unwrap();
        assert_eq!(
            pending.take(login_key).await.unwrap(),
            PendingTake::Taken(login),
            "the control"
        );
        assert!(pending.take(authorization_key).await.is_err());
        let held: i64 = sqlx::query_scalar(
            schema.sql("SELECT count(*) FROM $S.pending WHERE kind = 1 AND created_s IS NULL"),
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(held, 1);
        conn.close().await.unwrap();
    }

    // ----- Version 8: the workspace store's tables (ADR-0030; ADR-0021 D91) -----

    /// The columns of every table in `schema` whose name is not in
    /// `without`, in their order.
    async fn pg_columns(
        conn: &mut PgConnection,
        schema: &Schema,
        without: &[&str],
    ) -> Vec<(String, String, String)> {
        sqlx::query_as(
            "SELECT table_name::text, column_name::text, data_type::text \
             FROM information_schema.columns \
             WHERE table_schema = $1 AND NOT table_name = ANY($2) \
             ORDER BY table_name, ordinal_position",
        )
        .bind(&schema.name)
        .bind(without)
        .fetch_all(&mut *conn)
        .await
        .unwrap()
    }

    /// A schema at version 7 holding a key ring is refused until `migrate`,
    /// which changes nothing it held, adds version 8's tables, empty but for
    /// everyone's generation, and keeps version 5's floor. It is so in a build
    /// without the feature `workspaces` too (ADR-0021 D91; ADR-0030 D137).
    #[tokio::test]
    async fn pg_a_schema_at_version_7_migrates_to_8_and_keeps_what_it_held() {
        use crate::keys::{KeyRing, KeyState, SigningKey};
        use crate::SigningKeyStore as _;
        let config = pg_made_at(7).await;
        let schema = Schema::new(&config.schema).unwrap();
        let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let current = SigningKey::new([0xc0; 32], t, KeyState::Current { since: t });
        let held = KeyRing::checked(3, vec![current]).expect("one Current");
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        // The floor version 7 records, as a version-7 janiform made it.
        sqlx::query(schema.sql("UPDATE $S.schema_version SET floor = 5"))
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(schema.sql("UPDATE $S.key_ring SET generation = 3, ring = $1 WHERE id = 1"))
            .bind(serde_json::to_string(&held).unwrap())
            .execute(&mut conn)
            .await
            .unwrap();
        let made: Vec<&str> = schema::V8
            .iter()
            .filter_map(|s| {
                s.strip_prefix("CREATE TABLE $S.")?
                    .split_whitespace()
                    .next()
            })
            .collect();
        let before = pg_columns(&mut conn, &schema, &[]).await;
        let e = config.signing_key_store().await.map(|_| ()).unwrap_err();
        assert!(
            matches!(e, PostgresError::Behind { version: 7, .. }),
            "{e:?}"
        );
        config.migrate().await.unwrap();
        let recorded: (i32, i32) =
            sqlx::query_as(schema.sql("SELECT version, floor FROM $S.schema_version"))
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(recorded, (8, 5));
        assert_eq!(pg_columns(&mut conn, &schema, &made).await, before);
        for table in made {
            let rows: i64 =
                sqlx::query_scalar(schema.sql(&format!("SELECT count(*) FROM $S.{table}")))
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
            assert_eq!(rows, i64::from(table == "everyones_generation"), "{table}");
        }
        conn.close().await.unwrap();
        let keys = config.signing_key_store().await.unwrap();
        assert_eq!(keys.load().await.unwrap(), held);
    }

    /// The SQLSTATE `sql` is refused with, or `None` when it ran.
    async fn pg_code_of(conn: &mut PgConnection, sql: AssertSqlSafe<String>) -> Option<String> {
        let e = sqlx::raw_sql(sql).execute(&mut *conn).await.err()?;
        let e = e.as_database_error().expect("Postgres refused it");
        Some(e.code().expect("with a code").into_owned())
    }

    /// The receipts' table itself refuses a `NULL` in any of the five values,
    /// a target that is neither a person nor everyone, everyone with an issuer
    /// or a subject, and a second receipt under one digest. The person whose
    /// issuer and subject are both empty is a target of their own beside
    /// everyone (ADR-0030 D140).
    #[tokio::test]
    async fn pg_the_receipts_table_refuses_half_a_key() {
        let config = pg_made_at(8).await;
        let schema = Schema::new(&config.schema).unwrap();
        let mut conn = PgConnection::connect(&pg_url()).await.unwrap();
        let insert = |digest: usize, key: [&str; 5]| {
            schema.sql(&format!(
                "INSERT INTO $S.event_receipts (receipt_h, source, event_id, target_kind, \
                 issuer, subject, expires_s, expires_ns) VALUES ('\\x{digest:02x}', {}, 1, 0)",
                key.join(", ")
            ))
        };
        let bob = ["'\\xaa'", "'\\x01'", "0", "'\\xbb'", "'\\xcc'"];
        let nameless = ["'\\xaa'", "'\\x01'", "0", "''", "''"];
        let everyone = ["'\\xaa'", "'\\x01'", "1", "''", "''"];
        for (n, key) in [bob, nameless, everyone].into_iter().enumerate() {
            assert_eq!(pg_code_of(&mut conn, insert(n, key)).await, None, "{key:?}");
        }
        let (unique, null, check) = ("23505", "23502", "23514");
        let again = pg_code_of(&mut conn, insert(0, bob)).await;
        assert_eq!(again.as_deref(), Some(unique));
        for i in 0..5 {
            let mut key = bob;
            key[i] = "NULL";
            let got = pg_code_of(&mut conn, insert(9, key)).await;
            assert_eq!(got.as_deref(), Some(null), "{key:?}");
        }
        let mut neither = bob;
        neither[2] = "2";
        let mut with_issuer = everyone;
        with_issuer[3] = "'\\xbb'";
        let mut with_subject = everyone;
        with_subject[4] = "'\\xcc'";
        for key in [neither, with_issuer, with_subject] {
            let got = pg_code_of(&mut conn, insert(9, key)).await;
            assert_eq!(got.as_deref(), Some(check), "{key:?}");
        }
        conn.close().await.unwrap();
    }

    /// The database's clock, read as two columns, is `now()` to the
    /// microsecond: one call's reading is within a second of the machine's,
    /// its nanoseconds are a whole number of microseconds below a second,
    /// and two readings in one transaction are equal (ADR-0024 Q2).
    #[tokio::test]
    async fn pg_the_pending_store_reads_now_in_the_call_s_transaction() {
        let (db, _pool) = pg_db().await;
        let (a, b) = db
            .transact("now", Mode::Write, |mut tx| async move {
                let r: Result<_, Fail> = async {
                    let a = pending::now_for_tests(&mut tx).await?;
                    pg_sleep(&mut tx, 20).await?;
                    let b = pending::now_for_tests(&mut tx).await?;
                    Ok((a, b))
                }
                .await;
                (tx, r)
            })
            .await
            .unwrap();
        assert_eq!(a, b, "one transaction, one now()");
        assert!(
            (0..1_000_000_000).contains(&a.1) && a.1 % 1000 == 0,
            "{a:?}"
        );
        let machine = crate::sql_encode::split(std::time::SystemTime::now()).unwrap();
        assert!((machine.0 - a.0).abs() <= 1, "{a:?} against {machine:?}");
    }

    /// The pending store's clock is the database's `now()` but in
    /// janiform's own tests: its `clock` field is private and holds
    /// `None` from `new`; the one place that puts a clock in it,
    /// `with_clock`, the one `fn` whose signature takes an `Arc<dyn
    /// Clock>`, is under `#[cfg(test)]`; and the constructor a host
    /// reaches, `PostgresConfig::pending_store`, names no clock (ADR-0024
    /// Q2: "a deployment never does so").
    #[test]
    fn the_pending_store_s_clock_is_set_only_in_janiform_s_tests() {
        let source = include_str!("postgres/pending.rs");
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        let fields: Vec<&str> = lines
            .iter()
            .copied()
            .skip_while(|l| *l != "pub struct PostgresPendingStore {")
            .skip(1)
            .take_while(|l| *l != "}")
            .filter(|l| !l.starts_with("//"))
            .collect();
        assert!(
            fields.contains(&"clock: Option<Arc<dyn Clock>>,"),
            "the store's fields, found: {fields:?}"
        );
        for line in &fields {
            assert!(!line.starts_with("pub"), "a field visible outside: {line}");
        }
        assert_eq!(source.matches("clock: Some(").count(), 1);
        let setters: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains("fn ") && l.contains("Arc<dyn Clock>"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(setters.len(), 1, "{setters:?}");
        let setter = setters[0];
        assert!(lines[setter].starts_with("pub(super) fn with_clock("));
        assert_eq!(lines[setter - 1], "#[cfg(test)]");
        let some = lines
            .iter()
            .position(|l| *l == "clock: Some(clock),")
            .unwrap();
        let next_fn = lines[setter + 1..]
            .iter()
            .position(|l| l.contains("fn "))
            .map_or(lines.len(), |i| setter + 1 + i);
        assert!(
            setter < some && some < next_fn,
            "Some(clock) outside with_clock"
        );
        let constructor: String = include_str!("postgres.rs")
            .lines()
            .skip_while(|l| !l.contains("pub async fn pending_store("))
            .take(3)
            .collect();
        assert!(constructor.contains("PostgresPendingStore::new(self.connect().await?)"));
        assert!(!constructor.contains("Clock"), "{constructor}");
    }

    async fn pg_sleep(tx: &mut PgConnection, millis: u32) -> Result<(), Fail> {
        sqlx::query("SELECT pg_catalog.pg_sleep($1::float8 / 1000)")
            .bind(f64::from(millis))
            .execute(&mut *tx)
            .await?;
        Ok(())
    }
}
