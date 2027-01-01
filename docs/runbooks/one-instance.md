# Runbook: one instance, janiform's own issuer

**Status: only its store section is written.** This page will describe
one instance of a host application running janiform's authorization
server. So far it holds what an integrator and an operator need to know
about the embedded SQLite store (#72; ADR-0019), built behind the
`sqlite` feature, which is on by default (D78): a host that depends on
janiform with `default-features = false` does not have it. Where this
page and an ADR disagree, the ADR is right and this page is stale.

## The SQLite store

**What it is.** `SqliteConfig::new(path).open()` opens one file, and
the `SqliteStore` it answers hands out a `GrantStore`
(`grant_store()`), a `SigningKeyStore` (`signing_key_store()`), a
`SessionStore` (`session_store()`), a `PolicyStore`
(`policy_store()`) and a `PendingStore` (`pending_store()`), all on the
file's one connection. It is for one
instance: a host with more than one uses the Postgres store
([multi-instance.md](multi-instance.md)). After a restart, grants,
refresh tokens, revocations, consents, signing keys, browser sessions
and the policies in force are all kept (ADR-0021 D90), and so are
pending logins and authorizations still within `LOGIN_TTL` (ADR-0024).
A host gives `Janiform::new` the session store, the check the policy
store and `with_pending_store` the pending store to use them; one that
keeps its own session, policy or pending store keeps it, and a handle
given no pending store keeps pending state in memory, lost on restart.

**Pending logins and authorizations.** The pending store
(`SqliteStore::pending_store`, `src/sqlite.rs:677`) holds each sign-in
between `/login` and its callback, and each authorization between
`/authorize` and its consent answer, in the `pending` table, under its
kind and a SHA-256 digest: of the login's `state`, or of the
authorization's issuer and id together, never the bearer value
(ADR-0024 Q4; `PendingKey` in `src/pending.rs`).
Every call removes the rows whose lifetime has passed, on the machine's
clock (Q2). At most `MAX_PENDING_LOGINS` and
`MAX_PENDING_AUTHORIZATIONS` (10,000 each) are held at once, until
`SqlitePendingStore::with_caps` sets others (Q1); at the cap `/login`
and `/authorize` answer 503.

**Sessions.** A session is kept under the SHA-256 of its id, never the
id, which is the session cookie: the file and its backups hold no
working cookie (ADR-0021 D92). A session is kept until it is revoked
(logout), replaced or forgotten: each sign-in deletes up to 100 sessions
60 s or more past their expiry, the oldest first, so a backlog drains
over the next sign-ins; with no sign-ins nothing is deleted. Every authenticated
request loads its session, and takes its turn on the one connection
with every other call. `Janiform::end_sessions(actor, issuer, subject)`
ends every session of one person and writes its audit record;
`revoke_subject` does not end them (see [multi-instance.md, "Revoke a person"](multi-instance.md#revoke-a-person)).

**Policies.** The file holds the two Cedar sources of the set in force,
and a generation. `PolicyStore::replace(set)` on a store from
`policy_store()` puts a set in force, through a handle that holds the
probes (`with_probes`), since each `policy_store()` call makes a new
handle with none;
until the first one, `current()` answers `PolicyStoreError::Empty` and
every check makes no decision, so a host puts its set in force at
first start. Every check reads the generation, one call on the
connection, and parses the sources again only when it has moved. A
handle's probes (`with_probes`) gate the replacements made through it.

**Workspaces.** With the feature `workspaces`, `workspace_store()` gives a
`WorkspaceStore` (ADR-0030) on the same connection. No part of janiform uses
it yet. It keeps each member's and each blocked person's issuer and subject,
the label someone gave them, and a history that stays after a workspace is
deleted. An invitation is kept under the SHA-256 of its secret, never the
secret. **`Janiform::export` carries none of this, and says so:** once the file
holds a workspace, a deleted one included, an export fails with
`ExportError::WorkspacesLeftOut`. Back the workspaces up with a copy of the file,
taken with janiform stopped (below). To export the rest without them, call
`ExportScope::without_workspaces()`. The app's own code may wrap a store: then
the wrapper has to forward `holds_workspaces`, or the export leaves them out with
no word. The same happens if the workspaces are in a file that holds none of the
grant, key, session and policy stores.

**One holder.** The open takes SQLite's exclusive lock and holds it
until `close()`. A second janiform on the same file, the `sqlite3`
shell, or a backup tool that opens the file, is refused at its open
(`SqliteError::HeldElsewhere`). So:

- start one instance per file; a copy of the file is another store, and
  two instances on two copies diverge without a sound;
- keep the file on a local disk of one host. The lock is the operating
  system's file lock, and SQLite's documentation warns it is unreliable
  on some network filesystems; that case was not tested;
- take a backup with janiform stopped: copy the file (and any `-wal`
  beside it) while nothing holds it; or, with it running, through it:
  `Janiform::export(actor, ExportScope::default())` reads every store
  through the open file and returns bytes the host keeps, with no seed
  and no session unless asked (janiform#128; ADR-0023). Its reads hold
  the one connection, under `SqliteConfig::with_export_deadline` rather
  than the connection deadline, so every other call waits behind them:
  an export of a live instance is a short outage. An export imports into
  an empty SQLite file or Postgres schema;
  [multi-instance.md](multi-instance.md#restoring-the-store-from-a-backup)
  has the restore, and the move to Postgres;
- write an export so that a failure never costs you the last good one. Call
  `export` first, before you touch any file. Write the bytes to a temporary
  file beside the old backup. Replace the old one only after the write and the
  close have both succeeded. An export that succeeds still does not mean that
  the stores were read at the same instant: a write between two reads can be in
  one part and not in another;
- nothing in the host's process may open the file or its `-wal` while
  the store is open, not even to read a byte: closing any descriptor on
  the file drops every lock the process holds on it. A health probe
  asks the store, never the file.

**The path.** Give a path, never a URI: a path that begins `file:` is
refused (`SqliteError::NotAPath`). A relative path is taken against the
current directory. A file not there is created at the first open, at
mode 0600, only if its directory exists; the store logs one line at
`info` (target `janiform::sqlite`) naming the path and the schema
version. A mistyped path therefore starts on an empty store: check that
line on a first deploy.

**The file's mode.** The file holds the signing keys' private seeds,
unencrypted. An existing file, or a `-wal` beside it, whose group or
others have any permission is refused (`SqliteError::Mode`); set it to
0600, owned by the user janiform runs as. The store checks the mode
only, not the owner: a 0600 file another user owns is opened, so the
owner is yours to set. Deleted rows are overwritten
in the file, and a replaced key ring's seeds leave the `-wal` at the
first write after SQLite's next checkpoint. The store never asks for
one: SQLite checkpoints by itself once the `-wal` passes
`wal_autocheckpoint` pages, 1000 in the SQLite janiform builds, which
on a quiet store can be a long time. Until then they are still
in the `-wal`: one left beside the file by a crash, and so any backup
that copies it, can hold every value written or removed since the last
checkpoint, the seeds of a ring rotated away included. Treat it as the
file itself.

Beside the seeds, the file, its `-wal` and every backup hold
person-related data: subject, issuer and client ids, redirect URIs,
scopes and consent history, each session's issuer, subject, expiry and
the provider's `auth_time` when it sent one, the policy sources as
written (a policy that names a subject keeps the name), and `subjects` rows kept for good, keyed by
an unsalted digest of the issuer and subject, so a held copy confirms a
guessed subject; give backups a retention policy, because what the
store forgets survives in older copies.

**Upgrades.** The file records its schema version and floor. A release
whose schema is newer refuses the file at open
(`SqliteError::Behind`); stop the instance, run
`SqliteConfig::migrate()` once, and start it. `migrate` never creates
the file and never drops data. A file whose floor is above the release
is refused (`SqliteError::BelowFloor`) and left as it is. Version 2
adds the `sessions` and `policies` tables, version 3 a person
digest on each session, filled in by `migrate` for the sessions already
there, version 4 the `pending` table for pending logins and
authorizations, version 5 a creation time on each pending
authorization, version 6 an index on a session's expiry, version 7
the order of the issuance limit's give-ways, and version 8 the tables of
the workspace store (ADR-0030), whether or not the app uses it. A file at an older version is refused until `migrate`
brings it up. A version that only adds, and needs nothing kept that an
older release cannot keep, keeps the floor (ADR-0021 D91): version 2
keeps it at 1. Version 3 raises it to 3, since a release
before it cannot keep the person digest, so a release before version 3
refuses a version-3 file
(`SqliteError::BelowFloor`): roll back the file from the backup along
with the release. Version 4 only adds, and keeps the floor at 3, so a
version-3 release still runs on a version-4 file. Version 5 raises the
floor to 5, since a release before it could put a pending authorization
with no creation time: a release before version 5 refuses a version-5
file. A pending authorization made before the upgrade is refused after
it, and the person starts the sign-in again. Version 6 only adds, and
keeps the floor at 5, so a version-5 release still runs on a version-6
file, and forgets no expired session. Versions 7 and 8 only add too, and
keep the floor at 5. Take a backup of
the file, with janiform stopped, before `migrate`: it writes no
snapshot of its own yet.

**Errors at run time.** A call that waits for the connection longer
than `DEFAULT_SQLITE_CONNECTION_DEADLINE` (5 s,
`with_connection_deadline`) answers `SqliteError::Deadline`. An I/O or
corruption error from SQLite, or the driver's thread ending, loses the
connection: every later call answers `Backend` with
`SqliteCode::ConnectionLost`, and the instance must be restarted.
janiform's own log lines never carry the store's error, so `connection
lost` appears only where the app logs an error it was given.
Errors name the operation and SQLite's extended result code (`sqlite code 13` is a full disk), never
a value. `decode` and a name (`decode an instant`) means that something in
the file could not be read, so look for a damaged row. `out of range` and
a name (`out of range: a lifetime`) means that a value to be written was
past what the store can hold: the file is not damaged, and the call wrote
nothing.
