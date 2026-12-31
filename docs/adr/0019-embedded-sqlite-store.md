# ADR-0019: An embedded SQLite store, for one instance with no outside service

## Status
Proposed (janiform#72, increment 6b of #25). Built: see the status
note below. Four things
were decided before this ADR and are taken as given:

- janiform has an embedded store, and its engine is SQLite;
- it is on by default: D78;
- a second janiform is kept off the same file by construction: D81
  proposes how;
- backup is supported, and probably not by direct `sqlite3` access:
  D83 records what is open.

Everything else under Decision is a proposal. `Cargo.toml` and
`deny.toml` change with the code, not with this page.

**Status note, increment 6b (janiform#72), not an amendment of the
decisions below:** built as the `sqlite` feature, on by default (D78),
with grants and signing keys only, as the Postgres store has them;
sessions and policies (ADR-0021 D90) and backup (D83) are a later
change. Sessions and policies came in janiform#108, as schema version 2,
through the same open, lock and `migrate`, on the one connection, and
a person digest on each session in janiform#122, as version 3;
backup (D83) is still a later change, proposed in
[ADR-0023](0023-backup-export.md) (janiform#109). D77's condition was met by `sqlx` 0.9.1, whose `sqlx-sqlite`
takes `libsqlite3-sys` up to 0.40, which bundles SQLite 3.54.1, past
RUSTSEC-2026-0459. D78 is taken: `default = ["sqlite"]`, CI builds
and lints once with `--no-default-features` and checks that
`libsqlite3-sys` is then not in the build, and ADR-0012's bullet now
reads "none but the embedded store in the default build".

**Status note, janiform#361, not an amendment of the decisions below:**
D80's "SQL never computes on the generation column" is about the key ring
and the grant stores. The workspace store (ADR-0030) keeps generations too,
for a person and for everyone, and adds to them in SQL. Neither of D80's two
reasons holds there: no row holds a second copy of the number, and the
statement's `WHERE` refuses a generation at the end of the range before
SQLite could turn it into a `REAL`.

**D78 amends ADR-0012.** Increment 6 (janiform#88) amends
ADR-0012 to say "Janiform ships optional SQL backends behind features,
none in the default build". A default `sqlite` feature reverses the
last four words. Whichever of the two pull requests merges second
edits that bullet of ADR-0012 to "none but the embedded store in the
default build", in the same pull request.

## Context
The only `GrantStore` and `SigningKeyStore` janiform ships is in memory,
so a restart forgets every grant, refresh token, revocation, remembered
consent and signing key. The Postgres store (D30, increment 6) fixes
that for many instances and needs a database service. The rule this
ADR serves is that a stateful store must not cost every deployment an
external dependency. The embedded store is the middle row:

```
           no outside service   survives restart   many instances
memory             ✓                   ✗                 ✗
embedded           ✓                   ✓                 ✗
postgres           ✗                   ✓                 ✓
```

Three facts about the traits shape the design:

- Every atomic step has one compare-and-set shape (ADR-0012, D2): the
  caller names the state it expects, and the store writes only if that
  still holds and says which way it went.
- Every method that depends on time takes `now` from the caller
  (ADR-0004). The store reads no clock.
- Methods return `BoxFut` and are called on the host's async runtime.
  janiform's own `tokio` dependency has the `sync` and `time` features
  only, so the crate cannot call `spawn_blocking` today.

## Decision

### D77. The crate: `sqlx`, the driver family increment 6 already brings
Proposed: `sqlx` with its `sqlite` feature, as the Postgres store uses
`sqlx` with `postgres`. This follows the choice made for increment 6:
`sqlx`, an API that takes a URL, janiform owning the pool and TLS, and
one driver family covering Postgres and SQLite.

Measured on 2026-11-11 against main at `f142926`, by adding each
candidate to a copy of `Cargo.toml` and `Cargo.lock` and comparing
`cargo tree --all-features --target all -e normal,build` with the tree
before (the graph `deny.toml` checks: `all-features = true`, every
target). `sqlx` is 0.9.0 with default features off and
`runtime-tokio`; `rusqlite` is 0.41.1 with `bundled`.

| Tree before | SQLite driver added | New packages | A second version of a crate in the tree | Licences of the new packages |
|:--|:--|--:|:--|:--|
| main, plus `sqlx` with `postgres` (41 packages over main) | `sqlx` feature `sqlite` | 6 | none | MIT; MIT OR Apache-2.0 |
| the same | `rusqlite` | 9 | `hashlink` (0.12.2 beside `sqlx`'s 0.11.1) | the same |
| main alone | `sqlx` feature `sqlite` | 22 | `hashbrown` (0.16.1 beside 0.17.1) | the same |
| main alone | `rusqlite` | 9 | none | the same |

So the answer depends on which tree is counted. `deny.toml` counts all
features together, where `sqlx` is already present for Postgres: there
`sqlx`'s SQLite driver is the smaller addition (6 against 9) and
`rusqlite` brings a second `hashlink`. A host that turns on `sqlite`
alone compiles the third row, 22 packages where `rusqlite` would be 9.
Every licence in every row is already in `deny.toml`'s allow list and
every package is from crates.io, so **`deny.toml` needs no new licence
and no new source either way**.

The two drivers cannot both be in one build: each brings its own
`libsqlite3-sys` (0.37.0 under `sqlx` 0.9.0, 0.39.1 under `rusqlite`
0.41.1), and that crate links the native library `sqlite3`, which cargo
allows one of.

`sqlx` also turns on `tokio` features janiform does not use today
(`rt`, `net`, `fs`, `io-util`, read from `cargo tree -e features`).
ADR-0018 already accepts `rt`.

Not measured: build time and binary size. `cargo deny check` was not
run. The advisory database was then read by hand for `libsqlite3-sys`
(2026-11-15), and it holds one that reaches this choice:

| Driver | `libsqlite3-sys` it takes | RUSTSEC-2026-0459 |
|:--|:--|:--|
| `sqlx` 0.9.0 (`sqlx-sqlite` requires `>=0.30.1, <0.38.0`) | 0.37.0 | affected, and no fixed version is in range |
| `rusqlite` 0.41.1 | 0.39.1 | fixed (patched from 0.39.0) |

The advisory: SQLite before 3.54.0 can return uninitialized page-cache
memory when it opens a database beside a `-wal` file whose page size
differs from the database's. To use it against this store an attacker
writes a crafted `-wal` beside the database, which under D82 only the
file's owner can do, and the owner can already read the seeds. So the
exposure is small. The audit step in CI is not: it fails on a live
advisory, and passing it would take an ignore entry in `deny.toml` for
a store that is on by default and holds signing keys.

**A question for the maintainer, owed before 6b is built.** Proposed:
`sqlx` stays the choice, and 6b waits for a `sqlx` release that takes
`libsqlite3-sys` 0.39 or later. If none exists when 6b is ready, the
choice comes back to her among three:

- `rusqlite`: fixed today, a second driver family, and a synchronous
  driver, so D79 is rewritten around a thread of janiform's own;
- no `sqlite` feature at all until a fixed `sqlx` exists. Holding the
  feature out of `default` would not do: `deny.toml` checks the graph
  with `all-features = true`, so the affected crate is in it whether
  or not the feature is a default one, and the audit fails the same
  way;
- an ignore entry for the advisory with its reason and a review date,
  as `deny.toml` already carries for others. The reason would be the
  paragraph above.

The lighter build was one argument for `rusqlite`, and binary size is
not a constraint on janiform. The advisory above is the other, and it
is the stronger. The one-family choice (one driver, one version, one
way of writing a query in both SQL stores) is proposed on the
condition stated there.

The adapter uses runtime queries (`sqlx::query`), as the Postgres store
does: none of `sqlx`'s compile-time macros, so building janiform needs
no database. It is a module of its own with its own SQL, beside
`src/postgres`, not a layer generic over both databases and not
`sqlx`'s `Any` driver. The two stores differ exactly where their
correctness lives: Postgres has isolation levels, row and advisory
locks and a pool; SQLite has one connection (D79) and
`BEGIN IMMEDIATE` (D80). What they share is how values are kept
(`src/sql_encode.rs` in janiform#88 says of its shapes that "a later
SQLite store can keep the same shapes") and the contract tests, which
every adapter passes whole.

Those shapes began inside `mod postgres`, where a build with `sqlite`
on and `postgres` off could not reach them. janiform#88 has since
moved them to a module beside the stores, with an error of its own
(`Undecodable`), which `src/lib.rs` compiles under `postgres` (read at
`021050eb9c11`; not built here). The SQLite increment adds its feature
to that condition.

Ids are kept as bytes. `sql_encode` already keeps an id as its UTF-8
bytes, so that one holding a NUL is kept whole (invariant 55). In
SQLite the column is a BLOB and every query binds the id as bytes,
never as text: a TEXT value never equals a BLOB, so one query that
bound a `&str` would match nothing and say nothing, and SQLite's own
documentation calls expressions over strings with an embedded NUL
undefined.

### D78. Bundled SQLite, in janiform's default features
**Decided (D78):** the cargo feature `sqlite` is in janiform's
`default` features. Proposed, for the rest: the feature turns on
`sqlx`'s `sqlite`, which compiles the SQLite source that
`libsqlite3-sys` carries with the `cc` crate, already in janiform's
tree.

Why bundled: the embedded store exists so that a deployment needs
nothing outside the binary. A system library is an outside thing, and
its version sets which SQL the adapter may use. The cost is a C
compiler at build time and a C library's source inside the build:
SQLite's own code is in the public domain, and the crate that carries
it is MIT. A SQLite security fix then reaches a host only when the
driver takes a `libsqlite3-sys` release that carries it, not through
its operating system's updates and not on SQLite's own schedule. D77's
advisory is that cost arriving before the first line is built.

What on-by-default gives: a host gets a store that survives a restart
without choosing anything. What it costs, so that it is on the page: a
C build, and by D77 `sqlx`, are in front of every host, those on
Postgres or with stores of their own included, unless they set
`default-features = false`. It is janiform's first default feature
(`default = []` in janiform#88), and it amends ADR-0012 (Status). The
feature compiles the store in; a host still names a file to use it,
and the memory store stays what a host gets when it names nothing. CI
gains a build with `--no-default-features`, so that "a host that turns
it off does not compile it" is checked and not only said.

A feature that links the system's SQLite instead is not part of 6b.
Cargo features add up, so with defaults on it would build the bundled
copy as well, and it would need a version floor checked at open and a
CI build of its own. No host has asked for it; one that does asks
with its case.

### D79. One connection, on the driver's own thread
Proposed: one `SqliteConnection`, opened once and held for the store's
life behind an async mutex (`tokio::sync::Mutex`; janiform has tokio's
`sync` feature). No pool. `sqlx`'s SQLite driver runs each connection
on a thread it starts (read in `sqlx-sqlite` 0.9.0,
`src/connection/worker.rs`; not run here), so a slow disk does not
block the host's runtime threads, and janiform writes no thread of its
own.

**One open serves every store.** A constructor for each store would
open the file once per store, and the second would be refused by
janiform's own lock (D81). So there is one `open(path)`, and it hands
out each store the file holds, all on the one connection.

Why not a pool of one: a pool closes connections on its own. In
`sqlx-core` 0.9.0 the defaults are `idle_timeout` of ten minutes,
`max_lifetime` of thirty and `min_connections` of 0
(`src/pool/options.rs`; read, not run). D81's lock belongs to the
connection, so a janiform idle for ten minutes would let it go, a
second janiform could take the file, and the first would fail at its
next request: the late failure D81 exists to prevent. Setting those
options to never close narrows the gap and does not shut it, because a
pool still drops a connection it judges broken and opens another
without anyone reading first.

One connection is also what makes the store's steps atomic without
further argument: requests run one at a time, each in one transaction,
so they are linearizable by construction. A pool of more than one would
put that argument back on SQLite's file locking.

**The wait for the connection has a deadline.** tokio's mutex is first
in, first out and has no deadline of its own (tokio's
documentation), so a call waits behind every call queued before it,
each a transaction with one `fsync` (D82). The adapter bounds that wait: a
call that has not been given the connection within the deadline
answers the store's backend error (invariant 53), never an answer of
the contract. The deadline's value is the builder's, stated on the
store and tested.

**What the host passes in is a path, and nothing else** (invariant
56). Invariant 56 is about defaults a connection carries that the
adapter did not set. Who opens the connection does not settle that:
under increment 6 (janiform#88) janiform opens the Postgres
connections too, and 56 holds there, because the server, the role, the
database and the URL's `options` each supply defaults. A SQLite
connection has no server, role or database to take one from. What it
starts with comes from two places: the open options, which the adapter
builds itself and takes from nobody, and the file's name. The name is
the surface. `sqlx-sqlite` 0.9.0 always opens with `SQLITE_OPEN_URI`
(`src/connection/establish.rs`; read, not run), and under that flag
SQLite reads a name that begins `file:` as a URI whose query sets the
open (`mode`, `cache`, `immutable`, `nolock`, `vfs`). Run on
2026-11-16 (SQLite 3.47.2, Python's `sqlite3` with the URI flag on),
against a holder in exclusive mode and WAL: the plain path was refused
as locked, and so was `file:<path>?mode=ro`; `file:<path>?immutable=1`
was opened and read, past the lock and without the `-wal`. That is D81
undone by a string. Proposed: `open(path)` refuses a path that begins
`file:` (`NotAPath`, below), before the `stat` of D82 and before
SQLite sees it; and every setting an answer relies on (the two
pragmas of D81 and D82, `synchronous`, the busy timeout) the adapter
sets itself on the connection it opened.

**Errors** (invariants 53 and 54). The store has an error type of its
own, in the shape of the Postgres store's:

- `Backend { operation, code }`: the name of the operation and SQLite's
  extended result code, never its message text, which can echo values;
- `HeldElsewhere`: another process holds the file (D81). SQLite's
  own code for that refusal is `SQLITE_BUSY`, "database is locked";
  the names here are not SQLite's, so that neither is mapped to the
  other's meaning;
- `NotMigrated`, and the refusals of a file on a schema this build
  does not run (ADR-0021 D91);
- `Mode`: the file or its `-wal` is readable by group or world (D82);
- `NotAPath`: the path begins `file:`, which SQLite would read as a
  URI (invariant 56, above);
- `Deadline`: the deadline above passed.

A step that errors is rolled back before the connection is released,
and so is one whose future is dropped after `BEGIN IMMEDIATE`: a
transaction left open is rolled back before the next call's `BEGIN`
(`sqlx`: "rollback is called on drop if the transaction is still
in-progress"; its documentation, not run). SQLite keeps a
transaction open after some errors with the earlier statements still
applied (`SQLITE_FULL` among them), so the adapter never commits
after an error and never reports one as "the state had moved".

**The connection is lost** when the driver reports it closed, when its
worker thread has ended, or when SQLite answers an I/O or corruption
code (`SQLITE_IOERR`, `SQLITE_CORRUPT`, `SQLITE_NOTADB`). The store
does not open another: every later call answers `Backend`, and the
host restarts janiform. Reopening quietly would be the pool's gap by
another road.

**Closing is awaited.** A dropped `SqliteConnection` closes on its
worker thread after the drop has returned; only `close().await` waits
for it (`sqlx-sqlite` 0.9.0: `close` in `src/connection/mod.rs` awaits
`ConnectionWorker::shutdown`, and the `Command::Shutdown` arm in
`src/connection/worker.rs` drops the connection before it answers;
read, not run). The
store therefore has a `close` that is awaited, and a restart in one
process (the contract's restart case) awaits it before it reopens.

### D80. Compare-and-set is a conditional write in one transaction
Proposed: each atomic step is `BEGIN IMMEDIATE`, one or more statements
whose `WHERE` clause names the expected state, a read of how many rows
changed, and `COMMIT`. The count is the answer the trait returns: one
row is "written", none is "the state had moved".

The adapter must ask for `BEGIN IMMEDIATE` by name: `sqlx`'s `begin()`
sends a plain `BEGIN`, which SQLite treats as deferred, and
`begin_with` takes the statement to send instead (read in `sqlx-core`
0.9.0, `transaction.rs` and `connection.rs`; not run). With one
connection (D79) and D81's exclusive lock the difference cannot show:
there is no other writer. It is asked for all the same, so that the
step's safety does not rest on D81: with any outside writer a deferred
transaction can fail with `SQLITE_BUSY` when its first write tries to
take the lock.

`SigningKeyStore::replace(expected_generation, ring)` is the smallest
case. The trait stores the ring it is given, so the stored generation
is the ring's own, bound as a value:

```sql
BEGIN IMMEDIATE;
UPDATE ring SET generation = ?, body = ?   -- the ring's generation
 WHERE id = 1 AND generation = ?;          -- the expected one
COMMIT;                                    -- 1 row: written; 0: moved
```

**SQL never computes on the generation column.** An earlier draft
wrote `generation = generation + 1`. That lets the column disagree
with the generation inside the ring's body, and at the top of the
range it breaks the store: run on 2026-11-15 (SQLite 3.47.2, Python's
`sqlite3`), a stored 9223372036854775807 plus 1 became the REAL
`9.223372036854776e+18`, and a later write expecting the integer
changed no row, so the ring could never rotate again. Both generations
are bound through `sql_encode`'s `u64` shape, as the Postgres store
binds them.

The row exists before the first `replace`: creating the schema inserts
the generation-0 row, as the Postgres store does. Without it the first
`replace(0)` would change no row and answer `Conflict`, where the
contract requires `Replaced`.

Run against SQLite 3.47.2 on 2026-11-11 in the earlier form (a
throwaway file, Python's `sqlite3`, not the adapter): with generation
0 expected it changed one row; the same call again, still expecting 0,
changed none and left the first body in place.

The grant store's steps follow the same pattern over more rows (a code
taken only if not yet taken, a refresh token rotated only if current, a
grant activated only if `Pending`). Its caps and the issuance bucket
are counts read and written in the same transaction as the step they
bound. The table layout is the builder's, checked by the contract
tests, not fixed here.

### D81. A second janiform on the same file is refused, by SQLite's own lock
**Decided (D81):** a second janiform cannot touch the file, by
construction. Proposed, for how: SQLite's exclusive locking
mode, `PRAGMA locking_mode = EXCLUSIVE`, set before
`journal_mode = WAL` (D82) and held for as long as the store is open.
The adapter turns the refusal at open into an error that names the
cause (`HeldElsewhere`, D79), and fails the host's start, not a later
request. It opens with a busy timeout of zero, so "refused at open"
means at once: `sqlx`'s default is five seconds (its documentation),
and a second janiform would otherwise wait that long to be told.

SQLite takes this lock at a connection's first read or write, not when
the file is opened. Run on 2026-11-12 (SQLite 3.47.2, Python's
`sqlite3`, a file already in WAL): after the first connection had only
set the pragma, a second connection's read succeeded; after the first
had read one row, the second was refused with "database is locked";
after the first closed, the second read again. So the adapter's open always
touches the database: it reads the schema version, in a
`BEGIN IMMEDIATE` transaction, before it returns. A second janiform
then fails there, and the first holds the lock from its own open on.

Why this one: it is the database's own lock, so nothing that opens the
file through SQLite gets past it, janiform or not. The other mechanism
looked at, an advisory `flock` on a file beside the database, stops
only programs that agree to look at that file: a rule kept by
convention, not by construction. Both were run on a throwaway file
(Python's `sqlite3` and `fcntl`, not the adapter), each with a control
after the holder let go:

| | SQLite's exclusive lock | A lock file beside the database |
|:--|:--|:--|
| A second janiform | refused: "database is locked" | refused: the lock is taken |
| The `sqlite3` shell, or a backup, while janiform runs | refused too | works: a read and a `VACUUM INTO` copy both succeeded |
| What it does not stop | a second process once the holder's own process has closed any descriptor on the file (below); otherwise nothing that opens this file through SQLite | a tool that writes to the database, or a program that ignores the lock file |

The refusal at open does not depend on the journal mode. It comes
from the open's own `BEGIN IMMEDIATE` under the exclusive mode, which
never gives a lock back: run on 2026-11-15 under SQLite's default
rollback journal (SQLite 3.47.2, Python's `sqlite3`), a holder that
had opened that way refused a second process's read. What the journal
mode changes is a holder that has only read: with WAL a second opener
is refused even then, and under the rollback journal the exclusive
lock is taken at the first write, so the second opener's read
succeeded and it would fail later, at its own first write. The
adapter's open always writes or takes the write lock, so either mode
refuses at open. WAL has its own reasons (D82).

What "by construction" does not cover, said so that nobody finds it
later:

- **One `close()` in janiform's own process drops the lock, without a
  sound.** The lock is a POSIX advisory lock, and closing any
  descriptor on a file cancels every lock the process holds on it
  (SQLite's "How To Corrupt An SQLite Database File", section 2.2).
  Run on 2026-11-15 (SQLite 3.47.2, Python's `sqlite3`, exclusive mode
  and WAL): a second process was refused; then the holder's process
  opened the file with a plain `open`, read 16 bytes and closed it,
  and the second process read the table. A second connection inside
  the holder's process was still refused, so a test that opens twice
  in one process stays green throughout. **The rule:** while the store
  is open, nothing in the process opens a descriptor on the database
  or its `-wal`. The mode check of D82 uses `stat` on the path. A
  helper that exports or snapshots goes through the store's
  connection. A host's health probe asks the store, never the file.
- **A copy of the file is another file.** Two janiforms on two copies
  each hold their own lock and diverge. No lock on a file can stop this.
- **The lock is the operating system's file lock.** Two containers on
  one mount were run on 2026-11-12 (Python's `sqlite3`, SQLite 3.47.2
  in both, not the adapter): one container held the lock as the open
  above takes it, and a read from the other was refused with "database
  is locked"; once the holder was gone (killed, not closed), the same
  read from the other container succeeded. The mount was a directory
  of the host shared into both containers over virtiofs (OrbStack on
  macOS), which is one kind of shared mount and not a Docker named
  volume. Not run: a named volume, and a network filesystem. SQLite's
  own documentation warns that file locking is unreliable on some
  network filesystems. The file is on a local disk of one host; the
  one-instance runbook, not yet written, says so.
- **Run through `sqlx`, on a local disk only.** On 2026-11-12
  (`sqlx` 0.9.0, its bundled SQLite 3.51.3, a throwaway program and
  not the adapter; the second opener a separate process, with a
  control read after each holder closed): a holder opened with
  `journal_mode(Wal)` and `locking_mode(Exclusive)` refused the second
  process's read with "database is locked" in all three states: when
  it had only connected, after one read, and after the open proposed
  above (the version read in `BEGIN IMMEDIATE`, committed, connection
  kept). A second holder opened the same way was refused at connect.
  Both controls read. The first state differs from the Python run,
  where a connection that had only set the pragma did not yet hold
  the lock: through `sqlx` the lock was already held after connect.
  Why was not traced, and SQLite's documentation does not say which
  lock such a connection takes at its first read: this is known by
  experiment only. So the adapter's open keeps its own transaction and
  does not lean on the driver. The second-open case under "What
  proves it" is still the adapter's own.

The cost is every outside look at the file while janiform runs: the
`sqlite3` shell and a file-level backup are refused with the second
janiform. D83 is where backup goes instead.

### D82. Durability and the file
Proposed: `journal_mode = WAL` and `synchronous = FULL`.
`synchronous = FULL` is so that a step that has answered "written"
survives power loss as well as a process restart. A revocation that
answered and was then forgotten is the failure this store exists to
prevent. WAL is proposed for what a commit costs under it: SQLite's
documentation says WAL "uses many fewer fsync() operations" than the
rollback journal, and under `FULL` it syncs the `-wal` once after each
commit. Not measured here. The alternative,
the rollback journal with the same exclusive mode, refuses a second
janiform at open as well (D81) and leaves no `-wal` to guard. The
cost of either is one `fsync` per write step; it is not measured, and
the issuance bucket's write on every `/token` request is where it
would show first.

The order of the two pragmas is fixed: `locking_mode = EXCLUSIVE`
first, then `journal_mode = WAL`. In that order SQLite never creates
the shared-memory `-shm` file (its WAL documentation; run on
2026-11-15, where the other order left a `-shm`).

**The file is owner-only, and the adapter makes it so.** It holds the
signing ring, private keys included, as the memory store's process
does. SQLite creates a database with mode 0644 less the umask, and
`sqlx` has no setting for it; the `-wal` takes the database's mode as
it is when the `-wal` is created. Run on 2026-11-15 under umask 022
(SQLite 3.47.2, Python's `sqlite3`): a database SQLite created was
0644 and so was its `-wal`; a database created empty at 0600 first
gave a `-wal` at 0600. So:

- a missing file is created by the adapter, new and at mode 0600,
  before SQLite sees it, and the driver's `create_if_missing` is off;
- an existing file, and a `-wal` left beside it, are checked with
  `stat` on the path before the open, and one readable by group or
  world is refused (`Mode`, D79). Never by opening it: D81.

Beside the ring, the file, its `-wal` and every backup hold
person-related data: subject, issuer and client ids, redirect URIs,
scopes and consent history, and `subjects` rows kept for good, keyed by
an unsalted digest of the issuer and subject, so a held copy confirms a
guessed subject; backups need a retention policy, because what the
store forgets survives in older copies.

It does not encrypt the file: the key to do so would sit beside it.
Rows that are deleted or expired stay in the file's free pages until
they are overwritten. Proposed: `PRAGMA secure_delete = ON`, which
overwrites deleted content with zeros; its cost is not measured. It
does not reach frames already in the `-wal`: a deleted row and a
replaced key ring stay there, whole, after the commit that removed
them. Run on SQLite 3.47.2 (Python's `sqlite3`, the store's pragmas):
after a passive checkpoint and one more write, the `-wal` still held
both, because SQLite restarts the `-wal` from its start and leaves the
older frames past the new ones. So `PRAGMA journal_size_limit = 0` as
well: at the first write after a checkpoint the `-wal` is truncated to
that write's frames, and neither value is left in it. The store never
asks for a checkpoint: SQLite runs one by itself once the `-wal` passes
`wal_autocheckpoint` pages, 1000 in the bundled SQLite
(`SQLITE_DEFAULT_WAL_AUTOCHECKPOINT`, which the store does not change),
so on a quiet store that can be a long time. Until that
write, the old frames are in the `-wal`, and a `-wal` left by a crash
can hold every value written or removed since the last checkpoint,
seeds of replaced rings included. It has the database's mode, and a
copy of it is a copy of those values.

That a file which does not exist yet is created when the store first
opens, and not by `migrate`, is decided: ADR-0021 D91. `migrate` only
ever means an upgrade.

### D83. Backup is janiform's to give; its shape is open
**Decided (D83):** backup is supported, and probably not by direct
`sqlite3` access. Under D81 it cannot be, while janiform
runs. Not designed in this ADR; recorded here so that 6b is not read as
having answered it:

- **Policies are in neither durable store today.** `PolicyStore` has one
  method, `current()`, and one implementation, `MemoryPolicyStore`; the
  Postgres store (janiform#88) and this one keep grants and signing
  keys. Backing up policies needs keeping them first. Decided since
  (ADR-0021 D90): sessions and policies join every shipped store,
  this one included.
- **Proposed direction, not a decision:** a logical export and import
  at the level of the store traits, not a copy of the file. It would
  work the same on memory, SQLite and Postgres, would be the way to move
  an instance from SQLite to Postgres, and could leave the signing
  ring's private keys out of a dump unless they are asked for.
- **Open:** whether the export is part of this increment, or an ADR
  and increment of its own. It was asked together with keeping
  policies, which ADR-0021 has since answered; the recommendation was
  that both be their own. Answered since: export has its own ADR,
  [ADR-0023](0023-backup-export.md), which takes the direction above,
  and its own increment (janiform#109).

### What proves it
- `grant_store_contract` and `signing_key_store_contract`, with
  `ContractRun::is_complete`: nothing left unrun, the restart case
  included, which closes the store, awaits it and reopens the same
  file. The contract's cases for an id holding a NUL and for a `u64`
  generation at its maximum run with the rest.
- A second-open case of its own, **with the second opener a separate
  process**, after the holder has opened, written and loaded: it fails
  at open with `HeldElsewhere`, at once.
- A read-back of the pragmas on the open connection: `journal_mode` is
  `wal`, `locking_mode` is `exclusive`, `synchronous` is 2,
  `secure_delete` is on and `journal_size_limit` is 0.
- A replaced ring's seed and a deleted row are read in the `-wal`
  before a checkpoint, and are not in it after the next write.
- No bare `BEGIN` is sent: every transaction the adapter starts is
  `BEGIN IMMEDIATE`, checked on the statements it sends.
- A holder killed with SIGKILL leaves its `-wal`; a reopen then reads
  the write the holder had answered "written".
- A path that begins `file:` is refused with `NotAPath` and no
  connection is made; `file:<path>?immutable=1` against an open holder
  is one of the cases (invariant 56).
- Under umask 022, a fresh open leaves the database and the `-wal` at
  mode 0600 and no `-shm`; a database at 0644 is refused with `Mode`.
- A step that fails part-way (a full disk, injected) leaves the store
  as it was and answers `Backend`, never `Conflict` (invariant 53);
  no error or log line of the case carries a value of the call
  (invariant 54).
- A file on an older schema is refused at open and names `migrate`.
- The store's type holds a `SqliteConnection` and no pool: a
  structural guard in place of an idle-time test, since with no pool
  nothing closes the connection on a timer.
- CI runs these with the `sqlite` feature on and builds once with
  `--no-default-features`. Unlike Postgres, it needs no service
  container.

## Alternatives considered
- **A plain file with an atomic rename.** No dependency at all. Every
  step would rewrite the whole state, the caps and the issuance bucket
  included, and compare-and-set would be janiform's own code where
  SQLite's is tested far beyond what this crate could do. The engine is
  decided, so this is recorded only as the road not taken.
- **`rusqlite`.** Measured above (D77): the lighter build for a host
  that uses SQLite alone, a second driver family and a second
  `hashlink` for the crate as a whole. Build size is not a constraint
  (D77).
- **A pool of one connection** (D79). The pool's own timeouts close
  the connection and D81's lock with it.
- **A lock file beside the database** (D81). Keeps the `sqlite3` shell
  and file-level backups working while janiform runs, and stops only
  programs that honour it.
- **One adapter generic over both databases, or `sqlx`'s `Any`
  driver** (D77). One body of SQL to keep, written to what the two
  databases have in common, where each store's correctness rests on
  what they do not.
- **A pure-Rust embedded store** (`redb` and its kind). No C build,
  and so no D77 advisory. Not measured. Against it: SQLite's locking
  and durability are documented and tested at a scale no younger
  store matches, and its file can be read with standard tools once
  janiform is stopped.
- **The rollback journal with the exclusive mode** (D82). Refuses a
  second janiform at open as WAL does, with no `-wal` beside the
  database to guard, and more `fsync` calls for each commit.
- **A feature that links the system's SQLite** (D78). Not built until
  a host asks.

## Consequences
- A host on one machine gets a store that survives restarts by naming
  a file; the feature is on unless the host turns defaults off.
- Every host builds SQLite's C source and `sqlx` unless it sets
  `default-features = false`.
- janiform gains its first C dependency, in a default feature a host
  can turn off, and a build that needs a C compiler while it is on.
- One connection bounds the store's throughput at one transaction at
  a time. For one instance that is the intent; a host that outgrows it
  is the host that Postgres is for.
- ADR-0018 has janiform time each key-store read itself. Under that
  deadline, a load here waits for the one connection behind every
  call queued before it (D79), each a transaction with one `fsync`,
  and then reads one row. The two unauthenticated routes that start a
  login or an authorization each queue a write, so a flood of them
  faster than the disk syncs would hold every other call back. D79's
  deadline on the wait turns that into a backend error after a known
  time; it does not make the flood cheap, and the host's edge rate
  limit is still what bounds it.
- ADR-0021 (merged) records
  three decisions that reach this store. It grows
  from two traits to four, sessions and policies with grants and
  keys. Pending logins and pending authorizations move into it as
  well. And the file never migrates itself: `migrate` is the host's
  explicit call here as on Postgres, and a file on an older schema
  refuses to open and names the call. **Open, for the maintainer:**
  whether 6b's first build ships grants and keys alone, the two
  traits whose contract suites exist today, or all four at once.
- All of that is in the same file, behind the same lock and on the
  same one connection (D79). A session is then loaded on every
  authenticated request and takes its turn on that connection, and
  the two unauthenticated routes that start a login or an
  authorization each cost a write on it. Neither is measured here.
- D82 has the store create a missing file when it opens, and that
  is decided (ADR-0021 D91): a new host
  starts in one step. Its cost comes with it: a mistyped path starts
  on a fresh, empty store and does not refuse. D91 proposes two
  guards on that (the file is created only where its parent
  directory exists, and a created store logs one line naming what it
  made); D82 takes them up if they stand.
- ADR-0021 also proposes that `migrate` on SQLite first writes a
  snapshot of the file with `VACUUM INTO`, and leaves to this ADR
  what a retry does with a `<file>.pre-v<N>` that a crash left
  behind. Not answered here; it is owed if that proposal stands, and
  with it two things more: the snapshot is another copy of every
  seed, so it is created empty at mode 0600 before SQLite writes it,
  and the answer says when it is deleted.
- The store is for one host and a local disk. A database on a network
  filesystem is outside what D81 claims.
- The file cannot be opened by another tool while janiform runs (D81).
  Until D83 is designed and built, a backup is taken with janiform
  stopped.
