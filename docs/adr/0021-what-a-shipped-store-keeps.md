# ADR-0021: What a shipped store keeps: all four stores from one backend, one schema that moves forward, and a named list of what is lost on purpose

## Status
Proposed (janiform#90, card F2). Partly built: see the status note
below. Most of
janiform#90's gaps count as base functionality; this ADR turned that
into four choices, and they were made on 2026-11-12 and 2026-11-13
(janiform#92, comments 17578, 17607, 17633 and 17634). Two went as
recommended and two did not. They are marked **Decided** and gathered
at the end, with a fifth decided since (D91, a store that does not
exist yet); everything else here is still proposed. Who decided and
who found what is janiform#92, comment 17698. The number 0021 and the
decision numbers D90 to D94 are provisional (ADR-0019 is janiform#87,
not merged).

**Status note, janiform#108, not an amendment of the decisions below:**
D90 is built for sessions and policies, in memory, SQLite and Postgres,
behind `SessionStore` and `PolicyStore`, with `session_store_contract`
and `policy_store_contract`, each passed by the three backends: the
SQLite and Postgres stores with the restart case, and the memory stores,
which cannot be opened again, with it named as not run. D92 is built: `SessionStore` takes a `SessionDigest`, and
a stored record carries the digest. The two stores came to both SQL
backends as schema version 2, which only adds and keeps version 1's
floor (D91): the first version that moves. `PolicyStore` gained
`replace`, and P1's three answers, which D90 binds it to, are
[ADR-0022](0022-policy-store-write-side.md): the bound on deciding on a
replaced set is zero, since every `current` of a SQL policy store reads
the stored generation; a store that cannot be read fails the check, as
before; probes gate only the replacements made through the handle that
holds them, in its process. The export (P5, proposed in
[ADR-0023](0023-backup-export.md)) and D93's pending logins and
authorizations were not built then; D93 is built since (the
janiform#147 note below).

**Status note, janiform#122, not an amendment of the decisions below:**
the lookup by person (D90, card P2) is built as
`SessionStore::sessions_of(issuer, subject)`, in the three backends,
with cases in `session_store_contract`. It answers `SessionDigest`s,
never ids, so each revokes one session and none signs anyone in (D92).
It came to both SQL backends as schema version 3, which adds a person
digest to each session row, the grant stores' key of the same
principal, with an index, and fills it for the rows already there: in
Rust on SQLite, with `sha256()` in SQL on Postgres. The digest is the
one the grant stores already key a principal under (`principal_h`,
`sql_encode::key(Kind::Principal, ..)`), so a person has one digest in
every table and the lookup by person reads one index. Version 3 only
adds, and still raises the floor to 3 (D91): a janiform below 3 cannot
keep the person digest, so a session it saved on a version-3 store
would have none. A version that only adds, and needs nothing kept that
an older janiform cannot keep, keeps the floor, as SQLite's version 4
does (janiform#153). No janiform below 3 runs on a
version-3 store, so every session row has its digest, and the lookup
reads by the digest alone, with no path for a row without one.
`Janiform::revoke_subject` does not call
the lookup: D90 makes it possible for revoking a person to end their
sessions, and ending them is an audited act of its own on the handle,
apart from revoking the person's grants, so each act writes one store
(ADR-0020 D84, D85; janiform#126, not built).

**Status note, janiform#132, not an amendment of the decisions below:**
D91's creation at first start is built on both SQL backends. The
Postgres store, as the SQLite store already did, gives a schema that
holds no janiform table, or is not there, the schema at its current
version when a store first connects, every version in one transaction
under `migrate`'s advisory lock, and logs one line naming the database,
the schema and the version. "Empty" is read as proposed below: no
janiform table at all, so a schema of the host's own tables is given
janiform's beside them, and one holding tables with janiform's names and
no recorded version is refused (`NotMigrated`) by every store and by
`migrate`. A role that may not create the tables is refused with
`CannotCreate`, naming `migrate` with a role that may. The backends
differ on one state nothing in janiform produces: a version table with
no row is refused as `NotMigrated` on Postgres and answered
`Behind { 0 }` on SQLite.

**Status note, janiform#147, not an amendment of the decisions below:**
D93's three answers, and the trait its Consequences leave open, are
decided in [ADR-0024](0024-pending-state-in-the-store.md), accepted on
2026-12-03: a fifth trait for both kinds of pending row, a cap per kind
counted across the deployment, a lifetime every store call enforces by
removing the dead rows, and a 503 with nobody sent on when a row cannot
be written, with a checked model as its executable part. Built
(janiform#150 to #158): `PendingStore`, with its memory, SQLite and
Postgres stores, its contract suite and the model as its oracle, and
`/login`, the callback, `/authorize` and the consent routes on it, so
any instance sharing one pending store finishes a flow another
started, with no sticky routing. Both SQL backends gained it as schema
version 4, which only adds and keeps the floor at 3, and version 5,
which gives each pending authorization its creation time and raises
the floor to 5 (D91). `MAX_PENDING_LOGINS` and
`MAX_PENDING_AUTHORIZATIONS` are the stores' default caps, counted
across every instance sharing a store.

**Status note, janiform#123, not an amendment of the decisions below:**
a session no longer stays for good when its person never logs out.
`SessionStore::save` takes the handle's `now`, and each shipped store
forgets, in the same step, up to 100 sessions
`SESSION_KEPT_AFTER_EXPIRY` (60 s) past their expiry, the oldest first.
Both SQL backends gained an index on the expiry as schema version 6,
which only adds and keeps the floor at 5 (D91). The contract requires
that a session is not forgotten sooner, and does not require that one is
forgotten: a host's store may expire records by itself, on its own
clock.

**Status note, janiform#191, not an amendment of the decisions below:**
both SQL backends gained the order of the issuance limit's give-ways as
schema version 7, which only adds and keeps the floor at 5 (D91). A
store that keeps 64 forgets the one it made longest ago, not the one
whose instance's clock is furthest behind.

**Status note, janiform#361, not an amendment of the decisions below:**
both SQL backends gained the workspace store's tables (ADR-0030) as
schema version 8, which only adds and keeps the floor at 5 (D91). A build
without the feature `workspaces` has the same version and the same tables:
a feature another dependency turned on would otherwise make a file or a
schema that opened yesterday one to migrate.

One rule runs under all of it: until janiform is announced and
recorded as live, a change breaks nothing for anyone, because
janiform is not released or published and has no users. So a change
that breaks a trait or a schema is not a cost today, and nothing here
picks a weaker design to avoid one.

## Context
janiform has four store traits. Read on main at `a75aaa3` and on
janiform#88 at `69222a2`:

```
                  memory    Postgres (#88)    SQLite (ADR-0019)
GrantStore          ✓            ✓               proposed
SigningKeyStore     ✓            ✓               proposed
SessionStore        ✓            ✗                  ✗
PolicyStore         ✓            ✗                  ✗
```

So a host that adopts a durable store today keeps half of what
janiform holds. After a restart on Postgres, a person's refresh tokens
and consents are intact and their browser session is gone
(`MemorySessionStore`: "Sessions do not survive a restart and are not
shared between processes"). The policies are gone as well, until the
host's own code parses and loads them again; the October plan left
that to the host on purpose, when every store was the host's. It stopped being enough
when janiform began to ship stores, and ADR-0019 proposes a SQLite
store for the host that brings no database at all.

Two more facts shape the decisions:

- **The schema has one version and no way to a second.** janiform#88's
  `migrate` creates version 1 on an empty schema, accepts version 1,
  and answers `UnknownVersion` to anything else. Every store makes
  the same check when it connects and accepts only its own version
  (`src/postgres.rs:582-590`; `tests/postgres_store.rs:199-224` sets
  version 2 and asserts the refusal). Adding two stores to a shipped
  backend is a second version, so the way forward has to be decided
  before either store is built, and the part of it that version 1
  must already know has to be in janiform#88 before it merges (D91).
- **A session's id is its cookie.** `SessionRecord::id` is "the
  session identifier, also the session cookie's value". In a memory
  store that costs nothing. In a database it means anyone who can read
  the table, or a backup of it, holds every live cookie.

The inventory this rests on is janiform#90's first comment. The rows
used here were checked against the source by this ADR's author.

## Decision

### D90. A shipped backend gives all four stores
Proposed: each backend janiform ships (memory, SQLite, Postgres) has
an implementation of every store trait, in one database, file or
process, opened by one configuration value. A host that names a
backend and nothing else gets a janiform whose every store survives
what that backend survives.

A host may still mix: the handle takes four trait objects, and a host
with its own session store keeps it. What changes is the default, and
what "janiform on Postgres" means in a runbook.

Why: half-durable is the surprising state. It is found on the first
restart in production, by the people who are signed out.

Named here, designed in their own cards:
- `SessionStore` in SQLite and Postgres, with a lookup by person, so
  that revoking a person can end their sessions (card P2).
- `PolicyStore` with a write side, in all three backends: today the
  trait has `current()` and nothing else, and the only way in is a
  method of `MemoryPolicyStore` (card P1, its own ADR).
- A contract suite for each, as grants and keys have: `tests/` has
  `grant_store_contract` and `signing_key_store_contract`, and for
  sessions and policies only tests of the memory stores.

What this commits to before P1 is designed: `PolicyStore::current` is
read on every check (`src/policy.rs:187-194`), and a store error
means no decision (`src/check.rs:578-583`). Read straight from a
database, a short outage fails every authorization; read from a
cache, a tightened policy goes on allowing requests on other
instances for some time. So D90 binds P1's ADR to three answers: a
stated bound on how long an instance may decide on a replaced policy
set, as the revocation list has in `revocation_max_age`; what a check
does when the store cannot be read; and whose probes gate a
replacement that every instance will load, since probes are run in
the process that replaces.

**Decided** (question 4 of 7; janiform#92 comment
17578): sessions and policies join every shipped store, as proposed.
Its cost is the paragraph above, and it was taken: durable policies
are promised before their design exists. The other choice kept them
the host's and said so loudly in the runbooks.

### D91. One schema per backend, and it only moves forward
Proposed, for both SQL backends:

- One version number covers every table of every store. On Postgres,
  sessions and policies are added as version 2, not as schemas of
  their own with versions of their own. A backend not yet built
  (SQLite) can start at version 1 with all four.
- A version is a list of statements, as `schema::V1` is in
  janiform#88. Moving up runs each missing version's list in order,
  each in one transaction that also writes the new number.
- **An ordinary version never takes anything from the release
  before it.** Its migration may create tables and columns and fill
  them from old ones. It does not change or remove anything the
  previous release reads or writes. What a release stops using, the
  next release's migration may drop. So the release before can
  still run on the newer schema, which is what makes janiform#88's
  runbook rule hold for more than one version: "roll back the
  application, not the schema".
- **The supported window is one release back, and the floor says
  so.** The rule above protects the release before and no older one:
  a drop in version N removes what release N-2 still used, and a
  value first written by release N (next point) is one release N-2
  never learned. So a version that drops anything, or whose release
  begins writing a new value, raises the floor to the version before
  it. A release that begins writing a new value therefore carries a
  version, if only for that. Only a version that does nothing but
  add leaves the floor where it was. The floor is then never more
  permissive than the schema: no release that passes it meets a
  table it needs and cannot find, or a value it cannot decode
  (found twice in review, independently, at `8dbbe3c` and at
  `c6fbc6c`).
- **A version that raises the floor says who stops first.** The
  floor is read at connect: it refuses an old release that starts,
  and does nothing about one already running. So before `migrate`
  runs a version that raises the floor, every instance older than
  the new floor is stopped. Instances at or above it stay live, so
  an ordinary raise is still a rolling deploy, and nothing has to
  know who is running: the changelog entry for the version names
  the releases to stop. Proposed (found at `f002097`; janiform#92, review
  3077).
- **The same for values.** A grant's `state`, a revocation's `kind`
  and a key's state are decoded strictly (janiform#88,
  `src/postgres/grants.rs:139-145`; `KeyState` in `src/keys.rs`): a
  value the reader does not know is a decode error on every poll or
  key load, with no migration involved. A new value is taught to
  readers in release N and written from release N+1.
- **The schema records two numbers:** its version, and the oldest
  version whose code can run on it. A store refuses when its own
  version is older than that floor. One that is newer than the
  schema finds it not migrated yet and refuses, on every backend
  (below). The floor moves as the window point above says, and a
  breaking version (below) raises it to itself. The floor of each
  version is also in the code's own list of versions, since a file
  not yet migrated cannot say what the next version will require.
  This replaces janiform#88's exact match, under which a version-1
  instance fails at connect as soon as version 2 exists, so no
  rollback and no rolling deploy is possible. Version 1's behaviour
  is fixed once it ships, so this lands in janiform#88 before it
  merges.
- **A breaking version is named as one.** Some changes cannot be made
  by adding: changing what a key's digest hashes re-keys every row.
  Such a version raises the floor to itself, and its procedure is the
  blunt one: stop every instance, back up, migrate, and rolling back
  means restoring the backup. Its changelog entry says so. Stopping
  comes first because a store reads the floor when it connects: an
  instance already running does not see a floor raised under it, so
  the floor only keeps an old release from starting again.

**Decided** (question 5 of 7, 2026-11-13;
janiform#92 comment 17607): **a store never migrates by itself, on any
backend.** Start serves; `migrate` changes the schema. The criterion
is the operator's: what happens at an upgrade is the same on every
backend janiform ships or will ship, and that comes before saving a
deployment step. The rule:

- **A store that finds an older schema refuses to start.** The
  refusal names the schema's version, the version this release needs,
  and the exact call that migrates.
- **A store that finds a schema it is too old for refuses and changes
  nothing.** That is the floor, above.
- **`migrate` is the host's explicit call, at deploy.** No store runs
  a version at open or at connect, ordinary or breaking.

What `migrate` is differs by backend, because who else might be
running differs:

- **Postgres:** under the advisory lock janiform#88 already takes.
  Other instances are live while it runs, which is why an ordinary
  version may not make a change the release before cannot survive,
  and why anything older is stopped before a floor rises (above).
  Backups stay the host's own tooling.
- **SQLite:** janiform's own function, which opens the file itself
  with every instance stopped: under ADR-0019's lock nothing can
  migrate the file beside a running janiform, as a Postgres migration
  runs beside the live service. **Proposed, and not part of what
  was decided: before it changes anything it writes a snapshot of
  the file with `VACUUM INTO`**, so the explicit step
  carries its own backup. Probed on SQLite 3.47.2 with
  the lock ADR-0019 proposes: the holder's own connection can take
  it, and an outside one cannot. Three things follow from how
  `VACUUM INTO` behaves:
  - it refuses inside a transaction, so the order is snapshot, then
    the migration's transaction;
  - it refuses when the target exists, so a crash between the
    snapshot and the migration leaves `<file>.pre-v<N>` behind, and
    the store's own ADR has to say what a retry does with it;
  - it needs room for a second copy of the file, and a full disk
    stops the upgrade. That is the right failure.

The explicit-`migrate` rule's cost, which was taken: one more step
after every upgrade for exactly the host that chose SQLite to have
nothing to operate. The other choice migrated SQLite at open and
Postgres only when asked.

**Decided** (2026-11-13, after the four choices; janiform#92 comment
17677): **a store that does not exist yet creates itself at first
start.** An empty database, or a SQLite file that is not there, is given
version 1 by the store when it first connects, so the first start of
a new host is one step on every backend. `migrate` only ever means
an upgrade: a store on an older schema still refuses to start and
names the call. This is the one exception to the rule above. The
case put for it was that an empty store holds nothing to protect.
Its cost, taken with it: a store pointed at the wrong place by a
mistyped name or path starts on a fresh, empty store and does not
refuse. The other reading, which this ADR had proposed, was that an
empty store is an older schema like any other and `migrate` creates
version 1.

Proposed, as what "empty" means: no janiform table at all. A schema
or file that holds some janiform tables and no recorded version is
neither new nor migrated, and the store refuses it.

Proposed, to narrow that cost without adding a step: the SQLite
store creates the file only when its parent directory already
exists, and refuses otherwise; and every store that creates itself
logs one line naming the path or database and the version it made.

### D92. A stored session is keyed by a digest, not by its cookie
Proposed: no session store is ever handed the session id. janiform
hashes the cookie's value before it calls the store, and
`SessionStore`'s `load`, `save` and `revoke` take that digest; a
stored record carries the digest and not the id. This is how grants
already work: ADR-0012 says "Secrets are stored only as digests", and
`TokenDigest` (`src/grants.rs`) is computed before `GrantStore` is
called.

Why in the trait and not inside each SQL store: `revoke` takes the
session's id today (`src/session.rs:65`), which is the cookie. A
lookup by person (D90, card P2) has to return something that can
revoke one session, and an export (card P5) reads records through the
trait. If the trait hands out ids, both hand out working cookies
whatever the table holds. A digest revokes a session and signs nobody
in.

The hash is public API, `SessionDigest::of(&SessionId)` or its like:
hosts and tests seed a session by saving a record and setting the
cookie themselves (janiform's own `src/cimd/flow.rs` does), and
without the function nothing outside janiform could.

Why: a read of the table, a backup, or an export (card P5) must not
be a set of working cookies. The signing ring's private keys are
already in the store unencrypted, and janiform#88's runbook says so;
that is not a reason to add every user's session to what a leaked
backup gives away.

What it costs: nothing at run time worth measuring; a session can no
longer be looked up from the database by eye (lookup by person, D90,
is how an operator finds one); and one change to the trait's shape,
which breaks nobody today (below).

janiform#88 already does this for the secrets it holds: its `codes`
and `refresh` tables have `digest bytea PRIMARY KEY`
(`src/postgres/schema.rs`), so an authorization code or a refresh
token is not readable from the database either. Sessions would be the
one bearer secret stored whole; this makes them like the rest.

**Decided** (question 7 of 7; janiform#92 comment
17634): the digest in the trait, as proposed. `SessionStore` changes
shape, and by the rule in the Status that breaks nobody: janiform is
not released and no host has written a session store against it.
After janiform is announced live the same change would sign every
person out once at a host whose own store is durable, which is the
reason to make it now. The other choice hashed inside the SQL stores
and left the trait alone; then P2 could revoke all of a person's
sessions but not one of them, and a P5 export would either leave
sessions out or carry working cookies.

### D93. What is lost on restart, on purpose, and what no longer is
**Decided** (question 6 of 7; janiform#92 comment
17633): **pending logins and pending authorizations move into the
stores.** Any instance can finish what another started, and the
sticky-routing rule in the multi-instance runbook goes. This ADR
recommended leaving both in memory; the choice went the other way,
given what that does today: a callback that reaches an instance that did
not start the login answers a bare 400 (`unknown_state`,
`src/oidc.rs`) and clears the login cookie, nobody is sent back to
the start, and with two instances it happens to some logins and not
others.

It brings forward what two ADRs deferred: ADR-0005 keeps the login
table in process "until the store exists", and ADR-0012 says of
pending authorizations in the store, "It can come later, with the
login-state store ADR-0005 defers". The cost is the one ADR-0012
names, "a store write for every `/authorize`, an unauthenticated
route", and the same for every `/login`.

**Proposed, and not part of what was decided:** the
design that builds this owes three answers, as D90 binds P1's:

- **A bound on pending rows:** how many, and what `/login` and
  `/authorize` answer at the bound, since anyone can ask.
- **A lifetime the store enforces.** Ten minutes today (`LOGIN_TTL`);
  an expired row is removed by the store and not only skipped by the
  reader.
- **What the two routes do when the store cannot be written.** No
  login starts on a state that was not saved.

Also proposed, as what the decision means in the code as it is: a
pending authorization is not written once. The login callback binds
the signed-in person to it, and the consent page marks a stale
refusal as recorded (`src/consent.rs`). Both become store writes, and
taking a pending row to finish it is single use: of two instances
that try, one gets it.

Proposed: what stays in process memory in every backend, and this
list is the record that someone chose it.

| What | After a restart |
|:--|:--|
| The provider's discovery document and keys; an external issuer's key set | Fetched again at first use. |
| The cache of client metadata documents | Fetched again on demand. |
| This instance's copy of the revocation list | Empty until the first poll; the instance answers 503 to bearer requests until then, which is today's behaviour. |
| This instance's copy of its own key ring | Loaded again from the key store. |
| The instance id | A new one on every start. |

### D94. Stale claims this makes true or false
When D90 is built, three sentences on main change meaning and are
changed with it (read at `82f2c4c`): `docs/design.md`, "The host
brings its own backend", said of sessions, policies, grants and
signing keys; ADR-0012 on main, "Janiform ships no database driver"
(amended in janiform#88); and the README's list of what is still
open, where janiform "ships only in-process stores for them". Card D1
has the rest.

### What proves it
- Each new store passes its contract suite on all three backends,
  with the restart case.
- A migration test per backend: a database made at version 1 by the
  previous release's code is opened by the new one, moves to version
  2, and the version-1 contract suites still pass on it.
- The rule against dropping, by test: the previous release's stores
  connect to a version-2 schema through their own version check, and
  its contract suites pass there. Against janiform#88 at `69222a2`
  this fails at connect; it is the test the floor exists to pass.
- A store older than the floor is refused, and so is one newer than
  the schema.
- The reader the floor cannot stop, by test: a store connected at
  version 1 stays connected while version 3 drops what it reads, and
  its next read fails. The test pins that the connect check does not
  cover it, so stopping it first is the only guard.
- A test that no session store is called with, or returns, a value
  that works as a cookie.

## Alternatives considered
- **Leave sessions and policies to the host.** Today's position; the
  Context says why it stopped being enough.
- **A schema per store, each with its own version.** Four numbers to
  keep consistent, and a migration that touches two stores has no
  single transaction to run in.
- **`sqlx`'s own migrator.** It wants migration files and a table of
  its own; janiform#88 chose a list of statements in code, checked by
  its own tests, and one mechanism is easier to reason about than two.
- **Encrypting the session table.** The key would sit beside the
  database, as ADR-0019 says of the file. A digest needs no key.
- **Pending logins and authorizations in an encrypted, signed
  cookie.** Any instance
  holding the key finishes the flow, with no sticky routing and no
  write on an unauthenticated route. A pending login would fit: a
  nonce, the PKCE verifier and a start time, and the provider's
  single-use code catches a replay. A pending authorization does
  not: it is changed after it is created, it can carry a client's
  whole metadata document, and matching `state` does not make a
  cookie single use, so consuming it
  once needs server state anyway. ADR-0005 set the same idea aside
  for the same reason. It also needs a key every instance shares.
  It is welcome if it can be done securely, and may come back
  for the login half.
- **Each backend migrating in its own way,** SQLite at open and
  Postgres on the call. This ADR's first recommendation; D91 says
  why one rule was chosen.

## Consequences
- "janiform on SQLite" and "janiform on Postgres" each mean one thing.
- ADR-0019's store grows from two traits to four. Its lock and its
  file decisions are untouched, and all four stores share its one
  connection: a second is refused by its lock, so janiform#88's pool
  for each store is not the model. A session `load` runs on every
  authenticated request (`src/layer.rs:160`) and waits behind grant
  writes there.
- janiform#88 can merge as version 1 with two stores once its version
  check has the floor. The other two arrive as version 2, which is
  also the first proof that a schema can move.
- `SessionStore` changes shape once (choice 4).
- Two more kinds of state become store state: pending logins and
  pending authorizations (D93). Whether they are a fifth trait or
  part of an existing one is the design's to say; ADR-0019's store
  and janiform#88's each gain them.
- The multi-instance runbook loses its sticky-routing rule when D93
  is built, and not before.
- Every upgrade has one explicit step, `migrate`, on every backend.
  The first start of a new host has none: an empty store creates
  itself (D91).
- Every later table (audit, if it goes in the store; a client store
  with DCR) has a rule to arrive by.

## The four choices, as decided
Decided, 2026-11-12 and 2026-11-13. This ADR
recommended the first and the fourth as chosen, and the other of the
two choices for the second and the third.

1. Sessions and policies join every shipped store. The cost taken:
   durable policies are promised before P1 designs them.
2. No store migrates by itself. `migrate` is the host's explicit
   call on every backend, and a store on an older schema refuses to
   start and names the call. The criterion chosen:
   predictable for the operator, on every backend now and
   later, before one step saved.
3. Pending logins and authorizations move into the stores, and
   sticky routing goes. The cost taken: a store write on two
   unauthenticated routes, which the design must bound.
4. A session store is handed a digest, never the cookie. It breaks
   nobody: janiform is not live.

Decided since, 2026-11-13, under the second (D91): a store that does
not exist yet creates itself at first start, so `migrate` only ever
means an upgrade. The cost taken: a mistyped name or path starts on
a fresh, empty store and does not refuse.
