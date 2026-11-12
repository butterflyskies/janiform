# ADR-0021: What a shipped store keeps: all four stores from one backend, one schema that moves forward, and a named list of what is lost on purpose

## Status
Proposed (janiform#90, card F2). Not built. Nothing here is decided.
The maintainer counted "most of" janiform#90's gaps as base
functionality (Lacuna message 1570356651427635292); this ADR turns that
into four choices, gathered at the end, and the parts are built only
once they are made. The number 0021 and the decision numbers D90 to D94
are provisional (ADR-0019 is janiform#87 and ADR-0020 is janiform#91,
neither merged).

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
that to the host on purpose, when every store was the host's (Lain's
summary, Lacuna message 1570354319314788504). It stopped being enough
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

**Open, for the maintainer (1):** sessions and policies join every
shipped store, as proposed. Its cost is the paragraph above: durable
policies are promised before their design exists. The other choice
keeps them the host's and says so loudly in the runbooks.

### D91. One schema per backend, and it only moves forward
Proposed, for both SQL backends:

- One version number covers every table of every store. On Postgres,
  sessions and policies are added as version 2, not as schemas of
  their own with versions of their own. A backend not yet built
  (SQLite) can start at version 1 with all four.
- A version is a list of statements, as `schema::V1` is in
  janiform#88. Moving up runs each missing version's list in order,
  each in one transaction that also writes the new number.
- **An ordinary version only adds.** Its migration may create tables
  and columns and fill them from old ones. It does not change or
  remove anything the previous release reads or writes. What a
  release stops using, the next release's migration may drop. So the
  release before can still run on the newer schema, which is what
  makes janiform#88's runbook rule hold for more than one version:
  "roll back the application, not the schema".
- **The same for values.** A grant's `state`, a revocation's `kind`
  and a key's state are decoded strictly (janiform#88,
  `src/postgres/grants.rs:139-145`; `KeyState` in `src/keys.rs`): a
  value the reader does not know is a decode error on every poll or
  key load, with no migration involved. A new value is taught to
  readers in release N and written from release N+1.
- **The schema records two numbers:** its version, and the oldest
  version whose code can run on it. A store refuses when its own
  version is older than that floor. One that is newer than the
  schema finds it not migrated yet: on Postgres it refuses, and on
  SQLite it applies an ordinary version itself (below). An ordinary
  version leaves the floor where it is. The floor of each version is
  also in the code's own list of versions, since a file not yet
  migrated cannot say what the next version will require.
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

How each backend runs it differs, because who else might be running
differs:

- **Postgres:** by the host's explicit `migrate` call at deploy, under
  the advisory lock janiform#88 already takes. Other instances are
  live while it runs, which is why an ordinary version may not make a
  change the older release cannot survive.
- **SQLite:** an ordinary version at open. ADR-0019's lock means
  nobody else has the file, so there is no one to coordinate with.
  A breaking version is never run at open: if any pending version
  raises the floor, the store refuses and names the explicit call,
  because after it the previous release cannot open the file. That
  call is janiform's own, a function that opens the file itself with
  every instance stopped: under ADR-0019's lock nothing can migrate
  the file beside a running janiform, as a Postgres migration runs
  beside the live service.

**Open, for the maintainer (2):** SQLite migrates itself at open and
Postgres only when asked, as proposed. Its cost: starting the new
release moves the file with no moment for the host to back it up
first, and under ADR-0019 the file cannot be copied while janiform
runs and the shape of a backup is still open there. The floor makes
that survivable for an ordinary version (the previous release still
opens the file), and a breaking version asks. The other choice is one
rule for both, the explicit call: uniform, a moment to back up every
time, and one more thing for a single-machine host to do after every
upgrade.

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
is how an operator finds one); and one breaking change to the trait,
below.

janiform#88 already does this for the secrets it holds: its `codes`
and `refresh` tables have `digest bytea PRIMARY KEY`
(`src/postgres/schema.rs`), so an authorization code or a refresh
token is not readable from the database either. Sessions would be the
one bearer secret stored whole; this makes them like the rest.

**Open, for the maintainer (4):** the digest in the trait, as
proposed. Its cost: `SessionStore` changes for every host that wrote
its own, a breaking change, and a host whose own store is durable
signs every person out once at that upgrade, because the sessions it
holds are keyed by the raw id. The other choice hashes inside the SQL
stores and leaves the trait alone; then P2 can revoke all of a
person's sessions but not one of them, and a P5 export either leaves
sessions out or carries working cookies.

### D93. What is lost on restart, on purpose
Proposed: these stay in process memory in every backend, and this
list is the record that someone chose it.

| What | After a restart |
|:--|:--|
| Pending logins (between `/login` and `/callback`) | The person starts the login again. ADR-0005 already says so. |
| Pending authorizations (between `/authorize` and `/consent`) | The client starts the authorization again. |
| The provider's discovery document and keys; an external issuer's key set | Fetched again at first use. |
| The cache of client metadata documents | Fetched again on demand. |
| This instance's copy of the revocation list | Empty until the first poll; the instance answers 503 to bearer requests until then, which is today's behaviour. |
| This instance's copy of its own key ring | Loaded again from the key store. |
| The instance id | A new one on every start. |

Both pending tables matter for more than a restart: with two
instances they need sticky routing for ten minutes, as the
multi-instance runbook says. Both were deferred on purpose: ADR-0005
keeps the login table in process "until the store exists", and
ADR-0012 says of pending authorizations in the store, "It can come
later, with the login-state store ADR-0005 defers". This ADR does not
bring it forward. It is the one row a host with a load balancer will
ask about.

**Open, for the maintainer (3):** the list as it stands, pending
logins and authorizations included. The other choice moves those two
into the stores, which ends the sticky-routing rule at the cost
ADR-0012 names: "a store write for every `/authorize`, an
unauthenticated route", and the same for every `/login`.

### D94. Stale claims this makes true or false
When D90 is built, three sentences on main change meaning and are
changed with it: `docs/design.md`, "Sessions and policies sit behind
traits; tokens will later"; ADR-0012 on main, "Janiform ships no
database driver" (amended in janiform#88); and the README's list of
what is still open, which names "storage for tokens". Card D1 has the
rest.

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
- Every later table (audit, if it goes in the store; a client store
  with DCR) has a rule to arrive by.

## The four choices, together
Each has a cost, named where the choice is made.

1. Sessions and policies join every shipped store (recommended;
   durable policies are promised before P1 designs them), or stay the
   host's.
2. SQLite migrates itself at open and Postgres only when asked
   (recommended; no moment to back the file up first), or both only
   when asked.
3. Pending logins and authorizations stay in memory (recommended;
   sticky routing stays), or move into the stores (a store write on
   two unauthenticated routes).
4. A session store is handed a digest, never the cookie (recommended;
   a breaking change to `SessionStore`, and a host with its own
   durable session store signs everyone out once at that upgrade), or
   the SQL stores hash inside and one session cannot be revoked by an
   operator.
