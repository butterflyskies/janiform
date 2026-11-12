# ADR-0021: What a shipped store keeps: all four stores from one backend, one schema that moves forward, and a named list of what is lost on purpose

## Status
Proposed (janiform#90, card F2). Not built. Nothing here is decided.
The maintainer counted "most of" janiform#90's gaps as base
functionality (Lacuna message 1570356651427635292); this ADR turns that
into three choices, gathered at the end, and the parts are built only
once they are made. The number 0021 and the decision numbers D90 to D94
are provisional (ADR-0019 is janiform#87 and ADR-0020 is janiform#91,
neither merged).

## Context
janiform has four store traits. Read on main at `a75aaa3` and on
janiform#88 at `02ff5e7`:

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
when janiform began to ship stores, and when ADR-0019's SQLite store
became the default.

Two more facts shape the decisions:

- **The schema has one version and no way to a second.** janiform#88's
  `migrate` creates version 1 on an empty schema, accepts version 1,
  and answers `UnknownVersion` to anything else. Adding two stores to
  a shipped backend is a second version, so the way forward has to be
  decided before either store is built.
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

**Open, for the maintainer (1):** sessions and policies join every
shipped store, as proposed. The other choice keeps them the host's
and says so loudly in the runbooks.

### D91. One schema per backend, and it only moves forward
Proposed, for both SQL backends:

- One version number covers every table of every store. Sessions and
  policies are added as version 2, not as schemas of their own with
  versions of their own.
- A version is a list of statements, as `schema::V1` is in
  janiform#88. Moving up runs each missing version's list in order,
  each in one transaction that also writes the new number.
- Nothing is dropped or rewritten in place by a migration. A column
  or table stops being used in one release and is removed in a later
  one, so the release before can still run on the newer schema. This
  is what makes janiform#88's runbook rule hold for more than one
  version: "roll back the application, not the schema".
- A janiform that finds a version newer than it knows refuses to
  start, as today.

How each backend runs it differs, because who else might be running
differs:

- **Postgres:** by the host's explicit `migrate` call at deploy, under
  the advisory lock janiform#88 already takes. Other instances are
  live while it runs, which is why the rule above forbids a migration
  the older release cannot survive.
- **SQLite:** at open. ADR-0019's lock means nobody else has the
  file, so there is no one to coordinate with and nothing to gain
  from making the host ask.

**Open, for the maintainer (2):** SQLite migrates itself at open and
Postgres only when asked, as proposed. The other choice is one rule
for both, the explicit call: uniform, and one more thing for a
single-machine host to do after every upgrade.

### D92. A stored session is keyed by a digest, not by its cookie
Proposed: the SQL session stores keep SHA-256 of the session id and
never the id. A lookup hashes the cookie's value and searches for
that. janiform#88 already keeps long keys as SHA-256 digests, for row
size; this is the same shape for a different reason.

Why: a read of the table, a backup, or an export (card P5) must not
be a set of working cookies. The signing ring's private keys are
already in the store unencrypted, and janiform#88's runbook says so;
that is not a reason to add every user's session to what a leaked
backup gives away.

What it costs: nothing at run time worth measuring, and a session can
no longer be looked up from the database by eye. Lookup by person
(D90) is how an operator finds one.

janiform#88 already does this for the secrets it holds: its `codes`
and `refresh` tables have `digest bytea PRIMARY KEY`
(`src/postgres/schema.rs`), so an authorization code or a refresh
token is not readable from the database either. Sessions would be the
one bearer secret stored whole; this makes them like the rest.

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
multi-instance runbook says. ADR-0005 and ADR-0012 each say a store
for them "may come" later. This ADR does not bring it forward. It is
the one row a host with a load balancer will ask about.

**Open, for the maintainer (3):** the list as it stands, pending
logins and authorizations included. The other choice moves those two
into the stores, which ends the sticky-routing rule and adds two
tables that are written on every login.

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
- The rule against dropping, by test: the previous release's contract
  suites pass against a version-2 schema.
- A test that the session table holds no value that works as a cookie.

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
- ADR-0019's store grows from two traits to four. Its lock, its one
  connection and its file decisions are untouched.
- janiform#88 can merge as version 1 with two stores. The other two
  arrive as version 2, which is also the first proof that a schema
  can move.
- Every later table (audit, if it goes in the store; a client store
  with DCR) has a rule to arrive by.

## The three choices, together
1. Sessions and policies join every shipped store (recommended), or
   stay the host's.
2. SQLite migrates itself at open and Postgres only when asked
   (recommended), or both only when asked.
3. Pending logins and authorizations stay in memory (recommended), or
   move into the stores.
