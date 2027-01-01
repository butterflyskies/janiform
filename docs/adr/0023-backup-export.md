# ADR-0023: Backup export and import: a feature over the store traits, the same on every backend, with private keys and sessions left out unless asked

## Status
Proposed (janiform#109; card P5 of janiform#90). Built (janiform#128;
see the status note below). ADR-0019
D83 decided that backup is janiform's to give, probably not by direct
`sqlite3` access, and left its shape open with a direction: a logical
export and import at the level of the store traits, the same on
memory, SQLite and Postgres, which would also move an instance from
SQLite to Postgres, and could leave the signing ring's private keys out
unless asked for. It asked whether the export is its own ADR and
increment; this is the ADR, and the increment is its own issue. The
direction since, 2026-11-21, is that the backend store is an
implementation detail and export is the function: the export is
specified over the traits, not as a dump of each backend. D99 to D106
propose that shape. The number 0023 and the decision numbers are
provisional. The five questions the code and the ADRs could not settle
are decided, each as proposed, on 2026-11-22; each is marked
**Decided** where it arises and gathered at the end. Who decided what
is in PR #124's comments.

**Status note, janiform#128, not an amendment of the decisions below:**
D99 to D106 are built, in three changes. D105: `GrantStore` and
`SessionStore` gained `export` and `import`, required, on the memory,
SQLite and Postgres stores, with the contract cases; the three digests
are public and `MemoryGrantStore` keys by them; `AuditPoint` gained
`Export` and `Import`. D99 to D104: `Janiform::export(actor, scope)` and
`Janiform::import(actor, export)` on the handle, `ExportScope` with
`with_signing_key_seeds` and `with_sessions`, and `Export` with
`encode`, `decode` and `contents` (`src/export.rs`, and the bytes in
`src/export/format.rs`). Where the code chose a detail the text leaves
open: `AuditRecord` gained `export`, the export's `Contents`, so the
record can name the seeds, the sessions and each count (D99); a policy
store that holds no set yet (`PolicyStoreError::Empty`) exports no
policy section; the policies are parsed and the ring is checked by
`decode`, so an `Export` exists only checked, and the import's step 1
checks the stores and the range again; a ring with keys at generation 0
is refused by `decode`, since step 2 reads generation 0 as a store never
written, and so by `export` too (`ExportError::UnwrittenRing`), so no
export is made that its own decoder refuses; `decode` refuses a grant or
session section holding a key twice; `ImportError::Refused` carries no
`ReplaceError`, whose text may quote a probe's values (invariant 54);
and `Imported` and `ImportError::Partial` name the stores written as
`ExportSection`s, the failed store holding its section or not, as a
step whose outcome is unknown leaves it. D106's procedure is in
`docs/runbooks/multi-instance.md`. "What proves it" is
`tests/export_import.rs` and `tests/export_round_trip.rs`, beside the
contract cases; the round trip's Postgres leg runs where
`JANIFORM_POSTGRES_URL` is set.

Workspaces (ADR-0030) came later, and an export does not carry them. It
refuses instead: see "Amendment: an export refuses to leave workspaces out",
at the end.

## Context
Read on main at `c92e329`. What each trait can give an export today:

| Trait | Read everything it holds | Write everything in one step |
|:--|:--|:--|
| `SigningKeyStore` | `load()`: the whole ring, seeds included | `replace(0, ring)`: writes only into a store never written, generation 0 |
| `PolicyStore` | `current()`: both sources | `replace(policies)`: a whole set (ADR-0022 D98) |
| `SessionStore` | no: `load` by digest only | no: `save` takes one record |
| `GrantStore` | no: every read is by a key (a digest, a grant id, a principal, a client); `revocations_since(None, now)` lists the live revocation entries, and nothing else | no: a grant appears only through `take_code` of a stored code, and no call sets a subject's generation |

So two of the four traits cannot be exported or imported at all through
the methods they have (D105).

Four more facts shape the decisions:

1. **The SQL stores keep some records by digest alone.** The Postgres
   schema's module doc: "`subjects` and `consents` keep the digest
   alone: no call reads their ids back, so a person's ids are not kept
   there in the clear" (`src/postgres/schema.rs`; the SQLite schema says
   the same). Used assertions are kept by `key`, the digest of the
   client and the `jti`, and an expiry. `MemoryGrantStore` keys the same
   three maps by the ids themselves (`Codes::subjects`,
   `Codes::consents`, `MemoryGrantStore::assertions` in
   `src/grants.rs`). An export that is the same on every backend can
   carry only what every backend keeps: the digest.
2. **The four stores share no transaction.** Each Postgres store is
   connected with "a pool of its own" (`PostgresConfig::grant_store`
   and the three beside it, `src/postgres.rs`). The memory stores are
   four objects, and `MemoryGrantStore` alone holds three locks
   (assertions, buckets, and codes with grants). Only SQLite, with its
   one connection (ADR-0019 D79), could run one transaction over all
   four.
3. **No stored record refers to another store.** A refresh token names
   its grant, a revocation entry a grant or a subject, a tombstone its
   grant: each in the grant store. A session, the key ring and the
   policies name nothing stored elsewhere. This was read from the four
   traits and the memory stores; no test checks it.
4. **Every SQL call has a short bound.** Postgres: a statement timeout
   of 5 s and a call timeout of 10 s by default
   (`DEFAULT_POSTGRES_STATEMENT_TIMEOUT`,
   `DEFAULT_POSTGRES_CALL_TIMEOUT`). SQLite: a call waits at most 5 s for
   the one connection (`DEFAULT_SQLITE_CONNECTION_DEADLINE`). A read of
   a whole store can take longer than either; no call janiform makes
   today reads more than a key's worth or one list. Not measured.

What a store must not lose is already listed. Invariant 52
(`docs/authorization-server.md`) names, field by field, what a store
opened again on the same data must answer as though it had never been
interrupted. An import onto another store makes the same promise across
backends, so D100 starts from that list.

## Decision

### D99. Export and import are two methods on the handle, over the store traits
Proposed:

```rust
impl Janiform {
    pub async fn export(&self, actor: &Actor, scope: ExportScope) -> Result<Export, ExportError>;
    pub async fn import(&self, actor: &Actor, export: Export) -> Result<Imported, ImportError>;
}

impl Export {
    pub fn encode(&self) -> Vec<u8>;
    pub fn decode(bytes: &[u8]) -> Result<Export, DecodeError>;
    pub fn contents(&self) -> &Contents; // the sections, what is in them, their counts
}
```

The handle reads and writes each store only through the trait object it
holds: the session store, the policy store, and the authorization
server's grant and key stores. Nothing in either method names a
backend, so the same two calls move memory, SQLite, Postgres or a
host's own store, in any direction. A handle with no authorization
server exports no grants and no keys, and one with no policy store no
policies. `Contents` says which sections are there.

They are administrative acts under ADR-0020: methods on the handle
(D84), each naming its `Actor` (D86), each audited (D85):

- **Export is a lookup that reads what belongs to people.** Under
  `AuditMode::Required` its record is written after the read, and a sink
  that fails returns `AuditUnacknowledged` without the export: D85's
  rule for such a lookup. An unaudited export carrying the seeds is the
  case that rule is for.
- **Import is an act that writes.** Its record follows the writes, and
  an unacknowledged record returns the act's result inside the error
  (D85, point 3). Before it returns, it updates this instance's own
  copies (D85, point 2): the validator's key ring and the published key
  set take the imported ring, as after `rotate_signing_key`, and the
  revocation list holds the imported entries, as after
  `revoke_subject`.
- `AuditPoint` gains `Export` and `Import`. The record names whether the
  seeds and the sessions were included (D101) and the count of each
  section, never a value.

The host calls them. **janiform ships no command-line tool.** It is a
library that "reads no file, environment variable or flag" (the
multi-instance runbook). A tool would need the host's configuration and
stores to build a handle, which only the host has. Against a running
embedded store it could not open the file at all (ADR-0019 D81), and
ADR-0020 already places any tool as a client of the admin router (D88).
A host that wants `myhost export` writes that subcommand around these
two calls. Whether the admin router offers them, and whether it ever
answers the seeds over HTTP, is for that router's own increment.

Why the handle: it is the only place that holds the audit sink, the
actor and this instance's copies, which ADR-0020 D84's first fact says
a call on a store does not reach. Functions over the traits alone are
under Alternatives.

What it costs: a handle needs a whole `Config`, so a host that moves
stores builds two handles, one on each set. And both methods wait for
D86's `Actor`, which is not built: the increment brings it if D86's own
increment has not.

### D100. An export holds what a restart must keep, in the form every store keeps it
Proposed: for each store, an export holds what invariant 52 requires a
store opened again to answer, as of one `now` read from the handle's
clock, less what the contract lets a store forget by that `now`, and
less what D101 leaves out unless asked.

| Store | In the export | Left out, and why |
|:--|:--|:--|
| Grants | live codes, whole; taken codes' tombstones as digest, grant and expiry; grants `Pending` or `Active` and still kept under D47, each with its client, issuer and subject, scope, resource, generation, `live_until`, absolute end, and every refresh digest, current or used, with its expiry; subjects' generation records (digest of issuer and subject, generation, `live_until`); the revocation list's live entries, oldest first; remembered consents (digest of the four ids, scope); used assertions (digest of client and `jti`, `exp`) | the issuance buckets, the store's issuance clock, and every instance's dispute and give-way (below); revoked grants and their refresh digests, which D47 lets a store forget at once, and whose live tokens the list's grant entries cover; the admission caps, which are configuration (ADR-0020 D89) |
| Signing keys | the ring, its generation, each key's state and creation time; the seeds only when asked (D101) | the seeds, by default |
| Sessions | only when asked (D101): digest, issuer, subject, expiry and `auth_time` of each session live at `now` | every session by default; an expired one always |
| Policies | both sources | the probes, which are not stored (ADR-0022 D97); the store's generation (D104) |

The issuance limit departs from invariant 52's list, which keeps the
buckets and each instance's give-way across a restart. An
`InstanceId` is made once per process (`InstanceId::random`), so none
of the source's will ever call the target, and its disputes and
give-ways mean nothing there. The store's clock is the latest of the
source's callers' clocks; carried over, it would dispute a target whose
clocks are behind it. Left out, the target's buckets are full, which
costs at most one burst of the deployment's capacity, the amount
`charge_issuance`'s documentation already allows for each give-way.
**Decided (question 5):** the issuance limit's state is left out, and
the target's buckets start full.

The digest of a subject, a consent or an assertion is the one the SQL
stores key by: `sql_encode::key`, a kind byte and each part preceded by
its length, under SHA-256. The memory store computes the same digests
(D105).

Why the restart list: an import onto another store is a restart onto
another backend, and invariant 52 already says what must not be lost
across one. Why "at `now`, less what may be forgotten": the stores
forget on different schedules (`MemoryGrantStore` prunes at later
calls; the SQL stores keep `keep` and `forget` columns), so what a store
still happens to hold is not a fact about the deployment, and what the
contract requires at an instant is. It is also what makes two exports
of one state the same bytes (D103). Why digests: they are all the SQL
stores keep (Context, fact 1).

What it costs: an export carries person-related data, as the file and
its backups do (the one-instance runbook lists it): issuer, subject
and client ids, redirect URIs, scopes, a consent history, policy
sources that may name people, and unsalted digests that confirm a
guessed subject. It needs the retention policy a backup needs.

### D101. Private seeds and sessions are out unless asked, each by name
Proposed: `ExportScope::default()` holds neither.
`ExportScope::with_signing_key_seeds()` adds the ring's seeds, and since
ADR-0027 D126 the PKCS#8 document of an RS256 key, which has none; and
`ExportScope::with_sessions()` adds the sessions. Each is a call a
reviewer finds by name at the call site, as ADR-0020 D86 wants a
left-out actor to be "a constant someone wrote and a reviewer can see".
`Contents`, the export's header and the audit record each say whether
each is in.

**Seeds.** Without them, nothing in the export can rebuild the ring:
`KeyRing` has no public constructor, and the crate's own
(`KeyRing::checked`) takes `SigningKey`s, which are made from a seed.
So the import of an export without seeds leaves the target's ring empty,
and the target makes a key at its first issuance, as a fresh store does
("The signing key ring is created in `keys` at the first issuance",
`Janiform::with_authorization_server`). Every access token the source
signed then stops verifying at the target: the client is refused once,
refreshes, and its refresh token works, because the grant was carried.
That cost is bounded by the access token lifetime. With the seeds, the
ring moves whole and every unexpired token still verifies.

Why the seeds are out by default: they let their holder sign as the
deployment. An export that leaks without them yields no token; one with
them yields any token the issuer could mint, until the ring rotates,
and a compromise rotation at the source (`rotate_signing_key(true)`)
does not reach a copy. A backup kept in a second place is the common
case; a move that keeps tokens valid is a deliberate act, and asks.

**Sessions.** Each is kept under a digest (ADR-0021 D92), so an
exported session is not a working cookie. Two things still count
against carrying them by default. A restore brings back every session
signed out since the export, and "a logout cannot be replayed, since
the host never holds a session's digest" (the multi-instance runbook,
"Restoring the store from a backup"): a stolen cookie its owner signed
out of works again. And a lost session costs one sign-in, where a lost
grant costs a consent and every refresh token. So sessions are cheap to
drop and grants are not. Asking for them is for a move with the traffic
stopped (D106), where carrying them signs nobody out and brings nothing
back. **Decided (question 1):** sessions are out of an export unless
asked for by `with_sessions`.

### D102. Each store is read in one consistent step, and no snapshot spans the stores
Proposed: `GrantStore::export` and `SessionStore::export` (D105) each
answer one consistent read of their store: on Postgres one read-only
`REPEATABLE READ` transaction, as a policy store's `current` already
reads (ADR-0022 D95); on SQLite one `BEGIN IMMEDIATE` on the one
connection; in memory, under each lock the store holds.
`SigningKeyStore::load` and `PolicyStore::current` already promise one
snapshot each. The handle reads the stores in a fixed order (grants,
keys, sessions, policies) and promises nothing across them. Writes go on
while it reads: a write a store's read did not see is not in the
export, as with any backup.

This departs from ADR-0020 D85's rule for a lookup, "one statement or
one transaction, never an answer put together from two reads that a
write could fall between", and says so. Why: no transaction spans the
stores on two of the three backends (Context, fact 2), and no stored
record refers across stores (fact 3). A write that falls between two
stores' reads leaves each section consistent, and the whole as two
moments, never a record whose reference is missing. `MemoryGrantStore`'s
three locks are the same case inside one store: each of its methods
takes one of them and never two (read in `src/grants.rs`), so no
invariant spans them; and one of the three, the issuance buckets', is
not exported at all (D100).

What it costs: each read is as long as its store. On SQLite it holds the
one connection, so every other call waits behind it, and one that
waits past the connection deadline (5 s by default) answers `Backend`:
an export of a large SQLite store on a live instance is a short outage.
On Postgres the read blocks no writer, but can run past the statement
and call timeouts (fact 4), so export and import carry bounds of their
own (D105). Neither cost is measured. For a move the host stops traffic
first (D106). For a backup the outage is the price of D81's lock, which
keeps every other reader off the file.

No act writes two stores in one call. Ending a person's sessions (card
P2 of janiform#90) is an audited act of its own on the handle, apart
from revoking their grants (janiform#126), so each act writes one
store, and an export never falls inside an act. It can fall between
the two: an export taken after a person's grants are revoked and
before their sessions are ended holds the revocation and the live
sessions. After a restore from it, that person's sessions are ended
again; how, is the act's own design (janiform#126). **Decided (question 2):** no transaction over all four
stores; one read and one write per store.

### D103. The format: a header with a version and a digest, then a body in canonical order, read whole
Proposed: `Export::encode` writes one line of JSON, the header, and then
the body, one JSON object with a section for each store.

- **The header** holds `format` (`"janiform-export"`), `version` (1;
  since ADR-0027 D117 2, whose signing keys each name their algorithm,
  `alg`; since D126 3, which can hold an RS256 key, its private half
  `rsa_pkcs8` in place of `seed`; versions 1 and 2 are still read, each
  key of version 1 as Ed25519),
  the janiform version that wrote it, `exported_at` (D100's `now`), the
  sections present, whether the seeds and the sessions are in (D101),
  the count of records in each section, and the body's length and
  SHA-256, over its exact bytes.
- **Values keep their shapes exactly** (invariant 55): an instant as
  seconds and nanoseconds, and a bound the stores hold as never (a grant
  with no `until`) as `null`, as the SQL columns keep it; an id as a
  JSON string, one holding a NUL included; a digest or a seed as
  base64url; a generation as an unsigned 64-bit number, which
  `serde_json` reads exactly (a reader other than janiform may not).
- **A count no shipped store can hold is refused, before any write.**
  The SQL stores keep a subject's generation, a grant's, and a subject
  entry's cutoff in a `bigint` through `sql_encode::count`, which
  refuses one past `i64::MAX`; the memory store holds any `u64`. So an
  export that holds one past `i64::MAX` is refused: by `export` itself,
  so that no export exists that a shipped store could not take, and by
  `decode` and D104's first step, for a file made some other way. The
  ring's generation is the exception: the SQL stores keep it as its 64
  bits (`sql_encode::bits`), so every `u64` fits. A host's own store
  with a narrower range refuses in its own import step, which is late
  (D104's `Partial`); its contract suite holds it to these ranges.
- **Canonical order.** Each section is sorted by its key's bytes, and the
  revocation list keeps its own order. Two exports of one state at one
  `now` have the same body, byte for byte, whatever backend wrote them.
- **Checked on decode, in this order, before anything is used:** the
  format name; the version, refused when this release does not know it,
  never read on a best effort; the length and the digest; a strict
  decode, in which an unknown field is refused, as ADR-0021 D91 decodes
  stored values strictly; the counts against the header.
- **The digest catches truncation and damage. It is not
  authentication:** whoever can edit the file can compute it again. D104
  says what an import trusts.
- **Compatibility.** A release reads every format version from 1 to its
  own and writes only its own. The format's version rises when what a
  section holds changes, not with the schema: a schema version that only
  moves columns changes nothing here. A release that stops reading a
  version says so under Breaks in `CHANGELOG.md`. An older release
  refuses a newer export, so going back a release means an export taken
  by that release.
- **Whole, in memory.** `export` returns the value and `encode` its
  bytes. D102 reads each store whole anyway, to keep its transaction
  short, and a streaming writer would need an async write trait that
  janiform's `tokio` features (`sync`, `time`; AGENTS.md §5.5) do not
  include. A stream form can be added beside it later without changing
  the format.
- **JSON,** because `serde_json` is already a dependency, so `deny.toml`
  is unchanged, and an operator can read the header with any tool.
- **Errors carry no value.** `DecodeError` names the part (header,
  version, digest, a section) and the kind of failure, never the text it
  met. serde's own messages for a wrong type quote the value they found
  (known from serde, not run here), so they are not passed on
  (invariant 54; AGENTS.md §7). `Export`'s `Debug` prints its
  `Contents`, never a seed, as `KeyRing`'s already does.

The encoded bytes are a secret when the seeds are in them. janiform
writes no file and encrypts nothing (the key would sit beside it, as
ADR-0019 D82 says of the database). The host keeps an export where it
keeps the database's backups, under its own encryption if it has any.

### D104. An import goes into empty stores, is checked whole before its first write, and writes each store in one step
Proposed, in this order:

1. **The export is checked.** D103's checks; the policy sources through
   `Policies::parse`, strict as always (AGENTS.md invariant 28), so a
   set the target's Cedar refuses refuses the import; the ring through
   the checks its deserialization already runs (one Current key, at
   most one Next, no key id twice); every count within what every store
   janiform ships holds (D103); and every section against a store the
   handle holds. A section for a store the handle lacks is refused, and
   a store with no section is left as it is.
2. **The target is read, and must be empty.** Before any write the
   handle reads, of the ring, grant and session stores, each one it
   holds, through what the traits let it read: the ring through
   `SigningKeyStore::load`, which must answer generation 0 and no keys,
   a store never written; and the grant and session stores through their
   `export(now)` (D105), each of which must answer nothing. A handle
   with an authorization server holds all three; one without holds the
   session store alone, and only that is read. A store that answers
   anything is `ImportError::NotEmpty`, naming it. Every import needs
   each of these stores the handle holds to be empty, whatever the
   export holds: one without seeds or without sessions writes no ring
   or no session, and still refuses a target that holds one, so that
   no import ever leaves a
   target's own ring or sessions beside the source's grants. Merging is
   not offered: two generations of one subject, two revocation lists,
   or two grants under one id have no merge that keeps D12's
   guarantees.
   **The policy set is the exception.** It is not read for emptiness:
   it is replaced whole, whatever the target holds (step 3). A set is
   replaced whole and the last write wins (ADR-0022 D98), so there is
   nothing to merge; and `MemoryPolicyStore` has no empty state, since
   `MemoryPolicyStore::new` takes a set. **Decided (question 3):** a
   target's policy set is replaced whole, through the handle's probes.
3. **The policies are written first,** with `PolicyStore::replace`
   through the handle's store, so that handle's probes run against the
   set (ADR-0022 D97). It is the one write whose refusal depends on
   what the export holds, and a `PolicyStore` cannot run a probe
   without replacing, so it goes before every other write: a probe that
   refuses the set is `ImportError::Refused`, and nothing has been
   written anywhere.
4. **Then grants, sessions and keys, each in one atomic step.** A
   store's import writes all of its section or none of it (invariant
   53). `GrantStore::import` and `SessionStore::import` check again,
   inside their own step, that the store holds nothing, and answer
   `NotEmpty` if it does; the ring is written with `replace(0, ring)`,
   which answers `Conflict` for a ring written since step 2. An export
   whose ring is empty, or that holds no seeds, writes no ring.
5. **Across stores there is no step** (D102). A failure in step 4
   answers `ImportError::Partial`, naming the stores written, the
   policy store first among them when the export held a set. The
   target is then discarded, not
   repaired: a new SQLite file, a new Postgres schema, a new process
   for memory. A second import onto it is refused at step 2 once the
   grants, the sessions or the ring hold something. When nothing but the
   policies was written, it can pass, since step 2 does not read the
   policy store (#235). A host serves from no handle whose import did
   not answer `Ok`.
6. **Generations and counters.**
   - A subject's generation is written exactly: it must never go back
     ("Kept for good, since a generation must never go back",
     `src/grants.rs`), and a subject entry in the list is a cutoff on it.
   - The ring keeps its own generation.
   - Grant ids, and the digests of codes, refresh tokens and sessions,
     are written verbatim.
   - The revocation list's entries are written in their order and
     numbered by the target. The cursor is not carried: every instance
     on the target polls from none, as after a restore ("Restart every
     instance after the store is restored", the multi-instance
     runbook).
   - The policy store's generation is the target's own, moved by one by
     the replacement. ADR-0022 D95's assumption, that a generation
     names the same sources, holds: no handle on the target has parsed
     any other set under it.
   - The issuance clock is not set (D100).
7. **One instance imports.** The import runs on one handle with no other
   instance on the target, and the others start after it answers. One
   started before would have polled an empty list and kept its cursor.

So the refusals fall in two kinds. In the first, every row but the last leaves every store as it was; the last writes no store but the policy one, which a retry replaces again:

| Writes no store but, at most, the policies; safe to retry | Leaves a target to discard (`Partial`) |
|:--|:--|
| every check of step 1: an unknown format or a newer version, a digest or length that does not match, a body cut short, an unknown field, counts that disagree with the header, a policy set the target's Cedar refuses, an invalid ring, a count past what a store holds, a section for a store the handle lacks | a backend error in step 4 |
| `NotEmpty` at step 2, for the ring, the grants or the sessions | `NotEmpty` or `Conflict` inside step 4: another writer wrote the target between steps 2 and 4 |
| `Refused` at step 3, a probe refusing the set | a host's own store that refuses, inside its step 4, a value janiform's stores hold (D103) |
| a backend error at step 3: no other store is written; the policy store holds its old set or the imported one, as after any `replace` that failed, and a retry replaces it again | |

What step 2 costs: one read of each store it checks, before the
first write. On an empty target each read is small; on a target that is
not empty it is the whole read of D102, on the way to a refusal. And it
is a check, then a write: another writer can write the target between
the two. What covers that is step 7, that nothing else runs on the
target until the import answers, and the second check inside each
store's own step 4, which turns such a write into `Partial`, never a
merge. The ring's second check is of its generation alone: keys another
writer puts there at generation 0 in that gap are replaced, and only
step 7 prevents it. A policy replacement made by another writer in that gap is not
caught: of two replacements the last wins, as D98 has it for any two.

What an import trusts: an export is as trusted as the database it came
from. A forged one hands the target grants, and with seeds a signing
key. A host imports only an export it made, kept as it keeps the
database.

### D105. What the increment adds to the traits
Proposed, required of every store, those janiform ships and a host's
own:

- `GrantStore::export(now) -> Result<GrantExport, GrantStoreError>` and
  `GrantStore::import(GrantExport, now) -> Result<StoreImport, GrantStoreError>`,
  with `StoreImport` either `Imported` or `NotEmpty`;
- `SessionStore::export(now) -> Result<Vec<SessionRecord>, StoreError>`
  and `SessionStore::import(Vec<SessionRecord>, now) -> Result<StoreImport, StoreError>`;
- nothing for `SigningKeyStore` or `PolicyStore`, whose `load` with
  `replace(0, ring)`, and `current` with `replace`, already are an
  export and an import.

Each returns `BoxFut`, as every method of the traits does. "Empty", for
both the handle's read before any write (D104, step 2) and a store's own
check inside its import (step 4), is one rule: `export(now)` would
answer nothing. What the contract lets a store forget by `now` does not
count, and neither does the issuance limit's state, which no export
carries (D100). Around them:

- `GrantExport` and its record types are public, with public fields, so
  that a host's store can build one. `GrantState`, crate-internal
  today, becomes public with them.
- The three digests are public functions, as `SessionDigest::of` is
  (D92): of a subject (issuer and subject), of a consent (issuer,
  subject, client, resource) and of an assertion (client and `jti`).
  They are `sql_encode::key`, which moves out from under the SQL
  features: the memory store needs it in a build with neither.
- `MemoryGrantStore` keys subjects, consents and assertions by those
  digests, as the SQL stores do (Context, fact 1). It answers every call
  as before.
- On the SQL stores, export and import carry a bound of their own, the
  builder's, stated on the store and tested, in place of the per-call
  timeouts (Context, fact 4).
- Each store's contract suite gains the cases of "What proves it", so a
  host's store is held to them as the shipped ones are.

Why two whole-store methods and not narrower ones: no call lists a grant
store, and none writes an `Active` grant or a subject's generation
directly. Narrow calls added one by one (list grants, put a grant) would
let a caller build a grant no flow made, outside any one step. Why
required: a default answering "unsupported" would let a host's store
compile and its export fail at run time, or be skipped, which is the
half-kept state ADR-0021 D90 calls the surprising one. janiform is not
live, so a new required method breaks nobody (ADR-0021, Status).
**Decided (question 4):** the new methods are required of every store,
with no default.

### D106. The move from SQLite to Postgres is the proving case
Proposed, as the procedure the runbooks gain and the test that holds it:

1. Stop traffic to the SQLite instance and keep it running: its file is
   read only through it (ADR-0019 D81).
2. `export(actor, ExportScope::default().with_signing_key_seeds().with_sessions())`,
   so that the move loses nothing, and keep the bytes as a secret.
3. Point the target at an empty Postgres schema, which creates itself at
   first connect (ADR-0021 D91), and build one handle on its stores,
   with the same configuration and the same probes.
4. `import(actor, export)` on that handle. A refusal before any write
   (D104's table, first column) leaves the grants, sessions and ring
   empty, so the schema is fit to use: fix the cause and import again. A refusal of the export or of the
   policy set comes back every time until the cause changes: a probe on
   the target that the source's set fails means the probes, or the set,
   differ, and the import cannot be retried past it. `NotEmpty` means
   the schema was not the empty one meant. On `Partial`, drop the
   schema and go back to 3.
5. Start every instance on Postgres, each awaiting `revocations_ready`.
6. Keep the SQLite file, stopped, until the move is trusted; then
   delete it and the export, both of which hold the seeds.

Postgres to SQLite, for a deployment that shrinks, is the same steps.
Without the seeds, step 2 works too, and every live access token is
refused once at the target (D101). A move keeps the configuration: a
target with another issuer is not a move, and its tokens fail on the
issuer, not on this design.

Why this case: it is the one ADR-0019 D83 names, it crosses the two
backends whose correctness is built differently (ADR-0019 D77), and it
uses every section.

### What proves it
- **Contract cases, run on memory, SQLite and Postgres,** in each
  store's contract suite: an export imported into an empty store of the
  same kind answers every contract call as the source does (the restart
  case's assertions, invariant 52, against the target); an import into a
  store that holds anything is `NotEmpty` and changes nothing; an
  import that fails part-way (a backend error, injected) leaves the
  store empty (invariant 53); an export at a `now` past a record's
  forgetting does not hold it.
- **A round trip, memory to SQLite to Postgres.** A state made through
  the handle's flows (a consent, a live code, a tombstone, grants with
  rotated refresh tokens, a revoked subject, a revoked token, sessions,
  a rotated ring, a policy set) is exported from memory, imported into
  SQLite, exported from it, imported into Postgres and exported again.
  The three bodies are the same bytes, and a refresh token, a session
  cookie and a revoked access token made at the start each behave at
  the end as they did at the start.
- **A refused import that leaves every store as it was,** each case
  checked by reading all four stores after it: a newer version, a
  digest that does not match, a body cut short, an unknown field, a
  policy set the target's Cedar refuses, a ring with two Current keys,
  a subject's generation past `i64::MAX`; a set the handle's probe
  refuses, with the target's grant, session and key stores still empty
  and its policy set unchanged; and `NotEmpty` for each store alone,
  the ring among them: a target whose grants are all forgotten but whose
  ring was written is refused before its grants or sessions are
  written, and so is the import of an export without seeds onto a
  target that holds a ring.
- **A refused import that leaves a target to discard:** a backend
  error injected into the grant store's import step answers `Partial`
  naming the policy store; and a write made to the target between the
  emptiness read and its store's step, by a second handle, answers
  `Partial` with that store's `NotEmpty` and never merges.
- **Private keys absent by default.** An export with
  `ExportScope::default()` holds no seed: the encoded bytes are searched
  for each seed's base64url, computed by the test and not by the code.
  Its import leaves the target's ring empty, the target signs with a new
  key, a source access token is refused at the target, and its refresh
  succeeds. With the seeds, the same token verifies.
- **Sessions absent by default,** the same way, and present with
  `with_sessions`.
- **No value in an error or a log line.** Every `DecodeError` and
  `ImportError`, and every `janiform::audit` event, of the cases above
  is searched for each seed, digest, id and `jti` of the fixture
  (invariant 54).
- **Audit.** Under `AuditMode::Required` with a sink that fails, export
  returns `AuditUnacknowledged` and no export; import returns it with
  its `Imported` inside.

## Alternatives considered
- **A dump of each backend:** `VACUUM INTO` for SQLite, `pg_dump` for
  Postgres. Fast and whole, and each is a copy of its backend's own
  shape: it cannot move between backends and always carries the seeds.
  It is the per-backend shape the direction in Status turns away
  from, and a Postgres host keeps `pg_dump` regardless (ADR-0021 D91:
  backups there stay the host's own tooling).
- **Functions over the traits, with no handle** (`janiform::export(&stores)`).
  They would need no `Config`. They would also write no audit record,
  name no actor and update no instance's copies, which is the gap
  ADR-0020 D84 exists to close.
- **Seeds always in:** a restore keeps every token valid with nothing
  asked, and every copy is a signing key. **Seeds never in:** every move
  re-keys, though a move with traffic stopped should lose nothing.
- **Sessions in by default.** Question 1.
- **One snapshot across the stores.** It needs a read below the traits,
  on SQL backends only. Question 2.
- **Merging on import.** D104.
- **A stream, or JSON lines.** D103: the read is whole either way, and
  janiform's `tokio` has no async write.
- **A signed or encrypted export.** The key would be janiform's to keep,
  beside the export, as ADR-0019 D82 says of encrypting the file; the
  host's own encryption at rest does this better.
- **A command-line tool.** D99.

## Consequences
- `GrantStore` and `SessionStore` each gain two required methods, and
  their contract suites the cases that hold them. A host's own store
  implements them.
- `MemoryGrantStore` keys three maps by digest; `GrantState` and the
  three digest functions become public; `sql_encode::key` leaves the SQL
  feature gate.
- `AuditPoint` gains `Export` and `Import`, a Break under the
  no-`#[non_exhaustive]` rule (AGENTS.md §3.1), in `CHANGELOG.md`.
- Both methods depend on ADR-0020 D86's `Actor`.
- A backup of a live SQLite instance becomes possible, at the cost of a
  short outage while it is read (D102).
- An export is as sensitive as the database it came from, and with the
  seeds it is easier to carry away.
- ADR-0019 D83's open question is answered: export has its own ADR and
  its own increment.
- The runbooks gain three procedures: a backup (export), a restore
  (import into a new store, then replay what came since, as the
  multi-instance runbook already lists), and a move (D106). That
  runbook's advice to delete the restored `sessions` rows becomes: import
  an export taken without sessions.

## The five questions, as decided
Decided, 2026-11-22, each as (a), the proposal. Who decided, with the
messages, is in PR #124's comments.

1. **Sessions in an export:** (a) out unless asked, by
   `with_sessions`; (b) in by default; (c) never. Decided (a).
2. **A snapshot across the stores:** (a) one consistent read and one
   atomic write per store, and a failed import is discarded with its
   target; (b) the SQL backends also offer one transaction over all
   four stores, below the traits. Decided (a).
3. **Policies on a target that already holds a set:** (a) replaced
   whole through the handle's probes; (b) refused unless the store is
   empty, and `MemoryPolicyStore` gains an empty form. Decided (a).
4. **The new trait methods:** (a) required of every store; (b) a
   default answering "unsupported", and an export that meets one
   refuses whole. Decided (a).
5. **The issuance limit's state:** (a) left out, so the target's
   buckets start full; (b) carried, the store's clock with it.
   Decided (a).

## Amendment: an export refuses to leave workspaces out

For janiform#365. Built.

ADR-0030 added workspaces to the same databases after this record was
written. An export did not carry them and did not say so. Someone who moved a
database with an export and an import lost every workspace.

**The promise:** an export either has nothing to leave out, or it fails and
says that it would leave workspaces out, unless the caller asked for that by
name.

- **Each store is asked.** `GrantStore`, `SigningKeyStore`, `SessionStore` and
  `PolicyStore` have one more method, `holds_workspaces`. It asks whether the
  database that the store keeps its rows in also holds workspaces. The SQLite
  and Postgres stores look for any row in the table `workspaces`. That table is
  there in every build, so the answer does not depend on the feature
  `workspaces`.
- **A deleted workspace counts.** It keeps its row, its history and its spent
  name, and an export would lose all three.
- **The question comes after the last read.** A workspace made while the stores
  are being read is then seen. Each of the four that the handle holds is asked,
  whatever the scope says: the session store too when the sessions are left out. The first
  yes ends it.
- **A yes is a refusal:** `ExportError::WorkspacesLeftOut`, recorded as
  `Rejected` with the reason `workspaces_left_out`.
- **No answer fails the export:** `ExportError::WorkspaceCheck`, which names the
  store and holds its error. It is not the variant of a failed read, since every
  read succeeded. Nor is it a yes: nobody knows yet whether there are
  workspaces. It is recorded as `Error`, with the same reason as a failed read
  of that store.
- **`ExportScope::without_workspaces()` goes ahead.** As with the seeds and the
  sessions (D101), it is a call that a reviewer finds by name. The stores are
  then not asked.

**The method has a default answer, no.** D105's methods have none, because a
default there would let a store compile and its export fail later. Here the
default is the true answer for a store that shares no database with workspaces,
which is every store an app wrote before this. The cost falls on a store that
wraps another one: it has to forward the call, and the compiler does not say so.
The method's own documentation and the changelog do.

**What this does not catch:**

- A workspace made in a SQLite file or Postgres schema after it was last asked
  about, even while another store is still answering. Nothing spans the stores
  (D102), and nothing spans the question and the end of the export.
- Workspaces in a file or schema that none of the four stores uses, another
  schema of the same database included. The pending store (ADR-0024) is not
  exported and not asked, so the same holds for one that only it shares with the
  workspaces.

So an export that succeeds without `without_workspaces()` says that each file or
schema asked about held no workspace when it was asked, and nothing of any other.

**The move of D106 is refused too** when the source holds workspaces. An export
cannot move them.

**Carrying the workspaces in the export is not designed here.** It needs a
section, a format version and a way in on import. Until then, a refusal keeps
anyone from losing them without knowing.
