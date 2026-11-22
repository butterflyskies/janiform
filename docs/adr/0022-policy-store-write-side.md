# ADR-0022: The policy store's write side: replaced sets read at the next check, an unreadable store decides nothing, probes where the replacement is made

## Status
Proposed (card P1 of janiform#90; built in janiform#108). ADR-0021 D90
promised durable policies before their design existed, and bound this
ADR to three answers: a stated bound on how long an instance may
decide on a replaced policy set, what a check does when the store
cannot be read, and whose probes gate a replacement that every
instance will load. ADR-0020 D84 asks two more things of it: whether
`PolicyStore` gains a write method, and whether the probes move to the
handle. D95 to D98 answer them. The numbers are provisional.

## Context
Before janiform#108, `PolicyStore` had one method, `current()`, read on
every check (`src/policy.rs`), and the only way to put a set in force
was `MemoryPolicyStore::replace`, which runs the store's probes first
and swaps an `ArcSwap`. A check reads `current()` once and decides on
that snapshot; a store error is no decision (`src/check.rs`,
`CheckError::PolicyStore`).

That was enough while every policy store lived in one process. A
durable store (ADR-0021 D90) is read by several instances, each of
which may hold a parsed copy, and is written by one of them. Three
things then become choices:

- **How stale an instance may be.** A copy kept by an instance goes on
  deciding on the old set after another instance replaced it. ADR-0021
  names the trade: read straight from the database, and an outage fails
  every check; read from a cache, and a tightened policy goes on
  allowing requests elsewhere for a while, as the revocation list does
  within `revocation_max_age`.
- **What an unreadable store answers.** An empty set, the last set
  read, or no decision.
- **Where the probes run.** A probe is a request a candidate must keep
  deciding the same way (`Probe`, `src/policy.rs`). It is evaluated in
  the process that replaces, against the candidate it is given; the
  other instances only ever read what was stored.

A parsed Cedar set is not cheap to build, and a check runs on every
protected request, so re-parsing the sources at each check is not an
option. A generation stored beside the sources is: an instance reads
one number and parses again only when it has moved.

## Decision

### D95. The bound on deciding on a replaced set is zero
Every `current()` of a SQL policy store reads the stored generation:
one small read, in the check's own call to the store. When the
generation is the one its handle parsed, the handle answers its parsed
copy; when it has moved, it reads both sources in the same snapshot and
parses them again (`PolicyCache` in `src/sql_encode.rs`; Postgres reads
both in one read-only `REPEATABLE READ` transaction, SQLite in one
`BEGIN IMMEDIATE` on its one connection). So a set replaced on one
instance is decided on by every instance from the next check that
begins after the replacement answered. No setting loosens it.

It rests on one assumption: a generation always names the same
sources, which holds while the generation only moves forward. A restore
to an older backup, followed by replacements up to a generation a
handle had parsed, would let that handle answer its old copy. The
runbooks' restart of every instance after a restore empties every
handle's copy. Keying the copy on a digest of the sources as well is
the change if that ever stops being enough (review 3222).

Why: a policy replacement is most often a tightening, and the
revocation list already shows what a bounded window costs: a separate
setting, a refresher to run, and a period in which an instance allows
what the operator has just forbidden. Zero needs none of those. Its
cost is D96.

Proved by: `policies_reread_after_another_handle_replaces`, a case of
`policy_store_contract`, run against the memory, SQLite and Postgres
stores (`tests/policy_store_contract.rs`, `tests/sqlite_store.rs`,
`tests/postgres_store.rs`); and the harness's own check,
`the_contract_fails_a_store_whose_handle_never_reads_again`, in which a
handle that keeps the first set it read fails that case and no other.

### D96. A store that cannot be read fails the check
A `current()` that cannot read the store, finds a stored set that no
longer parses, or finds nothing stored answers an error
(`PolicyStoreError::Backend`, or `Empty` for a store nothing has
written to), and the check makes no decision
(`CheckError::PolicyStore`), as every store error did before. No
instance falls back to the last set it parsed, and none to an empty
set.

Why: the other answers each decide on a set that is not the one in
force. The last set parsed may be the one a replacement just took out
of force, which undoes D95 for exactly as long as the outage lasts. An
empty set denies everything, which is what no decision already does,
but answers it as a decision and audits it as one. A stored set that
no longer parses (after a Cedar upgrade, say) is not the empty set the
operator meant either.

What it costs, and it is taken: with D95, a database outage fails
every check that reads policies, on every instance, not only every
write. On SQLite every check takes its turn on the store's one
connection (ADR-0019 D79). A fresh store holds nothing, so a host puts
its set in force at first start, or no check decides.

Proved by: `case_8_a_failing_policy_store_is_an_error_not_a_decision`
(`tests/check_decide.rs`) for a store that fails;
`a_check_on_an_empty_or_closed_sqlite_policy_store_makes_no_decision`
(`tests/policy_store.rs`) for the SQLite store, empty and then closed;
`stored_policies_that_do_not_parse_are_an_error_never_a_set`
(`src/sqlite/tests.rs`) for sources that no longer parse, or half a
row; and `a_fresh_policy_store_is_empty_until_a_set_is_put_in_force`
on SQLite and Postgres.

### D97. Probes gate the replacements made through the handle that holds them
Probes are registered on a store handle (`MemoryPolicyStore::with_probes`,
`SqlitePolicyStore::with_probes`, `PostgresPolicyStore::with_probes`)
and run, in that process, against every candidate given to that
handle's `replace`, before anything is written. A refusal is
`PolicyStoreError::Refused`, carrying the `ReplaceError`, and the set in
force is unchanged. A replacement made through another handle, or by
another instance, is not run against them, and the probes are not
stored. The handle (ADR-0020 D84) does not hold them: they stay with
the store handle that replaces.

Why: a probe can only be run where the candidate is, before the write,
and the reading instances never see a candidate. Storing the probes
beside the policies would make them a second thing to replace, and to
lock oneself out with. So a host that replaces from more than one
place registers the same probes on each handle it replaces through.
The durable stores do not run the probes against the set already
stored when they are registered, as the memory store does: reading it
is a call on the store, and `with_probes` is not async.

Proved by: `a_probe_refuses_a_candidate_and_the_set_in_force_stays`
(`tests/sqlite_store.rs`), where a handle with a probe refuses a
candidate and leaves the set in force on every handle and after a
restart, and a handle without the probe replaces the same candidate;
`the_trait_s_replace_is_the_memory_store_s_and_refuses_as_it_does`
(`tests/policy_store.rs`); and the memory store's own probe cases
(`case_5d`, `case_5e` in `tests/policy_store.rs`).

### D98. `PolicyStore::replace(policies)`, and the last write wins
`PolicyStore` gains `replace(policies) -> Result<(), PolicyStoreError>`,
required of every store: it puts the set in force for every `current()`
that begins after it answers, through any handle. Replacements are
whole sets, both sources together, and the last to commit is the one in
force. The SQL stores serialize them (Postgres locks the row with
`SELECT ... FOR UPDATE`; SQLite has one connection), so a set read back
is always one replacement whole, never the policies of one and the
schema of another, and the generation moves by exactly one at each, added in
Rust and checked, never by SQL (ADR-0019 D80).

Why: a replacement is a whole set the operator has validated, with
`Policies::parse` and the probes; there is nothing in the old set it
depends on. A compare-and-set on a generation protects a
read-modify-write, and no janiform caller has one. `MemoryPolicyStore`
already behaved this way, and its own `replace` is unchanged.

Proved by: `policies_replace_race` (eight replacements at once through
two handles leave one of them whole, read the same through both) and
`policies_replaced_are_read_back_exactly`, in `policy_store_contract`
on all three backends; and
`a_policy_generation_at_its_maximum_refuses_the_next_replacement`
(`src/sqlite/tests.rs`) for the generation's last value.

## Alternatives considered
- **A generation check in the trait:** `replace(expected_generation,
  policies) -> CompareAndSet`, as `SigningKeyStore::replace` is (ADR-0012
  D2's shape). It would refuse a replacement made against a set another
  operator had replaced since. Rejected for now: no caller reads a set,
  edits it and writes it back, so nothing would pass a generation it had
  read; `current()` would have to hand the generation out beside the
  `Policies`, which every check reads; and every host store would carry
  it. When an admin endpoint edits a policy set in place (ADR-0020 D88),
  the check belongs to that act, and can come with it.
- **A cache with a bound,** as the revocation list's `revocation_max_age`:
  fewer reads, and a window in which a replaced set still decides. D95
  says why zero was chosen; a bound can be added as a setting later
  without changing the trait.
- **Change notices** (Postgres `LISTEN/NOTIFY`): a push in place of the
  read. Not needed for a bound of zero, and the revocation list does
  not use one either.
- **The last set parsed on a store error.** D96.
- **Probes on the `Janiform` handle, or stored beside the policies.** D97.

## Consequences
- Every check reads the store: one round trip to Postgres, or one turn
  on SQLite's one connection, per check. Not measured.
- An outage of the policy store's database fails every check that reads
  policies, on every instance.
- A host replaces through a handle that holds its probes, and on each
  handle it replaces through.
- A host's own `PolicyStore` implements `replace`; one whose policies
  its own code loads answers a refusal of its own.
- ADR-0020 D84 can hold for every shipped policy store: the trait has a
  write method, and the probes stay with the store handle.
