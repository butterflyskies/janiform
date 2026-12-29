# ADR-0020: The management surface: every administrative act goes through the handle, names its actor, and is audited

## Status
Proposed (janiform#90, card F1). D86 is built (janiform#143, card P3),
and `end_sessions` (janiform#126, below); the rest is not. janiform#90 organizes the
missing base functionality, and this is the first of the two
foundations the other cards rest on. It put four choices, and they
are made: three on 2026-11-12 (janiform#91, comments 17574, 17576 and
17577) and the fourth on 2026-11-13 (recorded in janiform#91, comment
17696). They are marked **Decided** and gathered at the end;
everything else here is still proposed.

D86 as built: `revoke_subject` and `rotate_signing_key` take
`&Actor`, which is `Actor::Person(Principal)` or `Actor::Host(label)`,
the label a `&'static str`. `AuditRecord` gains `act`, the method's
name, `actor`, and `actor_evidence`, an `ActorEvidence` that is
`Asserted` or `Resolved`. Both acts record `Asserted`; nothing records
`Resolved` until D88's router is built. A person's session id is a
bearer secret and never reaches a record, so a recorded person's
`session` is `None`. `rotate_signing_key` now writes a record, at
`AuditPoint::RotateSigningKey`, and answers `Rotated` once the store has
answered that the key rotated, its `audit` carrying the write's outcome:
an audit failure alone is never an error. A key store error can still
mean that the key rotated.

D85 point 3's record of failure is built for both acts (janiform#273).
Under `AuditMode::Required`, a call that reaches its store and fails
writes one record, outcome `Error`, naming the act and the actor:
`revoke_subject` at `AuditPoint::Revoke` with reason `grant_store` and
the person, `rotate_signing_key` at `AuditPoint::RotateSigningKey` with
reason `key_store` (the store failed, or other writers won every
attempt) or `random` (no key could be made), the tags a failed issuance
has for the same errors. The host gets the act's own error whether or not
the record was acknowledged. The record says that the call failed, not
that nothing changed: a store can apply a write and still answer an error.
A call on a handle with no authorization server reaches no store and
writes nothing. `revoke_subject`'s documentation says, as point 4 asks,
that `AuditUnacknowledged` is no reason to call again. D85's other points
for these two acts (the result carried in `revoke_subject`'s error, the
named-state forms) are not built.

`end_sessions` as built (janiform#126): a third act on the handle, which
ends every session of one person and needs no authorization server.
It holds D84 (the store's `sessions_of` and `revoke` write no record;
the handle's call does) and D85 points 2 to 5, but **departs from point
1**: the store is read once (`sessions_of`, one consistent read) and
then each digest is revoked as its own step, so there is no one atomic
write, and a store failure part way leaves the earlier sessions ended.
`EndSessionsError::Store { ended, .. }` reports how many, and calling
again ends what is left. An atomic form would need a new `SessionStore`
method that revokes a person's sessions in one step; it is not built.
For the rest: the instance keeps no session copy to update (2); under
`AuditMode::Required` it writes one `EndSessions` record per call, `Ok`
after the revokes or `Error` (reason `session_store`) on a store
failure, and both `EndSessionsError::Store` and `AuditUnacknowledged`
carry the count ended (3); its documentation says it is relative to
now: a repeat changes nothing for sessions already ended but ends any
made since (4); the record names act and actor (5).

## Context
`docs/design.md` said, until this change: "janiform is planned to have a management API of
its own; its shape is not designed yet, and each management endpoint is
meant to arrive with the capability it administers." Capabilities have
arrived since; the shape has not. What an operator can do today, read
on main at `a75aaa3`:

- **Two methods on the handle:** `Janiform::revoke_subject` and
  `Janiform::rotate_signing_key` (`src/lib.rs`).
- **Everything else through a store the host holds.** One grant is
  revoked by calling `GrantStore::revoke_grant` on the `Arc` the host
  passed in. Policies change through `MemoryPolicyStore::replace`, a
  method of one concrete type.
- **No route, no command, no file.** The runbook: janiform "reads no
  file, environment variable or flag".

Three facts about those paths shape this ADR.

1. **A call on the store is not the same act as a call on the handle.**
   `revoke_subject` does three things: it writes the store, it adds the
   entries to this instance's own revocation list so its validators
   refuse at once (invariant 47), and it writes the audit record. A
   host that calls `GrantStore::revoke_grant` itself gets the first
   only. The runbook names `revoke_grant(grant)` beside
   `revoke_subject` as if the handle had both
   (`docs/runbooks/multi-instance.md`); it does not.
2. **No administrative act records who did it.** `AuditRecord` has
   `subject`, and `revoke_subject` puts the person revoked there. There
   is no field for the person or job that revoked them.
   `rotate_signing_key` writes no audit record at all, and there is no
   `AuditPoint` for a policy replacement.
3. **Under ADR-0019 the file is closed to other programs** while
   janiform runs. So for the embedded store an outside tool cannot
   stand in for a missing act: backup, a look at what is stored, a
   repair, all have to be asked of the running janiform.

The inventory this rests on is janiform#90's first comment. Its rows
for these three facts were checked against the source by this ADR's
author; the rest of the inventory was not.

## Decision

### D84. Every administrative act is a method on the `Janiform` handle
Proposed: the management API is, first, a set of methods on the handle,
one per act: revoke a grant, a person, a session; replace, read and
try out policies; rotate or drop a key; export and import; the lookups
those need. Store traits are what an adapter implements. They stop
being what an operator's code calls.

Why the handle: it is the only place that can do all of what an act
needs. D85 lists what that is. The store cannot reach this instance's
revocation list or its key copy, and it has no audit sink.

One act has no path yet that this can sit on. Policies are replaced
through `MemoryPolicyStore::replace`; the `PolicyStore` trait has
`current()` and nothing else, and the probe gate belongs to the memory
store. A host whose policies live in a store of its own has no method
to call and no guard against locking itself out. So card P1's ADR has
to answer two things before D84 is true for policies: whether
`PolicyStore` gains a write method, and whether the probes move to the
handle. Until then D84, and D87's "way back in", hold for
`MemoryPolicyStore` only. [ADR-0022](0022-policy-store-write-side.md)
has since answered both: `PolicyStore` gained `replace`, and the probes
stay with the store handle that replaces (D97, D98).

What it costs: each act is written twice, once on a trait and once on
the handle. `revoke_subject` already is.

### D85. What every act does, in this order
Proposed, as the contract each act's own ADR or pull request is held
to. Points 2 and 3 are the shape `revoke_subject` has today; the
others extend it (janiform#91, comment 17454).

1. **The store is written first, in one atomic step.** Which kind
   depends on the act: a compare-and-set, as the key ring's `replace`
   is, or a write under the store's own lock, as `revoke_subject`'s
   is.
2. **This instance's own copies are updated before the method
   returns:** the revocation list, the key ring copy, the policies in
   force. Other instances converge within a bound the act's
   documentation states.
3. **Under `AuditMode::Required`, the act is recorded whichever way
   it went.** A record of success is written after the act, and a
   sink that fails never undoes it (D27): the failure comes back as
   the act's own `AuditUnacknowledged` error, which **carries the
   act's result**, so the caller has nothing to retry for. A record of
   failure was new here: `revoke_subject` and `rotate_signing_key`
   write one since janiform#273 (see Status).
4. **An act says whether it can be repeated.** There are two kinds.
   - *An act that moves to a named state* (revoke this grant, set
     these policies, end this session) is safe to repeat: the second
     call changes nothing but the audit trail.
   - *An act relative to now* is not, and both acts the handle has
     today are this kind. `revoke_subject` raises the person's
     generation on every call, so a repeat also revokes what was
     granted since the first. `rotate_signing_key` rotates away from
     whatever key is Current when it runs, and with `compromised`
     drops every key in the ring: a second call drops the key the first one
     made, and every token signed in between stops verifying.

   So an act relative to now is given a named-state form wherever one
   exists: a rotation names the key it retires and does nothing if
   that key is no longer Current. `revoke_subject` has one latent in
   its cutoff: a subject's revocation is "every token below this
   generation" (`Revocation::Subject { below }`, `src/grants.rs`), and
   the store answers with the generation it advanced to. A form that
   takes the target generation and advances only while the subject is
   under it changes nothing on a repeat (card P3; janiform#91,
   comment 17493). Where none exists, the act's
   documentation says in so many words that it must not be retried
   after `AuditUnacknowledged`. Point 3's result in the error is what
   makes that bearable.
5. **The record names the act and the actor** (D86).

A lookup (list a person's grants, read the policies in force) writes
nothing to the store, so points 1 to 4 are not its contract. It has
three points of its own (janiform#91, review 3068):

- **It reads the store once, as one consistent read:** one statement
  or one transaction, never an answer put together from two reads
  that a write could fall between. It updates none of this instance's
  copies.
- **It takes an `Actor`,** as every method does (D86). When it
  writes a record, the record names the act and the actor, as point
  5 has it.
- **It is audited when it reads what belongs to a person.** Under
  `AuditMode::Required` the record is written after the read and
  before the method returns, whichever way the read went. If the sink
  fails, the method returns `AuditUnacknowledged` **without the
  result.** That is the rule `check` has for an `Allow`
  (`docs/design.md`, "Audit"), and it is not point 3's. Point 3
  carries the result because a write has happened and cannot be taken
  back, so the caller must have nothing to retry for. A read has
  changed nothing: withholding its result costs the caller one retry,
  and nothing about a person leaves the handle unrecorded. A lookup
  that reads nothing of a person's (the policies in force) writes no
  record and returns its result.

### D86. Every act names its actor
Built (janiform#143; see Status): each method takes an `Actor`, and `AuditRecord` gains an
`actor` field and the act's name. An actor is one of two things:

- a **person**, as a `Principal`, or
- the **host itself**, with a short label the host chooses
  (`"deprovisioning-job"`), for acts no person asked for.

The record also says how the actor is known. On a handle call the
person is the host's word: `Principal` has public fields, and by D87
the handle authorizes nothing. Through D88's router the person was
resolved by janiform from a session or a token. Those are different
strengths of evidence and the record keeps them apart: *asserted* or
*resolved*.

Why: an audit trail of administration that cannot say who administered
answers half the question it exists for. Today the half it answers is
"who was revoked".

What it costs: `revoke_subject` and `rotate_signing_key` change
signature. janiform is at version 0.0.0 and unpublished, so this
is the cheap moment.

**Decided (1):** the actor is required on every
act. Required does not buy attribution by itself, since a host can
pass the same label every time. What it buys is that leaving the actor
out is a constant someone wrote and a reviewer can see, not an
absence.

### D87. The handle does not ask the policies; the router does
Proposed: a method on the handle runs for whoever calls it. Host code
is inside janiform's trust boundary already: it holds the stores and
could write them directly. A policy check there would guard a door
beside an open wall, and it would do harm at the worst time: if the
policies are what is broken, the act that replaces them must not
depend on them. The handle is the way back in.

Authorization belongs to the layer a person outside that boundary can
reach, which is D88's.

### D88. An admin router, later, one endpoint per capability
The intent: janiform offers a management surface for operators, so
that a host does not have to ship its own, and a host that wants its
own can replace it. So the router is a committed part of janiform.
What is optional is the mounting: whether, and where.

**The router uses only the public methods of the handle,** nothing a
host could not call. That is what makes it replaceable: a host's own
surface over the same methods performs the same acts, D85's five
points and the audit record included.

Proposed, to keep the router a thin layer when it is built: each
part's methods take and return plain data, not in-process objects
(no channels, callbacks or references).

Proposed: a second method, beside `routes()`, that returns a router of
administrative endpoints for the host to mount where it chooses: its
own listener, its own path, or not at all. Every request there is
resolved to a `Principal` by janiform's own principal layer, and then
authorized by janiform's own `check`, against the host's policies,
under action names janiform reserves for administration. The decision
and the act are both audited.

Three consequences worth seeing before choosing it:

- **The host's policies must grant the reserved actions,** or the
  router is locked from its first day. janiform already reserves the
  `Janiform` namespace in Cedar (`src/policy.rs`).
- **janiform's policies then govern who may change janiform's
  policies.** A replacement that removes the last administrator's
  right would lock the router. The probe gate is the guard that
  exists for this: the host registers a probe that says "this
  administrator may replace policies", and a candidate set that fails
  it is refused before it goes live. And D87 keeps the handle open
  whatever the policies say.
- **It is the only way an operator who is not the host's programmer
  administers an embedded-store janiform** (Context, fact 3).
- **It is surface to defend.** Off unless mounted; no default path.

Not in this ADR: a command-line tool. One would be a client of this
router. Against a running embedded store it could not be anything
else, because the file is closed to it; with janiform stopped, a tool
can open the file, and nothing it does there is audited.

**Decided (2):** the handle methods are base, and
each part (policies, sessions, grants, keys, backup) ships its methods
first. The router is a committed part of janiform, and a host that
wants its own can replace it. It follows as its own increment, endpoint by endpoint,
after the parts and before janiform is integrated with pali: a host
that integrates before the router exists has to ship a surface of its
own. design.md said "each management endpoint is meant to arrive with
the capability it administers"; this ADR's change rewrites that
sentence to match.

**Decided (3):** the router's authorization is
janiform's own `check` under reserved actions. A function the host
supplies would be simpler, and would leave janiform's own
administration as the one thing janiform's policies do not cover; a
host that wants its own rules replaces the surface.

The question that follows is whether janiform can supply defaults
for the reserved actions and a safeguard against lockout. Proposed:
the host names its
administrators, a person or a group, when it builds janiform. From
that one value janiform supplies the policy text that grants them the
reserved actions, and registers the lockout probe for them itself, so
the guard in the second consequence above is on by default and not
something a host has to remember. **Decided (4):** the
grant lives in the host's policy set, where it can be read and edited
and the probe guards it.
A grant built in outside the policies could not be removed at all,
and the policies a host reads would then not be the whole account of
who may administer. A group is the better value to name: the probe
is fixed at build, so retiring a named person means a rebuild, and
until then every policy set that drops them is refused, while a
group's membership changes outside the build. The mechanics are card
P1's ADR, with where the probes live.

### D89. What is not an administrative act
Proposed: a value the host gives the builder stays a value: declared
scopes, lifetimes, limits, pre-registered clients. Changing one is a
new handle, so a restart, as ADR-0015 and ADR-0016 say. Card P7 asks
separately whether blocking a client should be an act; this ADR does
not make it one.

### What proves it
This ADR builds nothing, so its proof is in the parts:

- Each act's tests show D85's five points, the third by a sink that
  fails: the act holds, and the error carries its result. The fourth
  by calling the act twice: a named-state act changes nothing the
  second time.
- One test per act that the store-direct call and the handle call
  differ as D84 says, so the difference is on record and not folklore.
- When the router exists: a request without the right is refused and
  audited, and a policy set that would lock out the registered
  administrator probe is refused.

## Alternatives considered
- **Leave administration to each host.** It is what main does. Every
  host then rediscovers fact 1, and the embedded store cannot be
  administered from outside at all.
- **A router only, no methods.** A host that embeds janiform would
  administer a library in its own process over HTTP, and the way back
  in (D87) would be gone.
- **Policy checks on the handle methods.** See D87.
- **A command-line tool that opens the store.** Refused by ADR-0019's
  lock while the embedded store's janiform runs, and for Postgres it would be fact 1
  again: the store written, no instance told, nothing audited.

## Consequences
- The parts have one shape to follow, and a reviewer has five points
  to hold each act to.
- `revoke_subject` and `rotate_signing_key` change signature;
  `rotate_signing_key` starts writing an audit record and names the
  key it retires; and `AuditUnacknowledged` errors carry the act's
  result.
- The runbook's `revoke_grant` becomes real, on the handle (card P3).
- Until the router exists, administering janiform still means the
  host's programmer writes the call. That is today's position, said
  plainly, with the methods to call. The router is owed before
  integration with pali.

## The four choices, as decided
Decided, the first three on 2026-11-12 and the
fourth on 2026-11-13:

1. The actor is required on every act.
2. Handle methods now. The router is a later increment, committed,
   built before integration with pali, and replaceable by a host.
3. The router is authorized by janiform's own `check` under reserved
   actions.
4. The default grant of the reserved actions lives in the host's
   policy set, not built in outside the policies.
