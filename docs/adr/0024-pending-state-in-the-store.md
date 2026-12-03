# ADR-0024: Pending logins and pending authorizations in the store: one pending store, a deployment-wide cap, a lifetime the store enforces, and no start on a failed write

## Status
Proposed (janiform#147). Not built. ADR-0021 D93 is **Decided**:
pending logins and pending authorizations move from each instance's
memory into the stores, so any instance can finish a flow another
started. D93 left three answers to the design that builds it, and
ADR-0021's Consequences left a fourth, the trait. This ADR proposes all
four. Every answer below is proposed; the maintainer decides.

The executable part is a checked model, `models/pending`
(`janiform-pending-model`), written before any store code. It is
described under "The model", with what it checks, the bugs it was seen
to catch, and what it cannot say.

## Context

### What the code does today
Read at `5337da6`.

**`/login`** (`Oidc::start`, `src/oidc.rs:640`). It makes a `state`, a
nonce and a PKCE verifier, and `remember` (`src/oidc.rs:420`) puts them
in the instance's `Mutex<HashMap>` (`src/oidc.rs:341`) keyed by the
`state`. At `MAX_PENDING_LOGINS` (10,000; `src/oidc.rs:47`) it first
drops every expired entry (`src/oidc.rs:424`), and if the table is still
full it refuses (`src/oidc.rs:427`): `/login` answers 503 and audits
`too_many_pending` (`src/oidc.rs:664-669`). Otherwise the entry is
held by a `Reserved` guard (`src/oidc.rs:486`), the login's audit
record is written, and only then is the entry committed
(`src/oidc.rs:678`) and the browser sent to the provider with the
login cookie. A host Reject, or a client that goes away during the
write, drops the guard, which removes the entry at once
(`src/oidc.rs:500`).

**The lifetime.** `LOGIN_TTL` is ten minutes (`src/oidc.rs:42`), and a
login is dead when `now >= started + LOGIN_TTL` on the host clock
(`expired`, `src/oidc.rs:508`). Nothing removes a dead entry when it
dies. It goes when its callback takes it, or when a `/login` finds the
table full; until then it is skipped by the reader, not removed.

**`/callback`** (`src/oidc.rs:722`). After the cookie check, the entry
is removed from the table before anything else is checked
(`src/oidc.rs:736`): single use. No entry answers 400 `unknown_state`;
a dead one, 400 `login_expired` (`src/oidc.rs:740`). For a login
`/authorize` started, the callback then tells the pending authorization
who signed in (`src/oidc.rs:839`) and redirects to the consent page.

**`/authorize`** (`authorize`, `src/consent.rs:865`). The pending
authorization goes into the instance's own table (`src/consent.rs:267`),
bounded at `MAX_PENDING_AUTHORIZATIONS` (10,000; `src/consent.rs:92`)
in the same way (`insert`, `src/consent.rs:292`). At the bound the route
answers a bare 503 with a `warn` line and no audit record
(`src/consent.rs:956`). The login then starts through `Oidc::start`; if
it does not answer a redirect (its table full, or a host Reject), or
provider discovery fails, the pending authorization is removed and the
route answers what the login answered, or 503 (`src/consent.rs:982`,
`src/consent.rs:997`).

**Writes after creation.** A pending authorization changes twice
before it is finished:
- `signed_in` (`src/consent.rs:369`), from the callback: bound to the
  person who signed in if it was bound to no one, kept if bound to
  that person, removed if bound to another (D18a).
- `show` (`src/consent.rs:315`), from the consent page: removes a dead
  one, discards one bound to another person (D44), binds one bound to
  no one. For a session too old for the request, `first_stale`
  (`src/consent.rs:344`) sets a mark so that the `auth_stale` record is
  written once per pending authorization, and `stale_unrecorded`
  (`src/consent.rs:357`) clears it if the write fails (D53).

**The consent answer** (`consent_answer`, `src/consent.rs:1278`) takes
the entry (`src/consent.rs:1325`, `pending_unknown`), then refuses a
dead one (`pending_expired`, `src/consent.rs:1336`).

**Across instances,** nothing is shared. A callback or consent answer
that reaches an instance other than the one that started the flow
answers 400, which is why the multi-instance runbook requires sticky
routing.

### What D93 asks of the design
- A bound on pending rows: how many, and what `/login` and
  `/authorize` answer at it, since anyone can ask.
- A lifetime the store enforces: an expired row is removed by the
  store, not only skipped by the reader.
- What the two routes do when the store cannot be written: no login
  starts on a state that was not saved.
- Proposed with D93, as what it means in the code: a pending
  authorization is written more than once (the callback's bind, the
  stale mark), and taking a row to finish it is single use across
  instances.
- From ADR-0021's Consequences: a fifth store trait, or part of an
  existing one.

## Decision

### Q1. The bound: a cap per kind, counted across the deployment, refused with 503
Proposed:

- **The cap is the store's, and counts the whole deployment.** At most
  `MAX_PENDING_LOGINS` live pending logins and
  `MAX_PENDING_AUTHORIZATIONS` live pending authorizations are held,
  10,000 each as today, whatever the number of instances. Like the
  grant store's admission caps (`MemoryGrantStore::with_caps`), the
  caps are the store's configuration, with those constants as the
  defaults.
- **A new row is refused, never a live one evicted** (ADR-0005, "The
  table is bounded"). The count and the insert are one atomic step, so
  two instances writing at the cap cannot both get in.
- **Dead rows never hold a slot.** The store removes them in the same
  step, before it counts (Q2).
- **What the routes answer, as today:** `/login` answers 503 and
  audits `too_many_pending`; `/authorize` answers 503 on janiform's
  error page, now with an `Authorize` audit record tagged
  `too_many_pending` too, so the refusal is in the sink as it is at
  `/login`. A login `/authorize` starts that is refused at the login
  cap removes the pending authorization first. Nobody is sent on, and
  no cookie is set.

Why the deployment and not each instance: once the rows are shared,
the store's size is what the cap protects, and any client can reach any
instance, so a count per instance bounds the store only at N times the
cap, with N whatever the deployment runs. The cost: a deployment of N
instances held N times 10,000 before and holds 10,000 now, and
ADR-0005's figure of about 17 requests a second to keep the table full
now holds for the deployment. Per-client rate limiting in front of
`/login` and `/authorize` stays the host's (ADR-0005).

### Q2. The lifetime: the row carries its death, and every store call removes the dead
Proposed:

- **A row carries `expires_at`,** its creation plus `LOGIN_TTL` on the
  creating instance's host clock (ADR-0004), set by janiform and not
  by the store.
- **Every store call is given the caller's `now`, and removes every
  row of either kind with `expires_at <= now` in the same step.**
  `put` does so before it counts. On SQL this is one delete on an
  indexed column in the call's transaction.
- **A dead row is never handed out.** Taking a dead row removes it and
  answers `Expired`, so the callback still says `login_expired` and the
  consent answer `pending_expired`; it never answers `Unknown` for a
  row that was there and dead. Binding or marking a dead row answers
  `Gone`.

So an expired row is removed by the store at the first call after it
dies, whichever instance makes it and whatever it is for. It is never
read as live, never counted against the cap, and never outlives the
next call. With no calls at all it stays until the next one; nothing
reads it meanwhile, and the next `put`, the one call that counts,
removes it before counting.

Why every call and not a task on a timer: no task to start, stop or
own (ADR-0018), no interval to choose, and the rule is one sentence a
contract test can check after any call. The cost is a delete that
usually deletes nothing, on a route that already writes.

### Q3. A failed write: no route sends anyone on from a row that was not saved
Proposed:

- **`/login`:** the login's row is written before the audit record and
  before the redirect, as today (ADR-0006, "record the pending login,
  then write"). If the write fails, `/login` answers 503, sets no
  cookie and does not redirect, and audits an `Error` tagged
  `pending_store`.
- **`/authorize`:** if the pending authorization's write fails, 503 on
  the error page, nothing sent on. If its login's write then fails, the
  pending authorization is removed and the route answers 503.
- **A failure after the commit** (the connection lost after the row
  was written) is a failure: the route answers 503 and sends nobody on.
  The row is an orphan no browser holds the key to; it can never be
  finished, and goes when it dies (Q2).
- **A removal that fails** (on a host Reject at the login's audit
  write, or unwinding `/authorize`) leaves the row to die in the same
  way, holding a cap slot for at most `LOGIN_TTL`. The same holds for a
  request dropped mid-flight: the `Reserved` guard's drop cannot await
  a store call, so the slot it gave back at once today is held until
  the row dies.
- **The later calls,** as the model has them:
  - `/callback`'s take fails: 503, tagged `pending_store`; the login
    cookie is kept, so a retry within the lifetime can finish.
  - The callback's bind fails: the callback still continues to the
    consent page, as it does today whatever `signed_in` finds; the page
    binds again before it shows anything, so a pending authorization
    started under another person is still discarded there.
  - The page's bind or stale mark fails: 503 on the error page; no
    record is written, and the next page tries again.
  - The consent answer's take fails: 503, the authorization cookie
    kept.

Why: "no login starts on a state that was not saved" (D93). A login
whose state is not stored cannot be finished on any instance, so
starting it only sends a person to the provider to be refused on the
way back. A 503 says what is true: try again.

### Q4. The trait: a fifth store trait, `PendingStore`, holding both kinds
Proposed: one new host-supplied trait (names provisional), held as
`Arc<dyn PendingStore>`, returning `BoxFut`, with one implementation in
each backend janiform ships (ADR-0021 D90).

```
put(key, row, now)          -> Created | AtCapacity
take(key, now)              -> Taken(row) | Expired | Unknown
bind(key, who, now)         -> Bound | Discarded | Gone
mark_stale(key, now)        -> First | Already | Gone
unmark_stale(key, now)
remove(key, now)
```

- **Every call is linearizable, and every call removes the dead
  first (Q2).** Within one call: `put` counts and inserts; `take`
  removes and answers; `bind` binds, keeps or removes; `mark_stale`
  reads and sets. Each is the compare-and-set shape ADR-0012 gives the
  grant store: the caller names the state it expects, and the store
  writes only if it still holds.
- **A key is a kind and a digest.** The login's `state` and the
  pending authorization's id are bearer values of the browser leg; the
  store is handed their SHA-256, never the value, as sessions are
  (ADR-0021 D92) and codes are (ADR-0012). A row still holds the PKCE
  verifier and the nonce in the clear: they are needed to finish, and
  a reader of the table gets them without the provider's code they
  redeem.
- **A row is one of two shapes:** a login (nonce, verifier, the
  pending authorization's key if `/authorize` started it), or a pending
  authorization (the request as `/authorize` accepted it, its
  principal, its stale mark, and for a client registered by metadata
  document, the document as validated).
- **Errors** are a `PendingStoreError`, as `StoreError` is for
  sessions; the routes answer as in Q3.
- **The memory store** keeps today's two tables behind the trait, one
  lock per call.

Why a trait of its own:
- **A host with no authorization server has no `GrantStore`,** and
  still has `/login`; pending logins cannot live there.
- **`SessionStore` is read on every authenticated request,** and a host
  may keep its own (ADR-0021 D90 keeps mixing open). Pending rows are
  written on two unauthenticated routes, at a rate anyone can raise,
  and live ten minutes; a host may well want them somewhere else.
- **ADR-0012 D2 split the grant and key stores** because they differ
  in secrecy, write rate and backup. Pending rows differ from both
  again: nothing in them is worth a backup (a restored row is dead, or
  will be within ten minutes), and they are written at the rate of the
  open routes.

Why one trait for both kinds: the two share one lifecycle (written
under a cap, changed, taken once, dead at the same lifetime), one flow
writes both (an `/authorize` writes a row of each, and the callback
that takes the login binds the authorization), and a host would put
them in one place. Two traits would mean two contract suites for a
separation nothing asks for.

### The model
`models/pending` is a workspace member with no dependencies, and no
dependency on janiform, so it cannot call the code under test
(ADR-0003). Its state (`State`: the clock, the store's rows and health,
each instance's request in flight, each browser's leg) and its step
function (`PendingModel::actions` and `PendingModel::step`, which
returns what the route answered) are public, so a later property test
can drive the real `PendingStore` and the routes with the same action
sequences and compare each answer and the store's rows. Each rule in it
cites the ADR entry or code it encodes.

The checker is Stateright (MIT), a dev-dependency of the model crate
only, pinned to `=0.31.0`. It explores every interleaving of the
actions breadth first, under `cargo test`, so the check is Rust, in
CI's `cargo nextest run --workspace`, and needs no second toolchain.

**Actions.** A browser's request reaching any instance (`/login`,
`/authorize` signed out or under a session too old for it, `/callback`
with either person signed in, the consent page with the session fresh
enough or not, the consent answer); an instance's request taking its
next store call, with the audit write's outcome chosen where it writes
one; a request dropped; the clock moving a tick; the store's health
changing between up, down (a call fails and changes nothing) and
committing then failing.

**Bounds.** Three instances with one request in flight each; one plain
login and one authorization flow; two people; a lifetime of two ticks
over ticks 0 to 4; a cap of one row of each kind, so the plain login
and the authorization's login compete for one slot; three requests per
leg of a flow (the request and two replays). About 410,000 states and
3.3 million transitions, depth 23; the whole test file runs in about
15 seconds in a debug build.

**Properties, each checked in every reachable state, with the bug it
was seen to catch** (each bug is a `Fault` of the model, kept as a
test, so the claim is checked on every run), and the length of a
shortest counterexample, in actions:

| Property | Fault | Length |
|:--|:--|--:|
| (a) At most one call takes a given row to finish it | `SplitTake`: a take is a read, then a delete | 6 |
| (b) A dead row is never taken to finish | `TakeDeadRow`: a take hands out a dead row | 5 |
| (b) After a call at tick `t`, no row dead at `t` is held | `SkipDeadRows`: readers skip dead rows; nothing removes them | 4 |
| (c) A browser is sent on only with rows the store has held | `IgnoreFailedWrite`: `/login` redirects when its write failed | 2 |
| (d) No kind ever holds more rows than its cap | `SplitBound`: the cap is counted in one call, the row inserted in another | 6 |
| (d) A route answers 503 at the cap only when the cap's live rows are held | `SkipDeadRows` | 5 |
| A stale refusal is recorded at most once per pending authorization | `SplitStaleMark`: the mark is read, then set | 11 |

The shortest counterexamples read as the bugs they are. `SplitTake`:
a login starts, two callbacks for it reach two instances, both read
the row, both delete it, and both go on. `IgnoreFailedWrite`: the
store goes down, and `/login` redirects. `SkipDeadRows`: a pending
authorization is written at tick 0, two ticks pass, and its login's
write at tick 2 leaves the dead row in place.

The model's own reach is checked too: the checker must find a login
that finishes, an authorization that finishes, a refusal at the cap, a
refusal by a failed write, a take of a dead row, a pending
authorization discarded for another person, and a stale refusal
recorded. A model that could do none of these would pass every
property by doing nothing.

**What the model cannot say.**
- One clock for every instance. Instances' clocks differ in practice;
  a row set to die by one instance's clock is judged by another's, so
  its lifetime moves by the skew between them. The grant store's
  issuance charge names the skew it tolerates, `MAX_CLOCK_SKEW`; this
  design names none, and the model does not show what skew does.
- The contents of rows beyond their principal and stale mark: no
  verifier, nonce or document, and so nothing about what a reader of
  the table learns.
- The provider, the session store and the audit sink, except the
  audit write's outcome at the two places where it changes the store.
- Within one route step that makes two store calls with nothing
  between them that the other requests could change (the consent
  page's bind, then its stale mark), the model makes both in one step.
  Each call checks the row itself, so nothing between them is
  missed, but the model does not show it.
- Liveness. It checks that nothing bad happens, not that a flow
  eventually finishes; a store that is down forever finishes nothing.
- Anything past its bounds. Larger bounds were tried while it was
  built: a second plain login is 4.8 million states and three minutes
  in a debug build, and found nothing; a second authorization flow did
  not finish in ten minutes. Neither is in the suite.

Stateright expressed all of it. Two of its behaviours shaped the
tests: it keeps the last violation it meets rather than the first, so
the shortest counterexample is found by raising the search depth one
action at a time; and its `eventually` properties are unreliable on
cycles, which is one reason the model states no liveness property.

## Alternatives considered
- **Pending logins in `SessionStore`, pending authorizations in
  `GrantStore`.** No new trait, but a host with no authorization server
  has no grant store, a host with its own session store would have to
  add pending logins to it, and the bind and the stale mark would then
  cross two stores with no transaction between them.
- **Two new traits, one per kind.** Twice the contract suites for one
  lifecycle (Q4).
- **A cap per instance, kept in the store.** Today's arithmetic, but
  anyone can reach any instance, and a row written on a full instance
  can still be finished anywhere.
- **Evicting the oldest row at the cap.** ADR-0005 rules it out: a
  flood would push out logins already under way.
- **A task that removes dead rows on a timer.** Something to start,
  stop and own, and an interval in which dead rows hold slots; Q2's
  rule has neither.
- **Skipping dead rows in the reader alone.** What D93 rules out, and
  what the model shows breaks: dead rows hold cap slots, and a route
  answers 503 with the cap's live rows not held (`SkipDeadRows`).
- **At the cap or on a failed write, `/authorize` redirects to the
  client with `temporarily_unavailable`** (RFC 6749, section 4.1.2.1).
  Possible, since the redirect URI is validated by then, and a client
  could tell its user. Today's answer is 503; this keeps it, so one
  condition has one answer at both routes.
- **Falling back to the instance's memory when the store fails.** It
  brings back the state D93 removes, for exactly the cases where the
  flow then cannot finish elsewhere.
- **A signed, encrypted cookie for the login half.** ADR-0021 keeps it
  open for logins; the pending authorization still needs server state
  to be single use and to be changed after it is made. Nothing here
  rules it out later.

## Consequences
- A store write on every `/login`, two on every `/authorize`, and a
  store call at the callback, each consent page and the consent answer.
  ADR-0012 named this cost and D93 took it.
- `PendingStore` joins the host-supplied traits: `tests/dyn_compat.rs`,
  a contract suite run against memory, SQLite and Postgres with
  controlled interleavings for `put` at the cap and `take` (ADR-0003,
  "Storage contracts run against every backend"), and the model as
  that suite's oracle.
- Both SQL backends gain a table at a new schema version (ADR-0021
  D91).
- `MAX_PENDING_LOGINS` and `MAX_PENDING_AUTHORIZATIONS` keep their
  values and change meaning, from one instance to the deployment.
- A new reason tag, `pending_store`, and `too_many_pending` at the
  `Authorize` audit point. Hosts match on tags, so both go in the
  CHANGELOG when built.
- A request dropped mid-flight, or a host Reject whose removal fails,
  holds a cap slot until its row dies, where today the slot comes back
  at once.
- The multi-instance runbook loses its sticky-routing rule when this
  is built, and not before (ADR-0021 D93).
