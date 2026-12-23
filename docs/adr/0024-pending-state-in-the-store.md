# ADR-0024: Pending logins and pending authorizations in the store: one pending store, a deployment-wide cap, a lifetime the store enforces, and no start on a failed write

## Status
Accepted (janiform#147), on 2026-12-03. **Built** (janiform#147's
slices, #150 to #158). Q4 amended on 2026-12-03
(janiform#150): a row's fields are public, and `Bound` carries the row.
Q4 amended again on 2026-12-07 (janiform#156): a pending authorization
carries its creation time and the issuer of the composition that created
it, and is keyed by that issuer and its id together.
What built it: the trait and its memory store (janiform#150, PR #159),
the contract suite (#151, PR #160), the model as its oracle (#152, PR
#163), the SQLite store (#153, PR #162), the Postgres store (#154, PR
#168), the login and callback on the store (#155, PR #164), the
authorization routes on it and schema version 5 (#156, PR #179), a
model test of the routes on three handles sharing one store (#157, PR
#198), and the runbook without sticky routing (#158).
In detail: the trait and its memory store are built (janiform#150), and the
contract suite, `pending_store_contract`, which the memory store passes
(janiform#151), the model as that suite's oracle,
`tests/pending_store_model.rs`, which the memory store agrees with
(janiform#152), and the SQLite store, `SqlitePendingStore`, at SQLite
schema version 4, which passes the suite with the restart case
(janiform#153) and agrees with the model (janiform#152, in
`src/sqlite/tests.rs`, where the store can be given the test's clock).
The login and callback use the store (janiform#155), and so do
`/authorize`, the callback's bind, the consent page and the consent
answer (janiform#156). A pending authorization holds the request's
creation time, on the host clock, which the consent page and answer
measure freshness at (D18b), and the SQL stores keep it at schema
version 5; its id is random and carries nothing. It also holds the
issuer of the composition whose `/authorize` created it, and is keyed by
that issuer and its id together, so in a store every composition of a
host shares it stays with that composition (D3): another composition's
consent page and answer, handed the same id, find nothing. The Postgres
store, `PostgresPendingStore`, is built too (#168, at Postgres schema
version 4), and both SQL stores hold its columns since schema version 5. The routes on
three handles sharing one store agree with the model
(`tests/pending_model.rs`, janiform#157), and the multi-instance
runbook has lost its sticky-routing rule (janiform#158), as the
Consequences below said it would once this was built.
ADR-0021 D93 is **Decided**: pending logins and pending authorizations
move from each instance's memory into the stores, so any instance can
finish a flow another started. D93 left three answers to the design
that builds it, and ADR-0021's Consequences left a fourth, the trait.
This ADR gives all four, Q1 to Q4 below.

The executable part is a checked model, `models/pending`
(`janiform-pending-model`), written before any store code. It is
described under "The model", with what it checks, the bugs it was seen
to catch, and what it cannot say.

## Context

### What the code did before this ADR
Read at `5337da6`, before any of the slices that built this ADR
(janiform#150 to #158), and kept as the record of what they replaced.
The per-instance tables it describes, and the sticky routing they
required, are gone.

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
- Set out with D93, as what it means in the code: a pending
  authorization is written more than once (the callback's bind, the
  stale mark), and taking a row to finish it is single use across
  instances.
- From ADR-0021's Consequences: a fifth store trait, or part of an
  existing one.

## Decision

### Q1. The bound: a cap per kind, counted across the deployment, refused with 503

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
  `/login`. Like `/login`'s, that record carries no principal, only the
  client the request names (amended for janiform#156): any site can
  send a signed-in browser to `/authorize`, and the cap is shared, so
  the browser's session says nothing about who asked. A login `/authorize` starts that is refused at the login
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

### Q2. The lifetime: the store's clock, the row carries its death, and every store call removes the dead

- **One clock, the store's.** The store stamps a row's death and
  judges it by its own clock, and no instance's clock enters either:
  `now()` in the call's transaction on Postgres; on SQLite, the clock
  of the machine that holds the database file, which every process
  sharing that file reads (SQLite is not shared across machines); in
  the memory store, which is one process, the host's `Clock`
  (ADR-0004). In tests, a SQL store can be given a `Clock` in place of
  the database's, so expiry boundaries are tested without sleeping, as
  ADR-0004 asks; a deployment never does so.
- **A row carries `expires_at`,** the store's `now` at the `put` plus
  the lifetime the caller asks for, `LOGIN_TTL`.
- **Every store call removes every row of either kind with
  `expires_at <= now`, on the store's clock, in the same step.** `put`
  does so before it counts. On SQL this is one delete on an indexed
  column in the call's transaction.
- **A dead row is never handed out.** A take judges its own row before
  the call's sweep: a row it finds dead is removed and answers
  `Expired`, so the callback says `login_expired` and the consent
  answer `pending_expired`. A row that another call has already removed,
  because it died first, is not there to judge, and the take answers
  `Unknown`: the callback says `unknown_state` and the consent answer
  `pending_unknown`. Under load that is the common case, since every
  call of any flow sweeps. Both refuse, and neither finishes anything;
  only the tag differs. Binding or marking a dead row answers `Gone`.

So an expired row is removed by the store at the first call after it
dies, whichever instance makes it and whatever it is for. It is never
read as live, never counted against the cap, and never outlives the
next call. With no calls at all it stays until the next one; nothing
reads it meanwhile, and the next `put`, the one call that counts,
removes it before counting.

Why the store's clock: with each caller's clock, an instance whose
clock runs ahead by δ removes every instance's live rows δ early, one
with a badly wrong clock (a day ahead after a bad restore of its
real-time clock) empties the table on every call it makes and fails
every login in flight on every instance, and an instance behind by δ
takes a row up to δ after its creator counts it dead. With the store's
clock there is one clock in this protocol, so skew between instances
does not reach it, and "a dead row is never handed out" holds as
written rather than within a skew. The cost: the SQL stores read the
database's clock, unlike the session and grant stores, which are
handed the host's `now` (ADR-0004); and a store whose clock steps
moves every row's lifetime by that step, as a host clock does today.

Why the tag may change rather than the store keeping a dead row's
key to answer `Expired`: a tombstone would need a second lifetime to
choose, would hold storage for up to a cap's worth of dead keys per
lifetime, and would buy only a reason tag. The tag is not reliable
today either: at the cap, `/login` drops every dead entry before
counting (`src/oidc.rs:424`), and a later callback for one answers
`unknown_state`; and the login cookie lives `LOGIN_TTL`, so a browser
that returns late usually has no cookie to send, and the callback
answers `state_mismatch` before it looks for the row. A host that
matches `login_expired` or `pending_expired` sees them less often
(Consequences).

Why every call and not a task on a timer: no task to start, stop or
own (ADR-0018), no interval to choose, and the rule is one sentence a
contract test can check after any call. The cost is a delete that
usually deletes nothing, on a route that already writes.

### Q3. A failed write: no route sends anyone on from a row that was not saved

- **`/login`:** the login's row is written before the audit record and
  before the redirect, as today (ADR-0006, "record the pending login,
  then write"). If the write fails, `/login` answers 503, sets no
  cookie and does not redirect, and audits an `Error` tagged
  `pending_store`.
- **`/authorize`:** if the pending authorization's write fails, 503 on
  the error page, nothing sent on, and an `Authorize` record, `Error`
  tagged `pending_store`, carrying the client the request names and no
  principal, as at the cap (Q1; amended for janiform#156, so that an
  outage is in the sink where every authorization starts, as it is at
  `/login`). If its login's write then fails, the pending authorization
  is removed and the route answers 503.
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
  - `/callback`'s take fails: 503, tagged `pending_store`, and the
    login cookie is kept. A retry within the lifetime can finish only
    if the take did not commit (the store was down). If it committed
    and the answer was lost, the row is gone, and the retry answers
    `unknown_state`: refused, never finished twice; the person signs in
    again.
  - The callback's bind fails: 503, tagged `pending_store`, and nobody
    is signed in. The bind is made before the session is saved, so no
    session exists and no session cookie is set. Continuing to the
    consent page instead, as the callback does today whatever
    `signed_in` finds, would leave a pending authorization started
    signed out unbound, and the page would bind it to whatever session
    the browser holds when it arrives (D44), not to the person who just
    signed in. The login row is spent, so the person starts again at
    the client. Today `signed_in` cannot fail, so this answer is new.
    A bind that answers (bound, kept, or discarded) continues to the
    consent page as today, and the page binds again before it shows
    anything.
  - The page's bind or stale mark fails: 503 on the error page with an
    `Authorize` record, `Error` tagged `pending_store` (amended for
    janiform#156); no `auth_stale` record is written, and the next page
    tries again.
  - The consent answer's take fails: 503, and the authorization cookie
    is kept. As at the callback, a retry can finish only if the take
    did not commit; if it did, the retry answers `pending_unknown`.

Why: "no login starts on a state that was not saved" (D93). A login
whose state is not stored cannot be finished on any instance, so
starting it only sends a person to the provider to be refused on the
way back. A 503 says what is true: try again.

### Q4. The trait: a fifth store trait, `PendingStore`, holding both kinds
One new host-supplied trait (names provisional), held as
`Arc<dyn PendingStore>`, returning `BoxFut`, with one implementation in
each backend janiform ships (ADR-0021 D90).

```
put(key, row, lifetime)     -> Created | AtCapacity | Exists
take(key)                   -> Taken(row) | Expired | Unknown
bind(key, who)              -> Bound(row) | Discarded | Gone
mark_stale(key)             -> First | Already | Gone
unmark_stale(key)
remove(key)
```

- **No call is given a `now`:** the store reads its own clock (Q2).
  `put` is given the row's lifetime, `LOGIN_TTL`, and sets `expires_at`
  from it; a contract test can pass a short one.
- **Every call is linearizable, and every call removes the dead in
  the same step (Q2).** Within one call: `put` removes the dead, counts
  and inserts; `take` judges its row, removes it and answers; `bind`
  binds, keeps or removes; `mark_stale` reads and sets. Each is one
  read, check and write in a single step, as ADR-0012's grant store
  makes its compare-and-set: the caller names no expected state, since
  every check is on the row as the store holds it at that step (there,
  live, its principal, its mark), and the store writes only if the
  check passes.
- **A key is a kind and a digest.** The login's `state` and the
  pending authorization's id are bearer values of the browser leg; the
  store is handed their SHA-256, never the value, as sessions are
  (ADR-0021 D92) and codes are (ADR-0012). A pending authorization's
  digest is of its composition's issuer and its id together (amended
  for janiform#156), so one id names a different key on each
  composition, and the store needs no call of its own for custody. A row still holds the PKCE
  verifier and the nonce in the clear: they are needed to finish, and
  a reader of the table gets them without the provider's code they
  redeem. With a public client (`ProviderConfig.secret = None`), the
  PKCE verifier is the only protection on an intercepted code.
- **Custody is per issuer, and a pending authorization is not checked
  again against the configuration that answers it** (amended for
  janiform#156). The key holds the composition's issuer as a string, so
  one issuer is one composition: every handle and instance that
  composes that issuer, under whatever configuration it then holds,
  can show, answer and finish a pending authorization any of them
  accepted (the ruling on janiform#156's Q2). The consent answer
  makes the code from the client, scope and resource the row holds, as
  `/authorize` accepted them, without checking them again against the
  answering composition's clients, scopes and resources, and `/token`
  does not check a code's scope or resource against the client's
  allowances again either. So a configuration that narrows a client (a
  scope or resource taken from it, by composing the issuer again or in
  a rolling deploy) governs new requests at once, but a pending
  authorization accepted before it can still yield a code, and that
  code a token, with the old scope and resource, for up to `LOGIN_TTL`
  plus `CODE_TTL` (twelve minutes) after the last instance takes the
  new configuration. Codes alone had a `CODE_TTL` window before;
  holding pending authorizations in the store widens it by
  `LOGIN_TTL`. Checking the request again at the answer, against the
  answering composition's configuration, would close the `LOGIN_TTL`
  part; it is not built, and would add a refusal of its own.
- **A row is one of two shapes:** a login (nonce, verifier, the
  pending authorization's key if `/authorize` started it), or a pending
  authorization (the request as `/authorize` accepted it, the issuer of
  the composition that holds it, when the request was made on the host
  clock, its principal, its stale mark, and for a client registered by
  metadata document, the document as validated). The creation time is
  the instant freshness is measured at (D18b), not the row's lifetime,
  which the store's clock sets (Q2); both were added for janiform#156.
- **A row's fields are public,** as a `CodeRecord`'s are (ADR-0012), so a
  host-written store holds every part of a row in a form of its own
  choosing, as columns or an encoding of its own. The store reads only
  the key, the kind, the principal and the stale mark, and hands every
  other field back as it was put. The metadata document is held as the
  facts the flow reads after `/authorize` (the client's name, its
  redirect URIs, and whether it lists `refresh_token`), in a public
  type of their own; the validated document type stays janiform's. The
  nonce and the verifier are wrapped so that `Debug` shows neither.
- **`Bound` carries the row as the bind left it.** The consent page
  binds before it shows anything, and shows the request it bound, so
  its bind is also its read, in the same step; the trait has no read
  that changes nothing.
- **A put under a key already held answers `Exists`** and leaves the
  held row as it was. A key is the digest of a fresh random value, so a
  second put under it comes only from a bug, and a replace would clear
  a bound row's principal and stale mark: the overwrite `bind` refuses
  (D18a, D44), reached through `put`. A store builds it as a plain
  insert whose key conflict is the answer.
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
leg of a flow (the request and two replays). About 524,000 states and
4.1 million transitions, depth 23; the full check takes about 17
seconds in a debug build, and the whole test file about 20.

**The clock.** The model has one clock, and it is the store's (Q2).
That is the protocol as specified, not a simplification: no instance's
clock enters a store call, so the model has none to skew.

**Properties, each checked in every reachable state, with the bug it
was seen to catch** (each bug is a `Fault` of the model, kept as a
test, so the claim is checked on every run), and the length of a
shortest counterexample, in actions:

| Property | Fault | Length |
|:--|:--|--:|
| (a) At most one call takes a given row to finish it | `SplitTake`: a take is a read, then a delete | 6 |
| (b) A dead row is never taken to finish | `TakeDeadRow`: a take hands out a dead row | 5 |
| (b) After a call at tick `t`, no row dead at `t` is held | `SkipDeadRows`: readers skip dead rows; nothing removes them | 4 |
| (c) A browser is sent on only with rows whose write the store acknowledged to that request | `IgnoreFailedWrite`: `/login` redirects when its write failed | 2 |
| (d) No kind ever holds more rows than its cap | `SplitBound`: the cap is counted in one call, the row inserted in another | 6 |
| (d) A route answers 503 at the cap only when the cap's live rows are held | `SkipDeadRows` | 5 |
| A stale refusal is recorded at most once per pending authorization | `SplitStaleMark`: the mark is read, then set | 11 |
| An authorization finishes only for the person it was started under or first bound to (D18a, D44) | `BindOverwrites`: a bind to another person rebinds instead of discarding | 6 |

(c) is about the write, not about the row at the redirect: a request
whose row dies and is removed between its acknowledged write and its
redirect still sends the browser on (the model reaches this), and the
callback then refuses it as it refuses any late one. Holding the row
to the redirect would need a store call at the redirect and still
leave the same race a moment later; a row that dies before its
callback is the case (b) covers.

The lengths are pinned exactly, as Stateright is, so a change to the
model that moves a shortest counterexample changes its test too.

The shortest counterexamples read as the bugs they are. `SplitTake`:
a login starts, two callbacks for it reach two instances, both read
the row, both delete it, and both go on. `IgnoreFailedWrite`: the
store goes down, and `/login` redirects. `SkipDeadRows`: a pending
authorization is written at tick 0, two ticks pass, and its login's
write at tick 2 leaves the dead row in place.

The model's own reach is checked too: the checker must find a login
that finishes, an authorization that finishes, a refusal at the cap, a
refusal by a failed write, a take of a dead row, a pending
authorization discarded for another person, a stale refusal
recorded, a take answering `Unknown` for a row another call removed
when it died (Q2), and a browser sent on with a row that died after
its write (above). A model that could do none of these would pass
every property by doing nothing; the last two back what this ADR says
the design allows.

**What the model cannot say.**
- A store without a usable clock of its own. The model's clock is the
  store's (Q2). A host-supplied `PendingStore` over a backend that has
  no clock all instances share (a key-value store that stamps no time)
  would have to read some instance's clock, and then skew between
  instances is back, with the consequences under Alternatives; the
  model does not show them. The three stores janiform ships each have
  one.
- A store whose clock steps. A step moves every row's lifetime by its
  size, on every instance at once; the model's clock only moves
  forward a tick at a time.
- The person on the consent page. In the model the page's session is
  always the callback's person; a browser that changes session between
  the two is not modelled.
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
- **Each caller's clock, with `now` passed to every call.** The
  design of this ADR's first draft. Every instance would sweep every
  row dead by its own clock, so one instance whose clock runs ahead by δ
  shortens every instance's rows by δ, and one far ahead (a day, after
  a bad restore of its real-time clock) empties the table on each call
  and fails every login in flight on every instance; one behind by δ
  takes a row up to δ after its creator counts it dead, so "a dead row
  is never handed out" holds only to within the skew. Rejected for the
  store's clock (Q2).
- **Each caller's clock with a tolerance:** a take refuses at
  `now >= expires_at`, but the sweep removes only rows dead for longer
  than `MAX_CLOCK_SKEW`. This stops a fast instance removing others'
  live rows, but an instance behind by up to the tolerance still takes
  a row its creator counts dead, so "a dead row is never handed out"
  becomes "never handed out later than `MAX_CLOCK_SKEW`"; dead rows
  hold cap slots for that much longer; and an instance skewed past the
  tolerance does all of the above again. The store's clock has none of
  these, for the cost of the SQL stores reading the database's clock.
- **A tombstone per dead row,** kept for a second lifetime so a late
  take still answers `Expired`. Storage and a second lifetime for a
  reason tag that is not reliable today either (Q2).
- **Continuing to the consent page when the callback's bind fails,**
  as today. It leaves a pending authorization started signed out
  unbound, for the page to bind to whatever session the browser then
  holds (Q3).
- **Pending logins in `SessionStore`, pending authorizations in
  `GrantStore`.** No new trait, but a host with no authorization server
  has no grant store, a host with its own session store would have to
  add pending logins to it, and the bind and the stale mark would then
  cross two stores with no transaction between them.
- **Two new traits, one per kind.** Twice the contract suites for one
  lifecycle (Q4).
- **An opaque row: janiform encodes what the store need not read, and
  the trait hands over bytes.** A host store would hold one blob and
  never meet a new field. But the store must still read the principal
  and the stale mark, so a row would be two forms at once; the
  encoding would be a second format for janiform to keep readable
  across a deployment whose instances run different versions, with a
  failure, an undecodable row, that no answer of the trait has; and a
  schema change would no longer be a schema version (ADR-0021 D91).
  Public fields cost a host store a Break for each field added, as
  `CodeRecord`'s do (Q4).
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
  `Authorize` audit point. A callback or consent answer for a row that
  died may answer `unknown_state` or `pending_unknown` where today it
  says `login_expired` or `pending_expired` (Q2). Hosts match on tags,
  so all three go in the CHANGELOG when built.
- The SQL stores read the database's clock for pending rows (Q2),
  where the session and grant stores are handed the host's. Their
  expiry tests give the store a `Clock` in place of the database's.
- A callback whose pending authorization cannot be bound answers 503
  and signs nobody in (Q3), where today it always continues.
- A request dropped mid-flight, or a host Reject whose removal fails,
  holds a cap slot until its row dies, where today the slot comes back
  at once.
- The multi-instance runbook loses its sticky-routing rule when this
  is built, and not before (ADR-0021 D93).
