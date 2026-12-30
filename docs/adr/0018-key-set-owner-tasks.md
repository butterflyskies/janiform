# ADR-0018: An owner task refreshes each key set, so a cancelled request cannot spend its interval

## Status
Proposed (janiform#50, part of #25). Not built. The shape was agreed on
#50 (comment 15228), with the review's corrections taken whole.
tokio's `rt` feature is accepted into scope for what it buys;
its design implications are what this ADR sets out. The entries
marked **Open** are not decided. Two that were open are now decided,
A for both, 2026-11-12: every request that needs fresh keys waits, up
to a deadline; janiform times each key-store read itself. See
**Decided**. The history is janiform#62, comment 17693. When built, it changes who runs the
refreshes ADR-0014 describes for `/jwks` (janiform#45) and for the own
validator (D28), and it bears on ADR-0014's D5 clause "there is no
background task" (see Open). AGENTS.md section 5.5 is amended with it;
`Cargo.toml` changes with the code.

**A stopgap is built for 0.1.0** (janiform#50): the second alternative below,
a spawned task per refresh, with the two faults named there met in part. A
load is given up after 15 seconds, so a hung one can't keep the guard, and a
panic is logged where it happens. What it still lacks is what the owner is
for: a start and a stop the host controls, and a status to read. This ADR
stays the plan, and its Context describes the code before the stopgap.

## Context
Two key sets read the key store (`SigningKeyStore::load`) on behalf of
anonymous requests:

- `PublishedKeys` (`src/published_keys.rs`), the snapshot
  `GET {issuer}/jwks` serves. `PublishedKeys::current` takes
  `last_attempt.try_lock()`, decides whether a refresh is due and
  spaced, stamps `*last = Some(now)`, then awaits `self.store.load()`
  and hands the ring to `take`.
- `OwnKeys` (`src/own_keys.rs`), the own validator's copy of the ring.
  `OwnKeys::fresh` (from half the deadline) and `OwnKeys::refresh` (an
  unknown `kid` that passed the precheck) each take
  `last_attempt.try_lock()`, stamp their own field of `Attempts`
  (`periodic` or `unknown_kid`, on the host clock), then await
  `load_now`, which awaits `self.store.load()`. `Bearer::verify_with_peer`
  (`src/bearer.rs`) calls both.

Each stamps before it awaits the load, as ADR-0008 does, so that
repeated cancellations cannot buy unlimited loads (ADR-0008,
Alternatives; AGENTS.md section 7). But the load runs inside the
request's future. When that future is dropped (an h2 reset, a timeout
layer, a client that goes away), the load is dropped with it, nothing
is taken, and the interval is spent. Review 2786 found it; the
issue states the attack: "An anonymous client that keeps winning the
first request after expiry and cancelling it can age a non-issuing
instance's snapshot to the deadline, after which /jwks answers 500.
OwnKeys has the same shape." For `OwnKeys` the deadline refuses every
own token with 401 (D28). The bearer layer reaches `fresh` for any
token that parses, before any claim check, so the periodic interval is
as easy to spend as `/jwks`'s.

The fix the issue names, a spawned task, needs tokio's `rt` feature in
`[dependencies]`, which AGENTS.md section 5.5 ruled out. Other facts
from the code shape this decision:

- **The fetch is a host store read, not HTTP.** `SigningKeyStore::load`
  "should fail rather than hang: janiform sets no timeout on it"
  (`src/keys.rs`). The provider timeouts (`connect_timeout`,
  `request_timeout`, ADR-0005) bound only the provider client, which
  `KeySet` (`src/jwks.rs`) uses. Neither key set here puts a deadline on
  a load today. `time` is declared since #71, for the revocation list's
  refresher. Since janiform#307 `OwnKeys::fresh` uses it too, for its
  5-second wait, but not to time a load, and since janiform#309
  `PublishedKeys::current` does the same.
- **No request waits behind another's load, on purpose.** A request
  that finds `try_lock` held serves the snapshot as it is, or is
  refused (`src/own_keys.rs`, module doc and `refresh`; ADR-0014,
  "Janiform's own validator reads the ring in process"). Waiting would
  let a hung store hold open every request whose token names a key the
  copy lacks, "which any sender can arrange" (`OwnKeys::refresh` doc).
  Today exactly one request is exposed to a hung load: the one running
  it. Tests pin this (`requests_during_a_refresh_neither_read_the_store_nor_wait`,
  mutant K14; `tests/own_keys_hung_store.rs`). Since janiform#307 there is
  one exception: past its copy's deadline, `OwnKeys::fresh` waits up to 5
  seconds for a reload that is running. Since janiform#309
  `PublishedKeys::current` does so too, when it has no snapshot it may
  serve. This ADR reverses the rule (see
  **Decided**): every request that needs fresh keys waits,
  and the wait is bounded, because janiform times both the wait and
  each load (Decision).
- **The snapshots have other writers.** The signer and the host's
  rotation call `PublishedKeys::take` with every ring they read or write
  (`signing_ring` and `rotate` in `src/issuer.rs`), and
  `Janiform::rotate_signing_key` calls `OwnKeys::take` (`src/lib.rs`).
  The guard that keeps an older generation from replacing a newer one
  is inside `take`, in the `rcu` on the `ArcSwapOption`, so it holds
  whichever writer runs it.
- **What `rt` costs.** In the normal build, tokio's `rt` and `time`
  features are already enabled, by hyper-util's `tokio` feature and by
  reqwest (`cargo tree -e normal,features -i tokio` at `1968455`).
  Declaring `rt` adds no crate to `Cargo.lock` and no compiled code. It
  stops janiform relying on another crate's features for code it calls.

## Decision
- **One owner task per key set.** Each authorization server has two:
  one for `PublishedKeys`, one for `OwnKeys`. The owner alone decides
  that a refresh is due and spaced, stamps the attempt, awaits the
  load, and takes the ring. No request runs a load, so dropping a
  request never drops one. Rotation stays lazy (D5): an owner refreshes
  copies and never writes the store.
- **Ownership.** Each key set splits into a shared part and the
  owner's part. The shared part, in an `Arc` the requests and the owner
  both hold, is the snapshot (`ArcSwapOption<Snapshot>`, as today), the
  ask (`tokio::sync::Notify`), the claim (one `AtomicU64` holding a
  round number and a held bit, below) and the claim holder's deadline
  beside it (an `AtomicU64`), the
  attempt stamps (an `AtomicU64` per kind), which only the owner
  writes and requests only read, and a `watch::Receiver` for answers. The owner's part, which no
  request can touch, is the store (`Arc<dyn SigningKeyStore>`), the
  clock (`Arc<dyn Clock>`, the handle's), the periods, and the
  `watch::Sender`.
  Everything moved into the task is `Send + 'static`: both traits are
  `Send + Sync + 'static` (AGENTS.md 3.1), and the store's `BoxFut` is
  `Send`. `AuthorizationServer::published` is held by value today
  (`src/issuer.rs`); its shared part moves behind an `Arc`. The
  `tokio::sync::Mutex` in each `last_attempt` goes away: the stamps sit
  in the shared part, written only by the owner and only read by
  requests, and nothing in this design holds a lock
  across an await. `OwnKeys` is shared by every resource server one
  handle builds, so one owner serves them all; two handles on one store
  have two owners each, one per instance.
- **Reads stay direct.** A request reads the snapshot from the
  `ArcSwapOption`, as today. When it needs no refresh, it touches
  nothing else: no channel, no task, no wake.
- **Asking is coalesced by one claim, and every request that needs the
  answer waits for it, up to its deadline.** A request needs fresh keys
  only where it would refresh today: `/jwks` with the snapshot missing
  or a refresh period old; `fresh` with the copy half its deadline old
  or more; `refresh` for an unknown `kid` the copy lacks. This includes
  a request whose snapshot is still within its limit: serving it
  without waiting was option B, which was declined.

  Each claim is a round. The claim word holds the number of the latest
  round and whether it is still held; rounds only count up, across
  stops and starts too. A request that needs fresh keys reads its
  deadline (below), then reads the claim word once:
  - **Held, at round r.** A fetch for round r is asked for or in
    flight. The request joins round r: it does not ask, and waits for
    an answer to round r or later.
  - **Free, at round r.** It looks again at whether its refresh is
    still due (round r's ring may just have been taken); if not, it
    answers from the snapshot. If still due, it reads the owner's stamp
    for its kind of refresh (two for `OwnKeys`) and applies today's
    spacing rule. If the attempt would not be spaced, no answer is
    coming: it does not ask or wait, and serves the snapshot as it is,
    or is refused, as today when a refresh is not spaced; the owner
    checks spacing again on any wake, and its check decides. If it
    would be spaced, the request takes a new round, with a
    compare-and-swap from "r, free" to "r + 1, held". If it wins, it
    writes its deadline beside the claim, tagged with r + 1, asks with
    `Notify::notify_one()`, and waits for an answer to round r + 1 or
    later. If it loses, another request took the round first: it
    rereads the word and starts again, and now finds it held.

  So a request never accepts the answer to a round before its own, and
  never an answer published before it was admitted. A request that
  joins a held round takes that round's answer, whenever in the round
  it joined, even if the load had just failed and the owner had not yet
  released the claim: that is what joining a fetch in flight means.
  An unknown-`kid` ask sets a flag beside the claim, so the owner
  spends the right stamp; the `kid` itself never reaches the owner. A
  request that joins a periodic round with an unknown `kid` takes that
  round's answer and looks for its key in the copy it brings.

  The owner, not a waiter, releases the claim. On a wake it reads the
  word; if it is held at round r, the answer it sends carries r, and it
  clears the held bit, keeping r, just before it sends that answer. If
  the deadline beside the claim is not yet tagged r, the holder has won
  the round but not yet asked: the owner reads no deadline and waits for
  that ask, which the holder sends only after the write. A
  wake with the claim free, from a permit left over, answers with the
  latest round, already answered, so it releases no one early.
  `start_key_owners` takes a new round for its first ask. So a cancelled waiter, the claim
  holder included, frees nothing the others need: the fetch goes on,
  and its answer reaches every waiter still there.

  So there is no queue a flood can grow: one claim, one stored permit,
  one owner fetch in flight per key set (`resource_server`'s own load
  is the one other, below), however many wait. A waiter costs a clone
  of the receiver and a timer. No `mpsc` is used (coalescing
  removes the queue, and a bounded `mpsc` is FIFO for admission, not
  fair across kinds of message). The ask stays `notify_one`: it has
  one listener, the owner, and keeps one permit when the owner is not
  parked in `notified()`, so an ask made while it is busy is still
  seen; `notify_waiters` keeps none, and the ask would be lost.

  The answer goes to many waiters, so it is a broadcast, and the `watch`
  already is one. A waiter waits with `wait_for(|a| a.round >= mine)`
  on its clone of the shared receiver. `wait_for` checks the current
  value first, then each later one, marking each seen as it reads it,
  so an answer sent before the waiter looked is still found and none
  sent after is missed: there is no lost wake-up, and no baseline to
  read. At least its own round, not exactly it: the `watch` keeps only
  the latest value, so a later answer can replace its own before it
  looks, and any later round was taken after its own was released, so
  that fetch began after the waiter was admitted. A waiter looks at
  the snapshot after its answer, not at the answer's kind, so an
  answer replaced before it looked costs it nothing.
  `Notify::notify_waiters` would not do for the answer. It wakes only
  the `Notified` futures that exist when it is called, so a waiter that
  has read the claim as held but not yet created its future sleeps to
  its deadline. Closing that gap needs a generation counter read after
  `Notified::enable`, which is the `watch` built by hand.

  The round and the order are both needed. The owner clears, then
  sends. In that gap the word reads free at r: a request finds no
  refresh due, since round r's ring is already taken, or takes round
  r + 1, and round r's answer, sent next, is too old for it. Without
  the round, that request took round r's answer: a failed periodic
  fetch could then refuse a new unknown-`kid` token with 401 before
  any read looked for its key. Were the answer
  sent first, the gap would read held at r: a request would join round
  r and take its answer at once, an answer published before it was
  admitted, and the round check could not tell.
- **Answers are a `watch` of outcome and status.** The owner
  sends one value per wake. It holds the round it answers, whether a
  fetch is in flight, the last answer, and the owner's state. The
  answer is one of: the ring was taken (with its generation); the ring
  had the snapshot's generation (age refreshed or kept, as each `take`
  does today); the ring was older than the snapshot and ignored; the
  load failed; the load timed out (below), which every rule here
  treats as a failed load; the load panicked; no fetch, because none
  was due or spaced. The generation alone cannot carry this: an
  unchanged reread and a failed load both leave it as it was, and the
  waiter must tell them apart. Every waiter takes the first answer it
  sees whose round is at least its own. Then `/jwks` serves the
  snapshot, and `fresh` and `refresh` look at the copy, exactly as
  after today's load. If the answer channel closes (the owner stopped
  or panicked), `wait_for` returns an error at once, and the waiter
  answers from the
  snapshot as it is. No request can wait on an owner that is not
  running.
- **No request waits past its deadline.** A request's deadline is the
  moment it starts to wait plus the key set's limit: for
  `PublishedKeys`, the serve limit (`max_served_age`, the lesser of
  `key_ring_deadline` and `key_publish_lead`); for `OwnKeys`, the
  deadline (`key_ring_deadline`, D28). These are the ages past which
  each snapshot is not served, 5 minutes for both at the defaults. Each
  waiter bounds its own wait (`tokio::time::timeout_at(deadline,
  wait_for(..))`), whatever the owner does. If the deadline comes first,
  the request answers as after a failed load: `/jwks` serves the
  snapshot if it is younger than the serve limit, else 500; `fresh`
  verifies against the copy if it is younger than the deadline, else
  401; `refresh` verifies if the copy holds the `kid`, else 401. A wait
  is counted on tokio's clock, not the host's `Clock`: only a tokio
  timer can wake a waiter, and `ManualClock` cannot. Snapshot ages stay
  on the host's `Clock`, as today.
- **The interval is the owner's, stamped before the fetch.** On a wake,
  the owner rereads the snapshot's age, checks spacing with today's
  rules (the monotonic reading for `PublishedKeys`; the host clock for
  `OwnKeys`, a step back counting as elapsed), stamps, then loads. The
  stamp is what requests read before they ask. Stamping before
  the load stays (ADR-0008; AGENTS.md section 7). The stamp is now safe
  against cancellation, because only stop cancels the owner, and the
  load's timer, which ends only the load, fires after the stamp. Each
  snapshot's age keeps today's origin, the reading taken before the load,
  for both key sets. For `OwnKeys` this ADR first kept the reading taken
  once the load had returned, because the earlier one costs a slow store
  (review 2835): with a 60-second deadline and a load that takes 50
  seconds, the copy arrives 10 seconds from refusing valid own tokens,
  and already due again. janiform#304 takes that cost. A load that began
  before a compromise rotation can return the ring from before it, and a
  copy aged from the load's end would trust the dropped keys for the
  load's length beyond the deadline. The two `OwnKeys` stamps stay separate, so forged unknown-`kid` tokens
  cannot hold back the periodic reload.
- **The older-generation guard stays in `take`.** The owner hands every
  ring it loads to the same `take` the signer and the rotation call:
  `PublishedKeys::take` and `OwnKeys::take` both ignore an older
  generation, and both keep the later reading for the same one. The check stays in the
  `rcu` on the snapshot, not in the owner's memory of what it last
  took, because the owner is not the only writer. `take` gains a
  three-way result (taken, same, older) for the answer; its rules do
  not change. A store that returns an older ring than the signer
  already published (a lagging replica) gives the answer "older", and
  the snapshot stays.
- **Fetch deadlines: janiform times each load.** The owner awaits each
  `self.store.load()` inside `tokio::time::timeout_at`, at the claim
  holder's deadline, which the owner reads from beside the claim when it
  wakes. That is never more than the key set's limit after the load
  starts, and never after the deadline of any request waiting on it:
  the others found the claim held, so they began to wait no earlier.
  (A request that read its clock just before the holder and lost the
  race may be a few instants earlier; its own timer covers that.)
  `start_key_owners` writes its own deadline, the start plus the limit,
  with the claim it takes for the first ask. A wake with no claim
  held, from a permit left over, fetches only if due and spaced, and
  times that load to the limit. When the timer fires, the
  load future is dropped, as when a request is dropped today, so the
  store needs no new guarantee. The answer is "timed out", logged at
  `warn` ("key set load timed out"), and it is a failed load for every
  rule here: the stamp stays spent, nothing is taken, the snapshot and
  its age stay as they were. So a hung store holds the owner, and its
  waiters, for at most the limit; the next spaced ask loads again. The
  store's own bound, which `SigningKeyStore::load` still asks for,
  is no longer what janiform relies on. The provider timeouts do not
  apply, since no HTTP is made. A timer cannot interrupt a store that
  blocks its thread inside `load`; that holds the owner as it holds
  stop (below), and the waiters' own timers still fire, if the runtime
  has another worker to run them. This uses `time`, declared since
  #71, and needs the host runtime's timer (`enable_time`), as #71's
  refresher does; a host that runs no refresher must now enable it.
- **Parsing stays inline.** Serializing the ring (`published().to_string()`)
  and building the JSON Web Key set happen synchronously in the owner,
  after the load returns, inside `take`. The work grows with the
  number of keys in the ring, as it does today in the request, and
  nothing in janiform bounds that number: `KeyRing::checked`
  (`src/keys.rs`) caps Current and Next keys, not Retired ones. So the
  bound is a host precondition, stated with the store trait: `load`
  returns a ring of a size the host keeps reasonable. Stop cannot
  interrupt this work once a load has returned; it waits for it, as it
  waits for a store that blocks its thread (below). Whether janiform
  enforces a cap on Retired keys, and refuses a ring over it, is open.
  No `spawn_blocking`: it is for demonstrated heavy work, and a
  blocking task cannot be aborted once it starts.
- **Cancellation at each await point.** Today a request can be dropped
  at `self.store.load().await` in `PublishedKeys::current`, and at
  `self.load_now(clock).await` in `OwnKeys::fresh` and in
  `OwnKeys::refresh` (reached through `token::jwks` and
  `Bearer::verify_with_peer`). Each is after its stamp, so each spends an
  interval and loads nothing. After this change:
  - a waiter's timed `wait_for(..).await`, the claim holder's included,
    drops only its receiver and its timer; the claim stays with the
    owner, the fetch goes on, its result is taken, and the other
    waiters get the answer;
  - the owner's `notified().await` is cancelled only by stop, below,
    and its await of the load by stop or by its timeout;
  - `load_now` from `Janiform::resource_server` stays a direct load
    with no stamp, so a cancelled `resource_server` spends nothing, as
    today. It is the one load outside an owner: it runs at the host's
    call, not a request's, and may run beside an owner's load, as it
    may run beside a request's today. Its ring goes through the same
    `take`.

  `KeySet` (`src/jwks.rs`) keeps ADR-0008's shape: each fetch runs in a
  task of its own, which a dropped request does not stop (see Open). The
  signer's and the rotation's awaits are unchanged: a cancelled signing
  after a committed `replace` leaves that ring untaken until the next
  refresh, and spends no interval.
- **Starting.** The host starts the owners once per handle, after
  `with_authorization_server`:
  `Janiform::start_key_owners(&self) -> Result<KeyOwners, KeyOwnersError>`.
  It spawns both owners on the current Tokio runtime
  (`tokio::runtime::Handle::try_current()`), installs a fresh answer
  channel in each shared part (before the first start, the shared
  receiver's channel has no sender, so a waiter is answered at once),
  takes a new round on each claim with a deadline (below), and asks each owner
  once. That
  starts warm-up; `start_key_owners` does not wait for it, and returns
  while the first load may still be running. Until it completes, every
  request that needs the keys finds the claim held and waits for it, up
  to its deadline; one whose deadline comes first finds no snapshot and
  is refused (500 on `/jwks`, 401 for an own token), as on a cold
  instance today. A readiness contract, a start that awaits the first
  load within a bound, is open.
  `KeyOwnersError` is a new type: `NotConfigured` with no authorization
  server, `NoRuntime` outside a Tokio runtime, and `AlreadyRunning`
  while this handle's owners run, so there is one owner per key set.
  Names are provisional.
- **Stopping, at each state.** `KeyOwners::stop(self)` is async. It
  calls `JoinHandle::abort()` on both owners, awaits both handles, and
  returns the final status. Abort drops each owner's future at the
  await it is parked in, so stop races the in-flight fetch itself, not
  only the loop, with no `select!` and no `macros` feature. A
  `biased;` receive loop cannot interrupt a
  separate `load().await`; abort can, because the load is polled inside
  the owner's own future. By state:
  - idle (parked in `notified()`): the owner ends; a stored permit
    stays in the shared `Notify`, and costs a restarted owner one
    reread of the snapshot's age; the snapshot is untouched;
  - fetch in flight: the store's load future is dropped, as today when
    a request is dropped, so the store needs no new guarantee; nothing
    is taken; the stamp, written before the load, stays in the shared
    part, so a restarted owner spaces its next attempt from it;
  - taking a ring: `take` has no await, so abort cannot land inside
    it; the publish completes, and the owner ends at its next await;
  - requests waiting: the `watch::Sender` is dropped with the owner,
    so every waiter's `wait_for` errors and it answers from the
    snapshot; a claim left held stays held until the next start takes
    a new round, and a request that finds it held meets the closed channel and
    is answered at once;
  - after a panic: the owner has already ended, and stop returns its
    status.

  Stop holds no lock: there is none to hold. The last good snapshot
  stays published, and is served while younger than the serve limit
  (`/jwks`) or the deadline (`OwnKeys`), then refused, as when
  refreshes fail today (fail closed, D28). The signer's and the
  rotation's `take` still publish after stop. Abort does not interrupt
  synchronous work inside a poll: a store that blocks its thread inside
  `load` holds stop until it returns. If the host drops the future
  `stop` returned, the aborts were already requested, and only the
  final status is lost. Dropping `KeyOwners` without `stop` aborts the
  owners too (`Drop`, no await), and the type is `#[must_use]`. A
  stopped handle may be started again.
- **Errors and panics go to the host.** A failed load is logged at
  `warn` with its error chain, as today ("key set could not be
  refreshed" in `PublishedKeys`, "signing key store load failed" in
  `OwnKeys`), and is the answer "failed" in the status. The owner polls
  the store's load inside `std::panic::catch_unwind` (with
  `AssertUnwindSafe`; no new crate). A panic there is logged at `error`
  ("key set load panicked") and answered "panicked", and the owner goes
  on; spacing limits a store that always panics to one panic per
  period. The owner's own loop is polled the same way: a panic there is
  logged at `error` ("key set owner panicked"), the state becomes
  Panicked, and the owner ends, closing its answer channel. Every event
  carries `key_set` (`published` or `own`), never a key id and never
  the panic payload, which comes from host code; the host's panic hook
  still sees it. Starting and stopping log at `info`. The first request
  that finds no owner running logs at `warn`, once until the owners
  next start; later ones log at `debug`. A refresh is not an audit point (ADR-0008). The host reads
  `KeyOwners::status(&self) -> KeyOwnersStatus`, a new type with one
  `KeySetStatus` per key set: the owner's state (Running, Stopped or
  Panicked), the last answer, and the snapshot's generation and age.
  It carries no error value: detail goes to `tracing`, as in AGENTS.md
  5.3.
- **The host's API change.** Nothing existing changes signature:
  `start_key_owners` is a new method, and `KeyOwners`, `KeyOwnersError`,
  `KeyOwnersStatus`, `KeySetStatus` and their enums are new types, so
  section 5.4's rule on signature changes is not engaged. But a host
  with an authorization server must now call `start_key_owners`. One
  that does not gets no refreshes: `/jwks` answers 500 from the
  instance's start or once its snapshot ages out, and the own validator
  refuses every token once the copy loaded by `resource_server` is past
  its deadline. The host has to change something, so the CHANGELOG
  entry goes under **Breaks** as well as **Added**. These types are
  plain, not `#[non_exhaustive]` (AGENTS.md 3.1), so a later field or
  variant is a Break. A decision is needed on how the start
  is made hard to forget (see Open), and acceptance of this ADR is
  needed in any case: it changes refresh behaviour under D28.
- **`rt` alone suffices for this shape.** `rt` gives `Handle::try_current`,
  `Handle::spawn`, `JoinHandle::abort` and `JoinHandle::is_finished`.
  `sync` already gives `Notify` and `watch`. Stop by abort needs no
  `select!`, so no `macros`. The two timers, on each wait and on each
  load, use `time`'s `timeout_at`; `time` is declared since #71, so no
  feature is added for them.
- **Tests first.** These are tier 1 (ADR-0003: token validation, expiry,
  concurrency). Tests 1 to 3 run against today's API and fail on
  `main`; 4, 6 and 7 need the new API, so they are written against its
  signatures before its body:
  1. `a_cancelled_jwks_request_still_refreshes_the_snapshot`: a hanging
     store; the request that triggers the refresh is dropped mid-load;
     the load is released; the next request within the period is
     served the new ring, and the store was read once for it.
  2. `a_cancelled_bearer_request_still_reloads_the_copy`, the same for
     `fresh`, and `a_cancelled_unknown_kid_request_still_brings_the_key_in`
     for `refresh`.
  3. `cancelling_the_first_request_of_each_period_cannot_age_the_snapshot_to_the_serve_limit`:
     the issue's attack, repeated over several periods on a healthy
     store; `/jwks` never answers 500. And the same for own tokens and
     401.
  4. Stop at each state (idle, load in flight on a hung store,
     requests waiting), each bounded by a timeout: stop returns, every
     waiter is answered from the snapshot, later requests are answered
     at once, and the last good snapshot is still served. Then the same
     states again, with the `KeyOwners` dropped instead of stopped, and
     with the `stop` future dropped before it completes: within a
     timeout, the store's load future is destroyed (a drop guard in the
     test store), the owner task has ended (`is_finished` through a
     test hook), and the answer channel is closed (`wait_for` errors).
     These catch a `Drop` that only drops the `JoinHandle`s, which
     detaches a hung owner instead of ending it.
  5. Kept green throughout: the generation tests
     (`a_take_moves_forward_in_generation_and_reading`,
     `a_late_take_of_an_older_ring_never_replaces_a_newer_copy`), and
     the two models (`the_key_set_snapshot_matches_the_model`,
     `src/issuer/deadline_model.rs`). The models' rules do not change
     for requests in sequence; their runtimes must run the owner, so
     the harness starts it, and the model counts the load that the
     start's first ask makes.
  6. New: an owner load returning an older ring after the signer took
     a newer one answers "older" and keeps the snapshot; an unchanged
     reread and a failed load give different answers; a store whose
     load panics is answered "panicked", logged at `error`, and the
     next spaced ask loads again; requests on a handle never started,
     or stopped, never wait (timeout-bounded) and log one `warn`; a
     second start answers `AlreadyRunning`, and a start after stop
     runs.
  7. Replaced, since they pin the old choice that no request waits:
     `requests_during_a_refresh_neither_read_the_store_nor_wait` (and
     its mutant K14), `a_request_during_a_refresh_under_the_serve_limit_is_served`,
     and the tests in `tests/own_keys_hung_store.rs` that have a
     request answered at once while another's reload hangs (its
     controls stay). The new tests, on tokio's paused clock, pin:
     - every concurrent request that needs fresh keys waits, and all
       get the one answer: on `/jwks`, for `fresh`, and for an unknown
       `kid`, including a valid token signed by a key the copy lacks,
       which now verifies once the fetch brings it in;
     - one store read per key set however many wait (the store counts
       its loads);
     - no request waits past its deadline: on a hung store, with
       arrivals staggered across one round, each is answered at the
       earlier of the round's answer (the owner's cut at the holder's
       deadline) and its own deadline, so a later joiner is answered
       at the holder's cut, before its own deadline; each answers as
       after a failed load (served within the limit, else 500 or 401);
       and none is answered before the owner's answer when the store
       answers in time;
     - a waiter's own timer, not only the owner's: a request reads its
       deadline and is paused by a test hook before it reads the
       claim; a later request takes the round, with a later deadline;
       the first resumes and joins that round. On a hung store it must
       be answered at its own, earlier deadline, before the owner's
       cut;
     - the clear/publish gap: a test hook pauses the owner between its
       two steps at the end of round r, releasing the claim and sending
       r's answer, whichever order they run in, with r's periodic load
       failed and the key now in the store. An unknown-`kid` request
       admitted in the gap takes round r + 1, does not take r's
       answer, and its own read brings the key in, so the token
       verifies; the store was read once for each round;
     - a waiter on round r, held unpolled by a test hook while rounds r
       and r + 1 are both answered, takes r + 1's answer at once;
     - a hung load is cut by janiform's own timeout, at or before the
       claim holder's deadline: the load future is dropped (the drop
       guard), the answer is "timed out", the stamp stays spent and the
       snapshot unchanged, and the next spaced ask loads again;
     - a cancelled waiter frees nothing others need: drop the claim
       holder, then the others still get the answer, and the store was
       read once;
     - a request that finds the refresh due but not spaced, with no
       fetch asked for, does not wait;
     - a leftover wake reads no stale deadline: stop an idle owner so a
       permit is left, start again, and pause the start between its
       compare-and-swap and its deadline write; the restarted owner,
       woken by the permit, finds the round held and the deadline not
       yet tagged with it, waits, and on the ask cuts its load at the
       new deadline, not the old one.

  Mutants to record in the model tests' module docs: the stamp moved
  after the load; `notify_waiters` in place of `notify_one` for the ask
  (the waiters' test times out); the round check removed, a waiter
  taking any answer it sees (the clear/publish-gap test answers 401);
  the round compared with `==` in place of `>=` (a waiter whose
  answer was replaced by a later round's waits to its deadline: the
  unpolled-waiter test); the claim cleared after the answer is sent (the gap
  test answers 401: the request joins round r and takes its answer); a claim loser not waiting; the waiter's timer
  removed (the paused-requester test: answered at the owner's cut,
  after its own deadline); the load's timer removed; a timed-out
  load answered as "taken"; the
  owner's load left running after stop (a detached task, as a dropped
  `JoinHandle` detaches); the aborts removed from `Drop`; `OwnKeys`
  aged from the load's end (janiform#304); the guard in `take` removed; the deadline's
  round tag not checked (the leftover-wake test: the load is cut at the
  stale deadline).
- **Decided.** Two entries were open here (review 2835, for the
  first); A was chosen for both, 2026-11-12, one question each:
  - Waiting. A: every request that needs fresh keys waits for the
    owner's answer, up to a time limit, as the agreed wording says;
    not B, which waited for nothing and served the old keys if still
    good, or refused, as the earlier draft did. Built as above: one
    claim, one fetch, every waiter on the `watch`, each bounded by its
    deadline.
  - The fetch deadline. A: janiform times each read itself, so a stuck
    read cannot run past the time limit; not B, which would have
    trusted the store's own bound and written that into the
    requirement. Built as above: a `timeout_at` on each load, at the
    claim holder's deadline.
- **Open.** One per line:
  - Whether a request's wait should be bounded more tightly than the key set's limit (5 minutes at the defaults), as drafted. A request whose snapshot is still good waits too (option A). So on a hung store every request from half the limit on is held, and for `PublishedKeys` the holds run back to back, since spacing there is under the limit; the earlier draft served those requests at once until the limit. As drafted, a request's wait and the load's cut-off are one number, so a shorter wait would also cut slow but healthy loads. Split them (the load cut at the limit, each request's wait shorter) and A still holds: every request that needs fresh keys waits, for less.
  - Whether `start_key_owners` should refuse a runtime without its timer (`enable_time`), now that every wait and load is timed; without it a timer panics where it is made. This ADR found no public tokio check for the timer, so the start would have to probe.
  - Whether janiform caps Retired keys in a ring and refuses a ring over the cap, or the ring's size stays a host precondition, as drafted.
  - Whether `start_key_owners` should wait for the first load, within a bound, so a started instance is ready, or start only warm-up, as drafted.
  - Whether a forgotten `start_key_owners` should be caught: `compose` or `resource_server` refusing without running owners (a new error variant, a Break), or only the `warn` and the status.
  - Whether to start the owners implicitly instead, from the first request that needs one (no host call, but janiform then spawns without the host asking).
  - Whether a stopped handle may be started again, or a start is once per handle.
  - Whether an owner that panicked in its own loop should restart, and how often without a timer; the draft does not restart it.
  - Whether D5's clause "there is no background task (ADR-0008 rejected one in a library)" in ADR-0014 is amended to say the owners are started by the host and never rotate.
  - Whether `KeySet` (`src/jwks.rs`, the provider's key set) moves to an owner too, now or with D28's external deadline. Note (janiform#292): that deadline is built, without an owner. Each fetch runs in a task of its own (ADR-0008), which settles the cancelled request's cost: the fetch goes on. It doesn't settle what an owner would give beside that: a stop the host controls, a status to read, and the host's agreement to janiform spawning.
  - Whether the status should carry the last error value, not only its kind.

## Alternatives considered
- **Stamp after the load, in the request.** A cancelled request would
  leave no stamp, so repeated cancellations would allow unlimited
  loads (ADR-0008, Alternatives). AGENTS.md section 7 rules it out. A
  drop guard that undoes the stamp when the load did not finish is the
  same thing.
- **A spawned task per refresh, holding an owned guard** (the issue's
  fix: `try_lock_owned`). The request takes an `OwnedMutexGuard`,
  spawns a task that stamps, loads and takes, and awaits its
  `JoinHandle`; a dropped request detaches the task, so the load
  completes. It is the smallest change and needs no start or stop. It
  loses on what was asked for: janiform spawns from the
  request path, which the host never agreed to (ADR-0008's objection to
  a background task); nothing can stop a hung load, which keeps the
  guard and blocks refreshes until it returns; and a panic lands in a
  `JoinHandle` that nobody awaits once the request is gone, so it goes
  unobserved. There is no status to read.
- **An owner task per key set** (chosen). One place holds the stamps
  and runs the load, so cancellation reaches only waiters; stop reaches
  the fetch; panics are caught where they happen and reported; the
  host starts and stops it. It costs a lifecycle API and a step a host
  can forget.
- **An owner on a timer.** It would refresh with no request at all,
  ending the cold-start 500 and the asks. `time` is declared since #71,
  but a timer in a library is what ADR-0008 and D5 declined (#71's
  refresher runs only in a driver the host spawns). It can be added to
  this shape later.
- **The host spawns janiform's owner future.** `start` would return a
  future for the host to run, and janiform would need no `rt`. Stop
  would then be the host's abort, and a panic its `JoinHandle`'s, so
  janiform could not report either. `rt` was accepted for
  supervision.
- **Drain the fetch on stop.** A drain is bounded only by the store, so
  a hung store would hang stop. The result would serve a process that
  is stopping.
- **One waiter per key set, with no deadline** (the earlier draft).
  The claim holder alone waited; a request that found the claim held
  served the snapshot as it was, or was refused, as today when
  `try_lock` fails. It kept exposure to a hung store at one request
  per key set with no timer. Declined: it did not meet the wording
  accepted, that every request that needs a refresh waits,
  up to a deadline, and one indefinite waiter is not a bounded wait.
- **Trust the store's own bound for the fetch deadline.** No timer in
  janiform; the requirement would rest on `SigningKeyStore::load`'s
  documented "should fail rather than hang". Declined:
  a stuck read could then hold the owner, and every
  refresh, past the time limit. That doc changes with the code, since
  janiform now sets a timeout on `load`.
- **`Notify::notify_waiters` for the answer.** It wakes only waiters
  already registered, so it needs a generation counter and
  `Notified::enable` to avoid a lost wake-up; the `watch` has both.
- **An `mpsc` of asks.** A queue a flood can fill, and FIFO for
  admission rather than fair across kinds. Coalescing needs no
  queue.
- **`spawn_blocking` for the parse.** Not heavy, and not abortable once
  started.

## Consequences
- A cancelled request no longer spends an interval for nothing. The
  load it asked for completes and is taken, so the attack in #50 no
  longer ages a snapshot on a healthy store.
- Exposure to a hung store is wider than today, and bounded: every
  request that needs fresh keys waits, for up to the key set's limit (5
  minutes at the defaults), and forged unknown-`kid` tokens can add
  waiters while a fetch is asked for or in flight. They cost a receiver
  and a timer each, not a store read; the host's own connection and
  request limits bound how many it holds. The owner sits in a hung load
  only until its timer fires. On a healthy store, requests that arrive
  during a refresh now wait for it, for as long as the load takes,
  where today they are answered at once, except with no copy or snapshot
  young enough to use, where they wait up to 5 seconds (janiform#307,
  janiform#309); and a request during warm-up
  waits for the first load instead of being refused.
- The module docs that state the old choice change with the code:
  `src/published_keys.rs` and `src/own_keys.rs` (that no request waits
  behind another's load while the set it has may still be used), `SigningKeyStore::load` in
  `src/keys.rs`, and the own validator's entry in
  `docs/authorization-server.md`.
- A host with an authorization server calls `start_key_owners` and
  keeps the handle. Tests that build one, in `tests/` and in
  `src/issuer/`, start the owners in their harness.
- The owners keep their key set alive until stopped, even after the
  `Janiform` handle is dropped, or until the runtime shuts down.
- Janiform spawns tasks for the first time, on the host's runtime, at
  the host's call. ADR-0008's rejection of a timer and D5's lazy
  rotation stand; D5's wording is open above.
- Janiform declares tokio `sync` and `rt`. Neither adds a crate or
  compiled code to a host build today.
- Security-sensitive (AGENTS.md section 6, signing key refresh): the
  PR that builds this says so, and names the stamp before the load,
  the generation guard and D28's fail-closed deadline as the
  invariants it keeps.
