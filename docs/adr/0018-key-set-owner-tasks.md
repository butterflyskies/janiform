# ADR-0018: An owner task refreshes each key set, so a cancelled request cannot spend its interval

## Status
Proposed (janiform#50, part of #25). Not built. The shape was agreed on
#50 (Tal's comment 15228, at the maintainer's yes), with Ari's
corrections taken whole (Lacuna message 1566541963698639030). The
maintainer accepted the `rt` feature (Lacuna message
1566540469415190701): "i'm okay with `rt` being added to scope for what
it buys us". The rest of that message asks for the design implications,
which this ADR sets out; the entries marked **Open, for the
maintainer** are not decided. When built, it changes who runs the
refreshes ADR-0014 describes for `/jwks` (janiform#45) and for the own
validator (D28), and it bears on ADR-0014's D5 clause "there is no
background task" (see Open). AGENTS.md section 5.5 is amended with it;
`Cargo.toml` changes with the code.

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
  `load_now`, which awaits `self.store.load()`. `Bearer::verify`
  (`src/bearer.rs`) calls both.

Each stamps before it awaits the load, as ADR-0008 does, so that
repeated cancellations cannot buy unlimited loads (ADR-0008,
Alternatives; AGENTS.md section 7). But the load runs inside the
request's future. When that future is dropped (an h2 reset, a timeout
layer, a client that goes away), the load is dropped with it, nothing
is taken, and the interval is spent. Lain found it in review 2786; the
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
  `KeySet` (`src/jwks.rs`) uses. Neither key set here has a deadline
  today. `time` is declared since #71, for the revocation list's
  refresher, but neither key set uses it.
- **No request waits behind another's load, on purpose.** A request
  that finds `try_lock` held serves the snapshot as it is, or is
  refused (`src/own_keys.rs`, module doc and `refresh`; ADR-0014,
  "Janiform's own validator reads the ring in process"). Waiting would
  let a hung store hold open every request whose token names a key the
  copy lacks, "which any sender can arrange" (`OwnKeys::refresh` doc).
  Today exactly one request is exposed to a hung load: the one running
  it. Tests pin this (`requests_during_a_refresh_neither_read_the_store_nor_wait`,
  mutant K14; `tests/own_keys_hung_store.rs`).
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
  ask (`tokio::sync::Notify`), the claim (an `AtomicBool`, below), the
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
- **Asking is coalesced by one claim, and at most one request waits.**
  A request asks only where it would refresh today: `/jwks` with the
  snapshot missing or a refresh period old; `fresh` with the copy half
  its deadline old or more; `refresh` for an unknown `kid` the copy
  lacks. First it reads the owner's stamp for that kind of refresh (two
  for `OwnKeys`) and applies today's spacing rule to it. If the attempt
  would not be spaced, it does not ask, as today it does not load; the
  owner checks again, and its check decides. Otherwise it tries the
  claim with a compare-and-swap. The one request that wins it reads
  the baseline of the answer channel (`borrow_and_update`), then asks with
  `Notify::notify_one()`, then waits for the next answer. Its claim is
  a guard that releases on drop, so a cancelled waiter frees it. A
  request that finds the claim held does not ask and does not wait: it
  serves the snapshot as it is, or is refused, as today when
  `try_lock` fails. An unknown-`kid` ask sets a flag beside the claim,
  so the owner spends the right stamp; the `kid` itself never reaches
  the owner.

  So there is no queue a flood can grow: one claim, one stored permit,
  one owner fetch in flight per key set (`resource_server`'s own load
  is the one other, below). No `mpsc` is used (Ari: coalescing
  removes the queue, and a bounded `mpsc` is FIFO for admission, not
  fair across kinds of message). `notify_one` keeps one permit when the
  owner is not parked in `notified()`, so an ask made while it is busy
  is still seen; `notify_waiters` keeps none, and the waiter would wait
  for an ask that no other request makes, since only the claim holder
  asks. The baseline is read before the ask, so an answer that comes
  between the two is not missed.

  This departs from the agreed wording, which had every request that
  needs a refresh await a reply. Duplicate asks are coalesced as agreed
  (they start no fetch), but they do not wait. With no deadline on the
  load (below), coalesced waiters on a hung store would all be held,
  and forged unknown-`kid` tokens could make any number of them.
- **Answers are a `watch` of outcome and status** (Ari). The owner
  sends one value per wake. It holds a count of answers, whether a
  fetch is in flight, the last answer, and the owner's state. The
  answer is one of: the ring was taken (with its generation); the ring
  had the snapshot's generation (age refreshed or kept, as each `take`
  does today); the ring was older than the snapshot and ignored; the
  load failed; the load panicked; no fetch, because none was due or
  spaced. The generation alone cannot carry this: an unchanged reread
  and a failed load both leave it as it was, and the waiter must tell
  them apart. The waiter takes the first answer counted after its
  baseline. Then `/jwks` serves the snapshot, and `fresh` and `refresh`
  look at the copy, exactly as after today's load. If the answer
  channel closes (the owner stopped or panicked), `changed()` returns
  an error at once, and the waiter answers from the snapshot as it is.
  No request can wait on an owner that is not running.
- **The interval is the owner's, stamped before the fetch.** On a wake,
  the owner rereads the snapshot's age, checks spacing with today's
  rules (the monotonic reading for `PublishedKeys`; the host clock for
  `OwnKeys`, a step back counting as elapsed), stamps, then loads. The
  stamp is what requests read before they ask. Stamping before
  the load stays (ADR-0008; AGENTS.md section 7). The stamp is now safe
  against cancellation, because only stop cancels the owner. Each
  snapshot's age keeps today's origin: for `PublishedKeys`, the reading
  taken before the load; for `OwnKeys`, the reading `take` makes once
  the load has returned (`loaded_at` in `OwnKeys::take`). Moving
  `OwnKeys` to the earlier reading would change slow-load behaviour:
  with a 60-second deadline and a load that takes 70 seconds, today's
  copy arrives with age 0, and a copy aged from before the load would
  arrive expired and refuse valid own tokens (Ari, review 2835). The two `OwnKeys` stamps stay separate, so forged unknown-`kid` tokens
  cannot hold back the periodic reload.
- **The older-generation guard stays in `take`.** The owner hands every
  ring it loads to the same `take` the signer and the rotation call:
  `PublishedKeys::take` ignores an older generation and keeps the
  later reading for the same one, and `OwnKeys::take` ignores an older
  one and refreshes the age for the same one. The check stays in the
  `rcu` on the snapshot, not in the owner's memory of what it last
  took, because the owner is not the only writer. `take` gains a
  three-way result (taken, same, older) for the answer; its rules do
  not change. A store that returns an older ring than the signer
  already published (a lagging replica) gives the answer "older", and
  the snapshot stays.
- **Fetch deadlines.** The owner puts no deadline on the load. The
  bound is the store's, as `SigningKeyStore::load` documents; the
  provider timeouts do not apply, since no HTTP is made. What changes
  for a hung load: the owner is stuck in it, so no refresh runs, as
  today; one request waits for it, as today, and a cancelled waiter is
  replaced by the next claim, one at a time; and stop can now end it.
  A deadline would be a timeout on each load. It adds no feature and
  no host requirement: `time` is declared, and #71's refresher already
  needs the host runtime's time driver (see Open).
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
  `Bearer::verify`). Each is after its stamp, so each spends an
  interval and loads nothing. After this change:
  - the claim holder's `changed().await` drops only its receiver and
    its claim; the owner's fetch goes on and its result is taken;
  - the owner's `notified().await` and its await of the load are
    cancelled only by stop, below;
  - `load_now` from `Janiform::resource_server` stays a direct load
    with no stamp, so a cancelled `resource_server` spends nothing, as
    today. It is the one load outside an owner: it runs at the host's
    call, not a request's, and may run beside an owner's load, as it
    may run beside a request's today. Its ring goes through the same
    `take`.

  `KeySet::refresh` (`src/jwks.rs`) keeps ADR-0008's shape: a dropped
  callback still spends its interval there, which ADR-0008 accepts
  (see Open). The signer's and the rotation's awaits are unchanged: a
  cancelled signing after a committed `replace` leaves that ring
  untaken until the next refresh, and spends no interval.
- **Starting.** The host starts the owners once per handle, after
  `with_authorization_server`:
  `Janiform::start_key_owners(&self) -> Result<KeyOwners, KeyOwnersError>`.
  It spawns both owners on the current Tokio runtime
  (`tokio::runtime::Handle::try_current()`), installs a fresh answer
  channel in each shared part (before the first start, the shared
  receiver's channel has no sender, so a waiter is answered at once),
  and asks each owner once. That starts warm-up; `start_key_owners`
  does not wait for it, and returns while the first load may still be
  running. Until it completes, the request that wins the claim waits
  for it, and a request that loses the claim finds no snapshot and is
  refused (500 on `/jwks`, 401 for an own token), as on a cold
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
  only the loop, with no `select!` and no `macros` feature. Ari's
  correction was that a `biased;` receive loop cannot interrupt a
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
  - a request waiting: the `watch::Sender` is dropped with the owner,
    so the waiter's `changed()` errors and it answers from the
    snapshot;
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
  variant is a Break. The maintainer's call is needed on how the start
  is made hard to forget (see Open), and her acceptance of this ADR is
  needed in any case: it changes refresh behaviour under D28.
- **`rt` alone suffices for this shape.** `rt` gives `Handle::try_current`,
  `Handle::spawn`, `JoinHandle::abort` and `JoinHandle::is_finished`.
  `sync` already gives `Notify` and `watch`. Stop by abort needs no
  `select!`, so no `macros`. No deadline, so nothing here uses `time`,
  which is declared for #71's refresher; a deadline on the load would
  use it.
- **Tests first.** These are tier 1 (ADR-0003: token validation, expiry,
  concurrency). Tests 1 to 3 run against today's API and fail on
  `main`; 4 and 6 need the new API, so they are written against its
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
  4. Stop at each state (idle, load in flight on a hung store, a
     request waiting), each bounded by a timeout: stop returns, the
     waiter is answered from the snapshot, other requests are answered
     at once, and the last good snapshot is still served. Then the same
     states again, with the `KeyOwners` dropped instead of stopped, and
     with the `stop` future dropped before it completes: within a
     timeout, the store's load future is destroyed (a drop guard in the
     test store), the owner task has ended (`is_finished` through a
     test hook), and the answer channel is closed (`changed()` errors).
     These catch a `Drop` that only drops the `JoinHandle`s, which
     detaches a hung owner instead of ending it.
  5. Kept green throughout: `requests_during_a_refresh_neither_read_the_store_nor_wait`,
     `tests/own_keys_hung_store.rs`, the generation tests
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

  Mutants to record in the model tests' module docs: the stamp moved
  after the load; `notify_waiters` in place of `notify_one` (the
  waiter's test times out); the baseline read after the ask; the claim
  not released on drop; every claim loser waiting; the owner's load
  left running after stop (a detached task, as a dropped `JoinHandle`
  detaches); the aborts removed from `Drop`; `OwnKeys` aged from
  before the load; the guard in `take` removed.
- **Open, for the maintainer.** One per line:
  - The waiting requirement is not met by this draft. One indefinite waiter per key set is not bounded waiting. Whether every request that needs a refresh should wait, as the agreed wording says, with a deadline (a timeout on each load; `time` and the host's time driver are already needed by #71's refresher), or one waiter per key set with no deadline, as drafted, is the maintainer's choice (Ari, review 2835).
  - The fetch-deadline requirement in the maintainer's acceptance is not met either. `SigningKeyStore::load`'s documented no-timeout contract does not satisfy or waive it. Whether janiform puts a deadline on the load (a timeout on each load, no new feature), or the requirement is changed to rest on the store's own bound, is the maintainer's choice.
  - Whether janiform caps Retired keys in a ring and refuses a ring over the cap, or the ring's size stays a host precondition, as drafted.
  - Whether `start_key_owners` should wait for the first load, within a bound, so a started instance is ready, or start only warm-up, as drafted.
  - Whether a forgotten `start_key_owners` should be caught: `compose` or `resource_server` refusing without running owners (a new error variant, a Break), or only the `warn` and the status.
  - Whether to start the owners implicitly instead, from the first request that needs one (no host call, but janiform then spawns without the host asking).
  - Whether a stopped handle may be started again, or a start is once per handle.
  - Whether an owner that panicked in its own loop should restart, and how often without a timer; the draft does not restart it.
  - Whether D5's clause "there is no background task (ADR-0008 rejected one in a library)" in ADR-0014 is amended to say the owners are started by the host and never rotate.
  - Whether `KeySet` (`src/jwks.rs`, the provider's key set) moves to an owner too, now or with D28's external deadline; ADR-0008 accepts its cancelled-callback cost today.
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
  loses on what the maintainer asked for: janiform spawns from the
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
  janiform could not report either. The maintainer accepted `rt` for
  supervision.
- **Drain the fetch on stop.** A drain is bounded only by the store, so
  a hung store would hang stop. The result would serve a process that
  is stopping.
- **An `mpsc` of asks.** A queue a flood can fill, and FIFO for
  admission rather than fair across kinds (Ari). Coalescing needs no
  queue.
- **`spawn_blocking` for the parse.** Not heavy, and not abortable once
  started.

## Consequences
- A cancelled request no longer spends an interval for nothing. The
  load it asked for completes and is taken, so the attack in #50 no
  longer ages a snapshot on a healthy store.
- Exposure to a hung store is as today: one request waits per key set
  at a time, the rest are answered from the snapshot or refused. The
  owner sits in the hung load until it returns or the host stops it.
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
