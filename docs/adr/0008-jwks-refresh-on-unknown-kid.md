# ADR-0008: Refetch the signing keys when an ID token names an unknown key id

## Status
Accepted. Amends ADR-0005, "Signing keys are fetched once", and its
consequence that key rotation requires a restart.

Amended for D28 (janiform#292): at a resource server for an external
provider's tokens, the key set also has an age limit ("The age limit at a
resource server", below). At sign-in too, a fetch now runs to its end when
the request that started it is dropped.

## Context
ADR-0005 accepted a limit: discovery fetched the provider's key set (JWKS)
once, when `routes()` built the router, and the keys were never refreshed.
Providers rotate their signing keys. After a rotation, every callback whose
ID token was signed with the new key failed with `id_token_invalid` until
the process restarted.

The callback can learn that its keys are stale: the ID token's JOSE header
names a key id (`kid`) the cached set does not hold. Everything in that
header, and in the claims before the signature is checked, comes from
whoever sent the token. A refresh triggered by it has to stay cheap for
janiform and the provider whatever an attacker sends, and it must never
loosen what a token has to pass.

## Decision
- **The key set is kept and replaceable.** Discovery keeps the provider's
  `jwks_uri` and its key set. The set sits behind an `ArcSwap`, and each
  callback builds its ID token verifier from the current set, with the same
  client id, issuer and asymmetric algorithm list (`ASYMMETRIC_ALGS`) as
  before. A refetch goes to the stored `jwks_uri` only. Discovery is never
  run again.
- **Only an unknown header `kid` triggers a refetch.** When verification
  fails, janiform reads the `kid` from the token's header. A refetch is
  considered only when that `kid` is present and no key in the cached set
  has it. The error variant does not decide: openidconnect reports "no
  matching key" both for an unknown `kid` and for a known `kid` whose key
  has the wrong type or algorithm, and fetching again cannot fix the
  second. A token with no `kid` is not refetched for. Issuer, audience,
  nonce, expiry and signature failures are never retried.
- **The unverified claims are checked before any fetch.** Before fetching,
  janiform checks the token's algorithm against `ASYMMETRIC_ALGS` and its
  unverified issuer, audience, expiry (on the host clock) and nonce, with
  signature checking disabled. A token that cannot pass is refused with no
  fetch. This check is reject-only. It decides only whether a fetch is
  worth making, its result is never used as claims, and full verification
  runs after it as before.
- **A refetch replaces the set.** A key that verified before keeps
  verifying exactly while the provider still publishes it, and not after.
- **At most one fetch per interval, on the host clock.** A refetch waits at
  least `ProviderConfig::jwks_refetch_interval` since the last attempt,
  default 60 s (`DEFAULT_JWKS_REFETCH_INTERVAL`), set with
  `ProviderConfig::with_jwks_refetch_interval`. The interval is measured
  on the host `Clock` (ADR-0004). A failed fetch stamps the interval too.
  A clock that steps back past the last attempt counts as elapsed, and the
  attempt it allows stamps the new time, so the step back counts once.
  Discovery's own fetch does not stamp the interval, so the first unknown
  `kid` after start may fetch at once.
- **One fetch at a time, stamped before it is awaited.** A
  `tokio::sync::Mutex` is held across the decision and the fetch. A second
  callback waits, then looks at the set again: if the first fetch brought
  its `kid` in, it verifies against that set without fetching. The attempt
  is stamped under the lock before the HTTP request starts, so the interval
  counts from there.
- **A fetch outlives the request that started it.** It runs in a
  `tokio::spawn`ed task that owns the lock, and the request awaits the task.
  A request dropped mid-fetch leaves the fetch running: the new set comes in,
  or the attempt fails, as if the request had waited. Otherwise a client that
  disconnects mid-fetch once an interval would spend every attempt and keep
  a new set out. The task ends by `request_timeout`, one runs at a time, and
  it is not a background task: a request starts it, and it does not loop or
  sleep. It logs in the request's span and to its subscriber. One that panics
  is a fetch that failed: it leaves the set and its age as they were, and
  logs a `tracing` warning of its own if its request is still there.
- **The fetch uses the provider client.** It uses the same `reqwest`
  client as discovery and the token exchange: redirects are not followed,
  and `connect_timeout` and `request_timeout` apply (ADR-0005).
- **One retry, and the same refusal.** After a refetch, the token is
  verified once more. If it still fails, the callback is refused as before,
  with 400 and `id_token_invalid`. No reason tag is added.
- **A refetch is logged, not audited.** Each fetch attempt that does not panic
  emits one `tracing` event: "signing key set refetched" at `info`, or
  "signing key set could not be fetched" at `warn` when the fetch failed,
  with `outcome` (`replaced` or `failed`),
  `keys_before` and `keys_after`. It never carries a key id: the `kid` that
  triggered it is attacker-controlled. A failed fetch adds `error`: the HTTP
  status, that the answer was not JSON or did not parse and where, or why the
  request failed. It never quotes the answer. Two things the provider's side
  chose can appear, and an operator needs both to see what is wrong:
  - The key set's address, from the provider's discovery document, when the
    request got no answer. It is there whole, with its query string.
  - The names in its TLS certificate, when that is from a CA the host trusts
    but is made out to other names. Only a holder of such a certificate can
    put them there.

  A refetch is not an audit point: the audit points stay login, callback,
  logout and check.

### The age limit at a resource server
D28 (`docs/authorization-server.md`, "Signing keys and rotation") bounds how
long a withdrawn key is accepted. It applies to bearer tokens (ADR-0010).

- **The age** counts on `Clock::monotonic` from before the last fetch that
  succeeded, discovery's included. The set and its age are swapped together.
  A failed fetch changes neither. Any successful fetch renews the age, one
  for an unknown `kid` included, since it replaces the whole set.
- **From the refresh age** (`ProviderConfig::jwks_refresh_age`, 5 minutes) a
  request fetches the set before it verifies, whatever its token's `kid`.
- **At the deadline** (`ProviderConfig::jwks_deadline`, 15 minutes) and past
  it, every token is refused with the tag `stale_keys` until a fetch
  succeeds. It is checked again after a fetch for an unknown `kid`, whether
  that succeeded or not. `Janiform::new` refuses a refresh age that is not
  shorter.
- **Separate stamps.** After an attempt to refresh, the next waits for
  `jwks_refetch_interval` on the host clock, on a stamp apart from the
  unknown-`kid` one: neither kind spends the other's interval. Any fetch
  that succeeds clears the refresh's stamp, so that the new set's age alone
  says when the next refresh is due. For the refresh the interval is
  lowered, if longer, to half the time between the refresh age and the
  deadline, so that it can't hold the next attempt back until the set is
  past its deadline. It is never below 1 s, whatever the settings, as the
  refresh of `/jwks` is not. With the two ages less than 2 s apart, that
  floor is more than half the time between them, so a refresh that fails may
  not be tried again before the deadline.
- **No waiting for a known key within the deadline.** One fetch of either
  kind runs at a time. A request that finds one running uses the set as it is,
  so a provider that hangs holds only the request that fetches, for at most
  `request_timeout`. A request with an unknown `kid` still waits for the lock,
  as above, so that every request with a new key is accepted once the first
  has fetched it.
- **Past the deadline a request waits** for a fetch that is running, and is
  judged by the set as that fetch left it. No token can be accepted before that
  fetch ends, and refusing at once would answer 401 to all but the first of a
  burst of valid requests after an idle spell. None of them fetches after it,
  whether it succeeded, failed or panicked, and even if it took longer than the
  interval or than the refresh age: they would do so in turn, each waiting for
  the ones before. A request that waited for a lock whose holder did not fetch
  decides for itself. A request starts at most one fetch of each kind, and may
  also wait for ones that others started.
- **The provider's `max-age` is not read.** D28 lets it cause an earlier
  refresh, never a later one.

## Alternatives considered
- **Refetch on the `NoMatchingKey` error.** It would also fire for a known
  `kid` with the wrong key type or algorithm, which a refetch cannot fix,
  so anyone could make janiform fetch by sending such a token.
- **Refetch on an unknown `kid` alone.** Every token with an unknown `kid`
  would spend a fetch and the interval, delaying a real rotation behind
  it. With the unverified-claims check, only a token that could pass for
  this client and the pending login it completes can spend them.
- **Merge fetched keys into the cached set.** A key the provider withdrew,
  for example after a compromise, would keep verifying until restart.
- **Refresh on a timer, or by `Cache-Control`.** It needs a background
  task, which a library inside the host should not start, and it still
  leaves a window after a rotation. It may be added beside this.
  (D28's age limit, above, is beside this and needs no background task: the
  age is checked at each request.)
- **Re-run discovery.** Discovery could move the `jwks_uri` or the issuer
  under a running app. Only the key set is refreshed.
- **Stamp the interval after the fetch.** A provider that answers slowly
  would be asked again later than an interval after the last attempt, and a
  fetch that panicked would leave no attempt recorded.
- **Run the fetch in the request that started it,** as this ADR first did. A
  dropped request then stops its fetch and has still spent the interval.
  Taking the stamp back instead would let repeated cancellations fetch
  without limit.
- **Share one fetch among the requests that wait for it.** It runs only while
  one of them is there, so dropping them all still stops it.
- **An owner task** (ADR-0018) for this set. That ADR weighs a task per load
  for janiform's own ring and declines it: nothing would stop a hung store's
  load. Here `request_timeout` does.
- **A new reason tag for a refused refresh.** Hosts match on the tags
  (AGENTS.md invariant 12). A token that fails after a refresh is an
  invalid ID token like any other.
- **A `std::sync::RwLock` instead of `ArcSwap`.** `arc-swap` is already a
  dependency (`MemoryPolicyStore`), and readers never wait for a writer.

## Consequences
- A key rotation at the provider no longer needs a restart, provided the
  provider publishes the new key before it signs with it.
- A callback signed with a key published after the last fetch, inside the
  interval, is refused once the interval's fetch has been used. A host
  whose provider rotates more often than that can lower the interval.
- An unknown `kid` with good unverified claims can make janiform fetch
  once per interval.
- A token with no `kid` never triggers a refetch of its own. At sign-in, a
  provider that publishes one key and omits `kid` still needs a restart after
  it rotates, as before this change. A resource server picks its new key up
  at the refresh age. Dex always sets `kid`.
- The callback may wait for one key set fetch, bounded by the provider
  timeouts, and a second callback may wait behind it.
- Janiform depends on `tokio` directly, for this with the `sync` and `rt`
  features. `tokio` already reached hosts through `reqwest`. It also depends
  on `serde_json` directly, to read the `kid` from the header, which
  openidconnect does not expose. Neither adds a crate to `Cargo.lock`.
- At a resource server, a key the provider withdraws is accepted until a set
  without it comes in, and never past the deadline. The first request at the
  refresh age fetches that set; requests that arrive while it does still
  accept the key.
- While requests arrive and the provider fails, a resource server tries again
  once an interval from the refresh age. A server that was idle from the refresh age to the
  deadline has made no attempt in that time: one failed fetch at its next
  request then refuses every token. So does an attempt that fails just before
  the deadline, once the deadline passes. Either way the next attempt is up to
  an interval after the last one started, even if the provider is back sooner.
  The interval is kept so that a burst is not a row of retries.
- Tests of the age limit: `tests/bearer_key_age.rs`,
  `a_withdrawn_key_stops_verifying_in_bounded_time` in
  `tests/bearer_keys.rs`, and the model in `tests/bearer_keys_model.rs`.
- Tests: the controlled provider rotates its keys and counts key set
  requests. `tests/oidc_jwks_refresh.rs` pins each decision above, and its
  module doc lists the mutants that were checked against them.
