# ADR-0008: Refetch the signing keys when an ID token names an unknown key id

## Status
Accepted. Amends ADR-0005, "Signing keys are fetched once", and its
consequence that key rotation requires a restart.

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
  is stamped under the lock before the HTTP request is awaited, so a
  callback dropped mid-fetch has still used up the interval.
- **The fetch uses the provider client.** It uses the same `reqwest`
  client as discovery and the token exchange: redirects are not followed,
  and `connect_timeout` and `request_timeout` apply (ADR-0005).
- **One retry, and the same refusal.** After a refetch, the token is
  verified once more. If it still fails, the callback is refused as before,
  with 400 and `id_token_invalid`. No reason tag is added.
- **A refetch is logged, not audited.** Each fetch attempt emits one
  `tracing` info event, "signing key set refetched", with `outcome`
  (`replaced` or `failed`), `keys_before` and `keys_after`. It never carries
  a key id: the `kid` that triggered it is attacker-controlled. A failed
  fetch's error goes to `debug`. A refetch is not an audit point: the audit
  points stay login, callback, logout and check.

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
  (D28, decided in the #25 design, adds a bounded age beside this: no
  background task, but a reload once the cached set is older than a set
  age, checked at each request on a monotonic reading, and a hard
  deadline past which a failed reload fails closed. Built in #25's
  increments; until then this ADR describes the code.)
- **Re-run discovery.** Discovery could move the `jwks_uri` or the issuer
  under a running app. Only the key set is refreshed.
- **Stamp the interval after the fetch.** A callback cancelled while its
  fetch was in flight would release the lock with no attempt recorded, and
  repeated cancellations would allow unlimited fetches.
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
- A token with no `kid` never triggers a refetch. A provider that
  publishes one key and omits `kid` still needs a restart after it
  rotates, as before this change. Dex always sets `kid`.
- The callback may wait for one key set fetch, bounded by the provider
  timeouts, and a second callback may wait behind it.
- Janiform depends on `tokio` directly, with the `sync` feature only.
  `tokio` already reached hosts through `reqwest`. It also depends on
  `serde_json` directly, to read the `kid` from the header, which
  openidconnect does not expose. Neither adds a crate to `Cargo.lock`.
- Tests: the controlled provider rotates its keys and counts key set
  requests. `tests/oidc_jwks_refresh.rs` pins each decision above, and its
  module doc lists the mutants that were checked against them.
