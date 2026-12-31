# ADR-0014: Ed25519 signing keys, rotated through the key store with overlap

## Status
Proposed (#25). [ADR-0027](0027-signature-algorithms.md) replaces D4
(Ed25519 only) and keeps the rest: where this ADR says a key, its `alg` or
its published form is Ed25519's, an ML-DSA or RS256 key's is in ADR-0027.
Increment 1 built the Ed25519 keys from 32-byte seeds with RFC 7638 key ids,
the three-state ring, lazy rotation by compare-and-set before each signing
with the 30 s signing budget, and `rotate_signing_key(compromised)`
(`src/keys.rs`, `src/issuer.rs`); and
the own validator's copy of the ring (`src/own_keys.rs`): reloaded from
half its deadline and on an unknown `kid`, each on its own stamp of the
interval, refused past its hard deadline on the monotonic reading (D28),
its age counted from before the read that returned it (#304),
and moving only forward in generation. The own validator verifies
EdDSA with ed25519-dalek's `verify_strict` (D32, RFC 8725 section 3.4;
`src/bearer.rs`), refusing a small-order public key or `R`, finds the key
by the token's `kid`, which must be there, and requires an `alg` that key
accepts: `EdDSA`, or `Ed25519`, its name in RFC 9864 (#256), and for an
ML-DSA or RS256 key its algorithm's one name; an external
authorization server's Ed25519 tokens stay on openidconnect's plain
`verify`.
Increment 2 serves the published key set at `GET {issuer}/jwks`, from a
snapshot that reads the key store at most once per refresh period
(`jwks_refetch_interval`, at most half the publish lead and half the key
ring deadline, at least 1 s) and
serves the last good set while younger than both the key ring deadline
and the publish lead (janiform#45; `src/published_keys.rs`).

## Context
Issuing tokens (ADR-0013) means janiform holds private keys for the first
time outside its tests. Two facts in the repository shape the choice:

- `deny.toml` ignores two advisories, RUSTSEC-2023-0071 (the `rsa` crate)
  and RUSTSEC-2026-0387 (`crypto-bigint` 0.5 under `p256`/`p384`), and
  each ignore rests on janiform doing only public-key operations with
  those crates. AGENTS.md section 5.5 says a private-key operation outside
  the tests reopens every ignore that names that reason.
- openidconnect 4.0.1, already a dependency, provides
  `CoreEdDsaPrivateSigningKey`, which the test provider uses to sign
  (`tests/common/fake_idp.rs`), and `ed25519-dalek` is already in
  `Cargo.lock` through it. `ASYMMETRIC_ALGS` (`src/oidc.rs`) includes
  `EdDsa`, and `tests/bearer_keys.rs` covers Ed25519 keys.

Validators see keys through a published key set. ADR-0008 refetches it
only for an unknown header `kid`, at most once per interval, and a refetch
replaces the cached set. A key withdrawn from the set therefore stops
verifying at any validator that refetches, whether or not tokens signed by
it are still live.

## Decision
- **Algorithm.** **Decided (D4)** by the maintainer in the #30 design
  thread: janiform signs with EdDSA
  over Ed25519 only, through openidconnect's
  `CoreEdDsaPrivateSigningKey`. No new crate enters the tree: `sha2`
  (the key id thumbprint) and `ed25519-dalek` (`verify_strict`, D32),
  both already there through openidconnect, became direct dependencies
  at the locked versions. There is no RSA or ECDSA private-key
  operation, so neither advisory ignore is reopened. Increment
  1 runs `cargo deny check` to confirm that no advisory names the Ed25519
  crates at the locked versions; this ADR has not checked it.
- **Key material and generation.** The ring stores each private key as
  its 32-byte Ed25519 seed. openidconnect builds a
  `CoreEdDsaPrivateSigningKey` only from PEM (`from_ed25519_pem`), so key
  generation moves `ed25519_pem` from `tests/common/fake_idp.rs` into
  `src`: a seed from the OS random number generator through `rand` (RFC
  8725 section 3.5), behind the fixed 16-byte PKCS#8 DER prefix of
  an Ed25519 private key, base64 in a `PRIVATE KEY` PEM. The signer wraps
  the stored seed the same way when it signs. `rand` and `base64` are
  already dependencies.
- **Key ids** are the RFC 7638 thumbprint of the public key, so a `kid`
  names one key wherever it is seen.
- **The key ring.** The key store (ADR-0012) holds a ring with a
  generation number and keys in three states:
  - **Next**: published, not yet signing. At most one.
  - **Current**: published and signing. Exactly one.
  - **Retired**: published, no longer signing, for at least `retired_at`
    plus the access token lifetime; removed at the first write of the
    ring after that, not by the clock (see the compromise entry below).
- **The published key set** holds the public half of every Next, Current
  and Retired key, each with `kty` `OKP`, `crv` `Ed25519`, `x`, `use`
  `sig`, `alg` `EdDSA` and `kid` (RFC 8037). It never holds a private
  member. ADR-0010's `fits` accepts such a key for an EdDSA token.
- **Rotation is lazy and compare-and-set.** **Decided (D5):**
  there is no background task (ADR-0008 rejected one in a library).
  The signer keeps no copy of the ring: before each signing it reads the
  ring from the store with `load()`, one key store read per issued token
  (per `/token` request that issues) and none per bearer validation
  (design, D24). A failed read fails the request; there is no cached
  ring to fall back to. It then looks at the ring on the host clock:
  - when the ring has no key (a store never written, generation 0), it
    creates one and writes it as Current with `replace(0, ring)`; of
    instances racing on an empty store, one write wins and the others use
    its key, so exactly one first key exists. The first key has no
    publish lead, since no earlier key needs to overlap it;
  - when the Current key is older than the rotation period less the
    publish lead and there is no Next key, it creates one;
  - when the Current key is older than the rotation period and the Next
    key has been published for at least the publish lead, Next becomes
    Current, Current becomes Retired, and expired Retired keys are dropped.

  Each change is one `replace(expected_generation, ring)`. An instance
  whose write loses reloads and uses the ring that won, so two instances
  never sign with two Current keys of different rings.
- **The host can rotate now.** A new method rotates at once, through the
  same `replace`. With `compromised`, every key in the ring is dropped,
  whatever its state: a compromise of the store or the signer yields
  every seed in the ring (design page, threat model). The Current key is
  not retired, the Next key is not promoted, and a Retired key is not
  kept for its window. No key from the ring the rotation first read stays
  in it, whatever state a concurrent rotation has moved it to, and a new
  key from the OS random number generator becomes Current with no publish
  lead (review 2740). A signer already holding the old ring can still
  finish one signature within the signing budget (30 s, below). A
  key another instance made after that first read did not leak with the
  ring, and is kept.

  **Decided (janiform#291):** Retired keys are dropped too. A Retired key
  never signs again at janiform, but whoever holds its seed can sign with
  it, and a token forged with it verifies for as long as the key is
  published. The clock alone does not end that: both published sets
  (`KeyRing::published`, and the own validator's copy in
  `src/own_keys.rs`) hold every key in the ring with no time check, and
  an expired Retired key leaves the ring only when the ring is next
  written. The cost is that live tokens the Retired keys signed are
  refused as the Current key's are: at janiform's own validators once they
  load the rotated ring, at remote ones once they fetch a key set without
  the dropped keys. Their clients refresh or sign in again. Dropping expired Retired keys by the clock instead would
  have kept those tokens, and left the attacker one access token lifetime
  from the key's retirement.

  Tokens the dropped keys signed stop verifying at
  janiform's own validator once it loads the rotated ring; the call reloads the calling handle's
  validator itself (other instances: Consequences, D28). Because every signing starts from
  `load()`, every instance sharing the store, not only the one the host
  called, signs with the new key from its next issuance. A signer that
  cached the ring would keep signing with the old key, a compromised one
  included, until its own clock rule fired; clock-driven rotation would
  heal through the compare-and-set conflict, but nothing would make such
  a cache notice a manual rotation.
- **Janiform's own validator reads the ring in process.** Its key source
  is the key store, cached behind an `ArcSwap` like `KeySet`
  (`src/jwks.rs`). An unknown `kid` reloads the ring from the store under
  ADR-0008's rules: only after the reject-only precheck, at most once per
  interval on the host clock, one reload at a time, and the reload
  replaces the cache. Within the copy's deadline, a request that finds a
  reload of either kind running does not wait for it: it is refused if the
  copy lacks the key, so a store whose load hangs cannot hold such requests
  open. Past the deadline it waits for that reload, for at most 5 seconds:
  no token can be accepted against the stale copy, and refusing at once would
  refuse all but the first of a burst after an idle spell (janiform#307).
  No HTTP request is made. This cache is the
  validator's alone; the signer has none.
- **Retention follows from `load()`; a signing budget bounds staleness**
  (#30 design thread, Ari, Lain and Gwydion). The signer's `iat` is no
  later than the clock at `load()`, and `exp` counts from it. The key was Current at `load()`, so
  `load()` came before its retirement, and every token it signed expires
  by retirement plus the access token lifetime, however long the signer
  pauses: that window is the Retired state's. If more than a fixed
  budget (30 s) has passed by the time it signs, the signer discards the
  attempt and retries from a fresh `load()`, so it never signs from an
  over-budget snapshot. The budget is not needed for retention; it stops
  a signer using a key dropped for compromise within 30 s. It bounds the
  age of the ring, not of `iat`: that is the earlier of the clock at
  `load()` and the reading the record's `live_until` was counted from
  (D12a, #245), so after a slow issuance or a retry it can be older than 30 s, and older than the key that signs. No
  validator compares `iat` with either. The token is then shorter-lived,
  and one that has expired once it is signed is not answered (#234).
- **The publish lead does not guarantee preloading** (Janus). A
  validator refreshes on its own schedule (D28) or on an unknown `kid`
  (ADR-0008); an idle one meets the new key cold. For a key published
  with its lead, the unknown-`kid` reload succeeds, because the key has
  been in the store since before it signs, and is in every
  instance's `/jwks` by a lead after it was written (the gap between
  the two is in `docs/authorization-server.md`, "`/jwks` serves a
  snapshot"). A key that signs with no lead (the first key, a host
  rotation with no Next key, a compromise rotation) is a different case
  for a remote validator (Consequences).
- **Defaults** (**Decided (D6)**): rotation period 6 hours (Dex's default),
  publish lead 1 hour. The Retired window is the access token lifetime
  (above) and is not configurable below it.
- **Logging.** Rotation emits a `tracing` info event with the generation
  and key counts. It never carries a key id, so ADR-0008's rule needs no
  exception. Rotation is not an audit point.

## Alternatives considered
- **ES256 or RS256 through `p256` or `rsa`.** (RS256 was added later through
  `aws-lc-rs`, ADR-0027 D123, so the advisory ignore still holds.) Wider
  support among third-party JWT libraries, but each is a private-key operation
  with a crate whose advisory janiform ignores on the ground that it never
  does one.
- **ES256 or RS256 through `ring`** (in the tree through `rustls`). It is
  possible, as a new direct dependency. It can be added beside EdDSA if a
  host needs a third-party validator without EdDSA support.
- **Sign through the store** (a KMS or HSM signs; janiform never holds
  the private key). Better key custody, but key-management services differ
  in their Ed25519 support, and janiform would still need an in-process
  signer for its memory store. It can be added as a second key-store
  shape later.
- **A signer that caches the ring** and reloads only on a `replace`
  conflict. It saves one store read per issuance, but a manual rotation
  on another instance never causes a conflict, so the cache would sign
  with a retired or compromised key until its own clock rule fired.
- **Rotation on a timer.** It needs a background task. Lazy rotation
  needs only the issuance path and the host clock.
- **Withdraw a key when it stops signing.** A validator that refetches
  for the new key (ADR-0008 replaces the set) would then refuse live
  tokens signed by the old one.
- **A random `kid`.** Workable, but a thumbprint needs no extra state and
  cannot name two keys.

## Consequences
- Janiform's own validator accepts tokens across a rotation on every
  instance that shares the store, with two refusals. A new key with no
  publish lead (a compromise rotation, or a host rotation with no Next
  key) is missing from another instance's copy until it reloads. The
  first token signed by it reloads the copy; a valid token signed by it
  that arrives while that reload runs is refused with 401, because no
  request within the deadline waits behind another's reload
  (`src/own_keys.rs`). That
  refusal covers only the requests that arrive during the reload, and
  spends no interval; the same token verifies once the reload has
  finished, if the resulting copy is still within its deadline (a slow
  load can use the deadline up). And while an earlier unknown `kid` has spent the instance's
  unknown-`kid` interval, a token signed by a key its copy lacks is refused
  until a successful reload supplies the key: a periodic one, on an interval
  of its own, or an unknown-`kid` one once the interval has passed.
  Increment 1's model
  test drives random rotations (by the clock and by the host call, through
  either of two handles on one store), issuances and clock moves against
  a model of the three states, and checks that no issuance after a
  rotation uses the key it retired or dropped. It also has two handles
  issue first on an empty store and checks that one key results.
- Every issuance costs one key store read. Bearer validation costs none.
  `GET {issuer}/jwks` costs at most one per refresh period per instance
  (`jwks_refetch_interval`, at most half the publish lead and half the
  key ring deadline, at least 1 s), however often it is called
  (janiform#45).
- **A key that signs with no publish lead can be missing from another
  instance's `/jwks`** (janiform#45), as it can be missing from another
  instance's own validator (above). The first key, a host rotation with
  no Next key and a compromise rotation make a key that signs at once.
  The instance that wrote it publishes it at once; every other instance
  serves its snapshot until its next refresh, up to a refresh period
  later (or `{"keys": []}` before the first key), and a client may hold
  that answer for its `max-age`, below the same period. A remote
  validator whose ADR-0008 unknown-`kid` refetch reaches such an
  instance in that window refuses the new key's tokens until its own
  interval lets it refetch. Reading the store on an unknown `kid` would
  close the window, but the route is anonymous, so any caller could
  then spend the store's reads, which is what the snapshot prevents.
- The key store holds private seeds; the host protects them at rest
  (ADR-0012).
- A remote validator (another process using `resource_server`) learns a new
  key through ADR-0008's unknown-`kid` refetch, or its refresh once its set
  is 5 minutes old (D28), so one whose unknown-`kid` interval an attacker
  keeps spending may refuse new-key tokens for up to an interval after a
  rotation (ADR-0010, Consequences). The publish lead helps only a
  validator that happens to fetch during it.
- A compromised key keeps verifying at remote validators until they fetch
  a key set without it. A janiform one fetches once its set is 5 minutes old,
  and refuses every token at 15 minutes if it can't (D28; ADR-0008). The short access token lifetime bounds the harm only for tokens
  the compromised key signed before the rotation: whoever holds the key can
  sign new tokens with any `exp`. A refetch from an instance other than
  the one the host called may still get the compromised key: that
  instance's `/jwks` snapshot drops it at its next refresh, up to a
  refresh period later, or, while its refreshes fail, answers 500 once
  the snapshot is as old as the key ring deadline or the publish lead,
  whichever is shorter (janiform#45). Its answers are `Cache-Control:
  public`, so a shared HTTP cache, as well as the client, may also hold
  one with the compromised key for up to its `max-age`, below the
  refresh period.
- **The same holds for janiform's own validator on another instance.** The
  compromise call reloads the calling handle's validator at once. Every
  other instance drops the compromised key only when its cache reloads,
  and it reloads only on an unknown `kid`: in practice the first token
  signed with the new key that reaches it, subject to ADR-0008's interval.
  An instance that sees only tokens signed with the compromised key does
  not reload and keeps accepting them. **Decided (D28):**
  the in-process key source gets a bounded cache age, measured on a
  monotonic reading (not the host's wall clock, so stepping the clock
  back cannot extend it): a reload once the ring is older than the age,
  whatever the `kid`, and fail closed past the hard deadline. The age
  counts from before the read of the store began, not from when it
  answered: a read that hangs across a compromise rotation can return the
  old ring, and would otherwise have it trusted for a full deadline more
  (#304). It costs a
  periodic store read per instance. Accepting the window was the
  alternative. The full shape is on the design page (Signing keys and
  rotation).
- Third-party validators must support EdDSA for an Ed25519 key, and ML-DSA
  for the key a new ring now starts with (ADR-0027 D115). A host whose
  validators support neither selects RS256 (ADR-0027 D123).
- The `deny.toml` ignore reasons stay true, and their wording should say
  "RSA" and "ECDSA" private-key operations, which it already does.
