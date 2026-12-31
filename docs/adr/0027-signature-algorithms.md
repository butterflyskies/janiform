<!-- design-meta: status=proposed; last-updated=2026-12-28; phase=architecture -->
# ADR-0027: More than one signature algorithm, with ML-DSA by default

## Status

Proposed for #256,
part 2 of #239.
The maintainer has settled D115, `ML-DSA-65` by
default; the rest of D114–D126 are recommendations. D114 replaces
ADR-0014's D4 ("EdDSA over Ed25519 only"); the rest of ADR-0014, the rotation
states and timings included, stands.

**Built for janiform's own tokens:** the keys, their stored form, version 2
of the export, the host's setting and what it reports (D114, D116 to D118,
D120, D122; `src/keys.rs`, `src/export/format.rs`,
`AuthorizationServerConfig::with_signing_algorithm`,
`SigningKey::algorithm`, `KeyRing::current`), and a token's `alg` named
`Ed25519` (D121).
**Built for a separate resource server**
(#257): it accepts
another issuer's ML-DSA tokens (D118, D119; `src/remote_keys.rs`,
`verify_with` in `src/bearer.rs`). Its key set holds the keys openidconnect
reads, as it reads them, and the `AKP` keys janiform reads from the same
response, so an outside issuer's Ed25519 tokens stay on openidconnect's plain
`verify` (D32). Upstream ID tokens keep openidconnect's set and list. Such a
server fetches the set again for an unknown `kid` and once it has reached its
refresh age (ADR-0008; D28).
**Built as the default**
(#266): with the
setting unset, the first key of an empty ring is `ML-DSA-65` (D115, D116;
`new_key_algorithm` in `src/keys.rs`).
**Built as a further choice**
(#258): `RS256`
(D114, D123 to D126; `src/keys/rs256.rs`, `src/key_maker.rs`,
`src/export/format.rs`).

The maintainer has decided that post-quantum work starts now, that janiform
should take the strongest default it can, and that an administrator must be
able to configure it for parties that can't follow yet.

## Context

Janiform signs its access tokens with Ed25519 and nothing else. A large enough
quantum computer would break Ed25519, as it would RSA and ECDSA.
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) (May 2026) defines the
post-quantum signature ML-DSA for JWTs: a key type, `AKP`, and three
algorithms, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`.

A forged signature is only useful while the token would still be accepted, so
tokens signed today are not at risk from a later break. The reason to act now
is to make the change before `0.1.0`, while no released version has to migrate.
Key exchange is the part where recorded traffic is at risk;
#255 covers it.

Three facts in the code shape the design (`16ce6976`):

- **A stored key doesn't say what it is.** `StoredKey` (`src/keys.rs`) holds a
  32-byte seed, a time and a state. RFC 9964 keeps an ML-DSA private key as a
  32-byte seed too. `StoredKey` ignores fields it doesn't know, so if an
  algorithm field were simply added, an older instance would read an ML-DSA
  seed as an Ed25519 key, publish and sign with the wrong key, and drop the
  field when it next wrote the ring.
- **openidconnect 4.1.0 can't hold an `AKP` key.** Its key set drops any key it
  can't parse, so an outside validator built on it ignores ours safely. But
  janiform's own validator reads the ring through the same types.
- **One algorithm list serves two purposes.** `ASYMMETRIC_ALGS` (`src/oidc.rs`)
  covers the ID tokens of upstream providers and bearer tokens.

## Decision

- **D114. Algorithms.** Janiform can sign with `ML-DSA-65`, `ML-DSA-87`,
  Ed25519 or `RS256` (D123). `ML-DSA-44`
  is left out: a host that can take 3.6 KB can nearly always take 4.8 KB, and
  each choice is one more to test.
- **D115. The default for a new key ring is `ML-DSA-65`** (**Decided**), once
  #257's tests pass.
  The limit is the request header, which carries the token on every request.
  Syne's figures for one `Authorization` line, with a small set of claims:

  | Algorithm | Bytes | Left under an 8 KiB limit |
  |---|---|---|
  | Ed25519 | 493 | 7,699 |
  | ML-DSA-44 | 3,639 | 4,553 |
  | ML-DSA-65 | 4,824 | 3,368 |
  | ML-DSA-87 | 6,582 | 1,610 |

  8 KiB is nginx's default for one header field. Certificate binding
  (ADR-0026) adds 87 bytes. `ML-DSA-87` is there for hosts that want the
  largest margin and control every proxy on the path.
- **D116. One setting,** the issuer's signing algorithm. It decides what
  algorithm a **new key** gets, and nothing else. An existing key keeps its
  own. **With the setting unset,** an empty ring gets `ML-DSA-65`, and an
  existing ring keeps its Current key's algorithm (Janus). So
  upgrading an installation whose ring holds an Ed25519 key never writes a key
  that an older instance can't read, and it moves to ML-DSA when its host
  selects it. An installation that has not issued a token yet still has an
  empty ring; see the first order below. A rotation promotes
  the Next key whatever its algorithm, as it does today (`plan` and
  `rotate_away`, `src/keys.rs`). So a change of setting can
  take **two rotations** to reach the Current key: the first may promote a Next
  key made under the old setting (Syne). Instances that disagree about the
  setting still share one ring, and every instance signs with whatever key is
  Current.
- **D117. The stored form names the algorithm, and an older version refuses
  it.** An Ed25519 key is stored exactly as it is now. Any other key is stored
  with `alg` and its seed under a different member name, so an older version
  fails to read the ring rather than misreading it. An `alg` that a version
  doesn't know is an error too. So a store must keep the names of a key's
  fields; one that keeps them by position can't read a ring back. Exports (ADR-0023) carry the algorithm and move
  to format version 2; version 1 is still read, as Ed25519. Today's reader
  refuses any version above 1 (`src/export/format.rs`), so an older version
  refuses a version 2 export.
- **D118. The key decides the algorithm, never the token** (RFC 8725 §3.1).
  For janiform's own keys the validator finds the key by `kid`, which must be
  there, then requires the token's `alg` to be that key's. An outside issuer's
  token with no `kid` still verifies when only one key fits, as today
  (`tests/bearer_keys.rs`). A key's `kid` stays its RFC 7638 thumbprint, which for `AKP`
  covers `alg`, `kty` and `pub`. So a new algorithm always means a new key and
  a new `kid`, and a validator that has cached the old set fetches the new one.
- **D119. Janiform's own tokens and upstream ID tokens get separate lists.**
  Accepting `ML-DSA` for our own access tokens doesn't make janiform accept it
  from a sign-in provider. Janiform's keys get their own type, used for
  signing, for the published set and for both validators. Upstream ID tokens
  stay on openidconnect's types and today's list. The split has to start where
  the key set is parsed (Syne). A resource server that checks another
  janiform's tokens takes an already parsed set at discovery
  (`Bearer::discover`), and `KeySet`'s refetch parses it again
  (`src/jwks.rs`); both use openidconnect's type, so both would lose an `AKP`
  key before anything could verify with it. Revocation needs the same list:
  `/revoke` recognizes an access token through `own_token_of`
  (`src/bearer.rs`), and answers success for a token it doesn't recognize, as
  RFC 7009 §2.2 requires. Left on the old list, it would report an ML-DSA token
  revoked and leave it working (Ari).
- **D120. `aws-lc-rs` signs and verifies ML-DSA,** with the empty context
  string RFC 9964 §5 requires. It is the library #239 proposes for TLS, so if
  #255 adopts it this adds no second one. Ed25519 stays on `ed25519-dalek` and
  `verify_strict` (D32).
- **D121. The name `Ed25519` is accepted on janiform's own tokens, and not yet
  sent.** [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) deprecates
  the `alg` value `EdDSA` in favour of `Ed25519`. For an Ed25519 key, the
  validator of janiform's own tokens and `/revoke` accept both names; the
  validator of another issuer's tokens accepts `EdDSA` only. The upstream ID
  token list doesn't change (D119). Janiform goes on sending `EdDSA`; a later
  change can switch it, with a new key. Whether to accept `Ed25519` from
  another issuer is decided before anything changes what is sent.
- **D122. The host can see both, and the tradeoff.** Janiform reports the
  algorithm of the Current key and of every key in the ring, not only the
  setting. The setting's documentation says what each choice costs. The sizes
  are for a scope of a few bytes, and grow with it:

  | Setting | Protects against a quantum computer | Cost |
  |---|---|---|
  | `ML-DSA-65` (default for a new ring) | yes | about 4.8 KB on every request; a server that checks our tokens must support ML-DSA |
  | `ML-DSA-87` | yes, with a larger margin | about 6.6 KB, which some proxies will refuse |
  | Ed25519 | **no** | about 0.5 KB; works with older servers |
  | `RS256` | **no** | about 0.9 KB; works with nearly every server; a new key takes time to make (D125) |

- **D123. `RS256` is there for a server that can check nothing else,** and is
  never a default. RFC 9068 §2.1 requires every issuer and every resource
  server of its profile to support it, so it is the one choice any server of
  the profile can check. Its keys are always 3,072 bits, about as strong as
  Ed25519 against an ordinary computer (NIST SP 800-57 part 1 puts both near
  128 bits); RFC 7518 §3.3 requires 2,048 or more. There is no setting for
  the size: each is one more to test, and 4,096 bits add little strength for
  what they cost in time and bytes. Under D118 such a key accepts `RS256`
  alone, never `PS256`, which the same key could verify, nor `HS256`.
- **D124. An RSA private key is a PKCS#8 document, and `aws-lc-rs` alone
  touches it.** It is no 32-byte seed, so it is stored with `alg` and
  `rsa_pkcs8`, base64url. Every reader before this decision finds neither
  `seed` nor `ml_dsa_seed` and refuses the ring, as D117 intends. A document
  that isn't an RSA key of 3,072 bits, or has anything after the key, is
  refused when the ring is read, and the error shows nothing of it. The
  library that signs ML-DSA (D120) makes, reads, signs with and verifies
  these keys, so no crate is added. The `rsa` crate, whose private-key
  operations RUSTSEC-2023-0071 is about, still sees public keys only,
  outside the tests. The published key has `kty` `RSA`, `n` and `e` and no
  private member; its `kid` is the RFC 7638 thumbprint over `e`, `kty` and
  `n`.
- **D125. An RSA key is generated off the async worker, and the callers of a
  handle share the generation.** Its generation is a search for two primes, so its time
  varies: 0.13 s to 0.88 s over 60 keys in a release build on one development
  machine, with medians of 0.31 s to 0.33 s. An Ed25519 or ML-DSA key is 32
  random bytes, read at once.
  So:
  - it runs on tokio's blocking pool, and the request that needs the key
    waits for it. There is no background task (ADR-0014): a Next key is made
    by the request that finds one due, a publish lead before it signs;
  - callers that wait at once on one handle share one generation. Each then
    writes the ring it planned by compare-and-set, one write wins, and the
    others sign with that ring. Two instances each make a key, and one of
    the two is dropped;
  - a caller that is cancelled, a client that hung up say, leaves the
    generation running, and the next caller takes its key. Otherwise a
    client whose limit is shorter than a generation could keep a ring from
    ever getting one;
  - the time counts towards the 30 s signing budget. A key that takes longer
    is written all the same, and the signer reads the ring again and signs
    with it, so a slow machine is late once and not stuck;
  - a compromise rotation takes no key whose generation began before it:
    that key was in the process that may have leaked. It starts its own, which
    can run beside the earlier one. A call on the same handle that still
    waits for the earlier key may write it while the rotation runs; the
    rotation then drops it and makes another. For that the handle keeps the
    ids of the last 64 keys it made. A write can stay under way while more
    keys than that are made, so the handle also remembers whether it let go
    of the id of a key begun before the rotation. If it did, the rotation
    drops every key it does not know. That can drop a key another
    instance has just made. It costs one more key, and the tokens that key
    signed stop verifying, but no key begun earlier is kept for want of its
    id. An empty ring has no key to rotate
    away from, but if the handle ever began a key the rotation writes a first
    one, since a call that waits for an earlier key would otherwise write that.
    This covers the handle the host called. A key another instance had begun
    and not yet written is out of its reach: nothing in the ring says when it
    was begun. The rotation's first read of the ring decides, not the moment the
    call started: a key another instance writes before that read is taken can
    be Current or Next in it, and is dropped like any other. One absent from
    the first read and first seen on a retry is kept, as ADR-0014 has it for
    any key another instance makes, except in the case above. That instance
    may also hold it for a cancelled caller and write it later over the new
    ring, where no write conflicts. A host that suspects other instances'
    memory stops them, then rotates. A guarantee for the whole deployment
    would need a marker in the store that each generation carries from its
    start; there is none;
  - a key is dated once it is made, in a lazy rotation and a host's. A Next
    key dated earlier would sign before it had been published for the whole
    lead. In a host rotation the old key signs until the ring is written, and
    a retirement dated earlier could end before a token signed meanwhile
    expires.
- **D126. Exports move to format version 3,** in which a key has `seed` or, for
  `RS256`, `rsa_pkcs8`. Versions 1 and 2 are still read, and an `RS256` key in
  either is refused. A release that knows no version past 2 refuses every
  version 3 export, one with no `RS256` key included: one version for each
  release is simpler to reason about than one that depends on the ring.
  `with_signing_key_seeds` and the header's `signing_key_seeds` keep their
  names, and cover both forms.

### Rolling over between algorithms

It is an ordinary ADR-0014 rotation. The new key is published as Next for the
publish lead, then becomes Current. The old key stays published, unchanged, as
Retired until the last token it signed has expired. An otherwise valid token
passes if the reader already has its signing key or fetches it successfully on
that request. The same holds going back.

A validator whose cached set already holds the Next key verifies the first token
that key signs. One whose cached set doesn't, and whose unknown-`kid` refetch is
on cooldown, refuses that key's tokens until a successful refresh supplies the
key. Janiform's validators, of its own tokens and of another issuer's, also
refresh periodically, which can supply it before the cooldown ends. Fetching during the lead isn't
proof of holding it: an instance's `/jwks` snapshot can predate a Next key that
another instance has just made (Syne). That is ADR-0014's existing limit, and a
new algorithm doesn't change it.

**Two orders matter:**

1. **Upgrade every instance before selecting ML-DSA on an existing ring.** If
   old and new instances run together on a store whose ring is still empty,
   select Ed25519 until every instance is upgraded: the first new instance to
   issue would otherwise write an ML-DSA key (Syne). The
   boundary is the first ML-DSA key written, even as Next, and not its
   promotion. From its next read of the ring an older instance fails closed: it
   issues no tokens, and refuses them once its validator's copy is past the
   deadline. A signer that had already read the ring can still finish within
   its 30 s budget.
2. **To add a server that can only check Ed25519, switch issuance first.**
   Select Ed25519 on every instance that issues. Rotate until the Current key
   is Ed25519 **and any Next key is too**: an ML-DSA key waiting as Next would
   become Current at a later rotation (Ari). Then wait for the last ML-DSA
   token to expire, and add the server (Syne).

**`RS256` is a second boundary of the same kind.** A version that knows Ed25519
and ML-DSA but not `RS256` fails closed from the first `RS256` key written, even
as Next. So upgrade every instance before selecting it. To go back to such a
version, select any algorithm it knows and follow the steps below, looking for
`RS256` keys in place of ML-DSA ones.

**To go back to an older janiform version,** select Ed25519 on every instance,
rotate until the Current key and any Next key are Ed25519, and wait until the ring holds no ML-DSA key in any
state. Check the ring itself, not the setting, before starting the older
version. An expired Retired key leaves only when the ring is next written
(ADR-0014), so the last step may need one more rotation.

## Alternatives considered

- **Add an `alg` field and rely on it.** An older instance ignores it and
  corrupts the ring (Context).
- **Sign each token twice, with Ed25519 and ML-DSA.** A JWT in the compact form
  carries one signature, and this would add size without helping a validator
  that knows only one of them.
- **Keep Ed25519 as the default.** Tokens stay small and every current
  validator works. But hosts would then face the migration after `0.1.0`, and
  the default would not be the strongest we can offer.
- **Move existing rings to ML-DSA on upgrade.** It needs no action from the
  host, but during a rolling upgrade the first new instance to rotate would stop
  every older one.
- **`ML-DSA-87` as the default.** It leaves about 1.6 KB for longer names and
  scopes. A token over a proxy's limit is refused before it reaches janiform.
- **`RS256` as the default,** or as what a host gets without asking. Any server
  of RFC 9068's profile could check it, but it protects no better than Ed25519
  against a quantum computer (D115).
- **A stock of RSA keys made ahead of time,** so that no request waits. It needs
  a background task, which ADR-0014 rejected, and holds a private key for longer
  before it is used.
- **Deriving an RSA key from a 32-byte seed,** which would have kept one private
  form. RFC 8017 defines no such form, so the derivation would be janiform's own.
- **Opaque tokens,** which are small whatever the algorithm. Every resource
  server would have to ask the issuer about each token, which is a different
  design (ADR-0013).

## Consequences

- An outside resource server needs ML-DSA support, or the host sets Ed25519
  or `RS256`.
- With `RS256`, the first request on an empty store, and one in each rotation
  period, waits for an RSA key. A stored RSA private key is about 2.4 KB in
  base64url, against 43 bytes for a seed.
- `tokio`'s `rt` feature is on in every build, and a handle that selects
  `RS256`, or whose ring's Current key is an RS256 one, must be used inside a
  tokio runtime.
- Published keys grow: an `ML-DSA-65` public key is 1,952 bytes, against 32.
- Every proxy between a client and a resource must accept a header of about
  5 KB, more with long claims. The host guide has to say so.
- What clients sign with is unchanged: client assertions stay EdDSA only (D33).

## Tests this needs

1. A ring stored today reads back unchanged, and so does a version 1 export.
2. Today's `StoredKey`, kept as a test fixture, refuses a ring that holds an
   ML-DSA key, and today's export reader refuses a version 2 export (Janus).
3. A rollover each way, up to the expiry of the last old token. A validator
   whose cached set holds the Next key refuses no live token. One whose cached
   set lacks it may refuse until its first successful refresh that contains
   the key, and then accepts.
4. The first token under a new key verifies while the unknown-`kid` refresh is
   on cooldown. The test first asserts that the cached set holds the new `kid`,
   so it shows that publishing early did the work (Syne).
5. A rollback that starts with an ML-DSA key as Next: after one rotation the
   Current key is ML-DSA, and the reported algorithm says so. The older version
   reads the ring once no ML-DSA key is left.
6. A token whose `alg` isn't its key's is refused, in both directions.
7. One published set holding both kinds of key, read at first discovery and at
   an unknown-`kid` refetch: both bearer validators accept the ML-DSA token,
   and upstream sign-in still refuses an ID token signed with ML-DSA.
8. `/revoke`, for a client whose tokens can be revoked, under each algorithm:
   the same token is accepted before the call and refused after it (Ari). Run
   it across a rollover each way, on a live token that the Retired key signed;
   `tests/revoke.rs` already has the shape (Syne).
9. An outside issuer's token with no `kid` still verifies with the only key
   that fits.
10. With the setting unset, an empty ring gets an `ML-DSA-65` key, and an
    existing Ed25519 ring stays Ed25519 through a clock rotation, a host
    rotation and a compromise rotation. On an empty ring shared with an older
    instance, selecting Ed25519 leaves a first key that the older one can read.
11. Adding a server that checks only Ed25519, from a ring with Ed25519 as
    Current and ML-DSA as Next: the documented steps end with no ML-DSA key
    left to promote, and no later rotation signs with one.
12. The existing rotation model test runs with the algorithm changing at random.
13. Tests 1, 2, 3, 6 and 8 for `RS256`, against Ed25519 and against ML-DSA-65:
    a stored form that reads back unchanged, and that the reader before D124
    refuses; an export that the version 2 reader refuses, and an `RS256` key
    refused in version 1 and 2 exports.
14. A token signed with `RS256` verifies from the published key alone with a
    library janiform doesn't sign with.
15. `PS256`, `HS256` keyed with the public key in any form, `none`, and a
    signature that is short, long, empty or changed are refused.
16. Two callers on one handle and two instances, each on an empty ring, end
    with one key; a caller cancelled during a generation leaves its key to
    the next; a compromise rotation leaves no key of the ring it first read,
    a Retired one included, and no key its handle began before it,
    whether the call that began it was cancelled, writes first or writes
    last, on a ring with a key and on an empty one, and however many keys the
    handle made meanwhile; it keeps another instance's new key while the
    handle holds the id of every key it began before the rotation, and may
    drop it after that; another handle's unwritten key is out of its reach; a
    Next key signs only after a whole lead from when it was made; two
    rotations in a row leave the tokens of all three keys working.
17. No log line, `Debug` output, error or published key shows any part of an
    RSA private key.
