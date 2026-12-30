<!-- design-meta: status=proposed; last-updated=2026-12-28; phase=architecture -->
# ADR-0027: More than one signature algorithm, with ML-DSA by default

## Status

Proposed for [#256](https://forgejo.svc.echoes/lacuna/janiform/issues/256),
part 2 of [#239](https://forgejo.svc.echoes/lacuna/janiform/issues/239).
The maintainer has settled D115, `ML-DSA-65` by
default; the rest of D114–D122 are recommendations. D114 replaces
ADR-0014's D4 ("EdDSA over Ed25519 only"); the rest of ADR-0014, the rotation
states and timings included, stands.

**Built for janiform's own tokens:** the keys, their stored form, version 2
of the export, the host's setting and what it reports (D114, D116 to D118,
D120, D122; `src/keys.rs`, `src/export/format.rs`,
`AuthorizationServerConfig::with_signing_algorithm`,
`SigningKey::algorithm`, `KeyRing::current`), and a token's `alg` named
`Ed25519` (D121).
**Built for a separate resource server**
([#257](https://forgejo.svc.echoes/lacuna/janiform/issues/257)): it accepts
another issuer's ML-DSA tokens (D118, D119; `src/remote_keys.rs`,
`verify_with` in `src/bearer.rs`). Its key set holds the keys openidconnect
reads, as it reads them, and the `AKP` keys janiform reads from the same
response, so an outside issuer's Ed25519 tokens stay on openidconnect's plain
`verify` (D32). Upstream ID tokens keep openidconnect's set and list. Such a
server fetches the set again for an unknown `kid` and once it has reached its
refresh age (ADR-0008; D28).
**Built as the default**
([#266](https://forgejo.svc.echoes/lacuna/janiform/issues/266)): with the
setting unset, the first key of an empty ring is `ML-DSA-65` (D115, D116;
`new_key_algorithm` in `src/keys.rs`).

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
[#255](https://forgejo.svc.echoes/lacuna/janiform/issues/255) covers it.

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

- **D114. Algorithms.** Janiform can sign with `ML-DSA-65`, `ML-DSA-87` or
  Ed25519. `RS256` can be added later in the same way
  ([#258](https://forgejo.svc.echoes/lacuna/janiform/issues/258)). `ML-DSA-44`
  is left out: a host that can take 3.6 KB can nearly always take 4.8 KB, and
  each choice is one more to test.
- **D115. The default for a new key ring is `ML-DSA-65`** (**Decided**), once
  [#257](https://forgejo.svc.echoes/lacuna/janiform/issues/257)'s tests pass.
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
- **Opaque tokens,** which are small whatever the algorithm. Every resource
  server would have to ask the issuer about each token, which is a different
  design (ADR-0013).

## Consequences

- An outside resource server needs ML-DSA support, or the host sets Ed25519.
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
