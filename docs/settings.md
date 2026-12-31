# Settings and defaults

This page is for the developer adding Janiform to an app. You make these
settings in your Rust code. The tables list what each choice is and what
you get if you don't choose. For the reasons to pick one over another, read
[Choosing your settings](choosing-settings.md).

If you run an app that somebody else built, start with the
[runbooks](runbooks/README.md) instead.

For more limits and lifetimes, see the
[settings table for several instances](runbooks/multi-instance.md#settings).

## Access tokens Janiform signs

These apply only if your app
[issues its own tokens](authorization-server.md#host-facing-surface). The
settings are on `AuthorizationServerConfig`.

| Setting | Default | Change it with |
|---|---|---|
| Algorithm of a new signing key | The algorithm of the key signing now. For the first key in an empty store, ML-DSA-65 | `with_signing_algorithm` |
| How long a key signs before the next one takes over | 6 hours. The change happens when a token is issued, so a quiet server keeps its key longer | `with_key_rotation_period` |
| How long an access token lives | 5 minutes. A token issued to a SPIFFE workload ends sooner if the workload's own credential does | `with_access_token_ttl` |

The algorithms you can choose (`SigningAlgorithm`):

| Algorithm | Post-quantum | `Authorization` header on every request |
|---|---|---|
| `MlDsa65` | yes | at least about 4.8 KB |
| `MlDsa87` | yes, with a larger margin | at least about 6.6 KB |
| `Ed25519` | no | at least about 0.5 KB |
| `Rs256` | no | at least about 0.9 KB |

The header grows with the token's scopes. There are
[measured sizes](authorization-server.md#signing-keys-and-rotation) for
longer ones.

## Tokens Janiform accepts from others

There is no setting for these.

| Token | Accepted algorithms |
|---|---|
| Access token from an outside issuer | RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA with an Ed25519 key, ML-DSA-65, ML-DSA-87 |
| ID token from your sign-in service | The same, without ML-DSA-65 and ML-DSA-87 |

Of these, only ML-DSA-65 and ML-DSA-87 are post-quantum. ES512 does not
work: the library Janiform verifies these signatures with has no support
for its curve, P-521.

## Outgoing connections

`TlsPolicy` has two values:

| | `PreferHybrid` (default) | `RequireHybrid` |
|---|---|---|
| Key exchange | Offers X25519MLKEM768 first, and allows classical groups. The other server picks | X25519MLKEM768 only |
| TLS versions | 1.2 and 1.3 | 1.3 only |
| Plain `http://` | Only if the issuer you configured is a plain `http://` address on your own computer (loopback). With an `https://` issuer, every request to that provider must use HTTPS | Refused, loopback included |
| TLS session resumption | Allowed | Off |

Each kind of connection has its own setting:

| Connection | Default | Change it with |
|---|---|---|
| To the sign-in service or outside issuer: discovery, token exchange and signing keys | `PreferHybrid` | `ProviderConfig::require_hybrid()` |
| To fetch [client metadata documents](adr/0016-client-registration-order.md) (CIMD) | `PreferHybrid` | `ClientMetadataDocuments::require_hybrid()` |
| To PostgreSQL | `TlsPolicy` does not apply. Over TCP, a URL with no `sslmode` gets `verify-full` | The connection URL. See [outbound TLS](runbooks/outbound-tls.md#postgresql-and-host-owned-connections) |
| Into your app | Yours to set up | Your own server or proxy |

`TlsPolicy` does not change certificates or token signatures.

## Stores

| Store | Cargo feature | Made for | Survives a restart |
|---|---|---|---|
| Memory (`MemorySessionStore` and the other `Memory…Store` types) | none | Tests and trying things out | no |
| SQLite (`SqliteConfig`) | `sqlite`, on by default | [One instance](runbooks/one-instance.md). A second one is refused the file | yes |
| PostgreSQL (`PostgresConfig`) | `postgres`, off by default | [Several instances](runbooks/multi-instance.md). Needs version 17 or later; tested on 18 | yes |
| Your own | none | Anything else: implement the traits below | up to you |

Janiform keeps five kinds of thing. Each has its own trait, and you can mix
stores.

| What it keeps | Trait | Where you pass it | If you don't |
|---|---|---|---|
| Who is signed in | `SessionStore` | `Janiform::new` | It's required |
| Your policies | `PolicyStore` | `with_policies` | Every check returns `CheckError::NotConfigured` |
| Sign-ins and authorizations not finished yet | `PendingStore` | `with_pending_store` | They're kept in memory |
| Grants, codes and refresh tokens | `GrantStore` | `with_authorization_server` | Required to issue tokens, unused otherwise |
| Signing keys | `SigningKeyStore` | `with_authorization_server` | Required to issue tokens, unused otherwise |

## Policies

| What | Behavior |
|---|---|
| Checking against your schema | Always, in Cedar's strict mode. `Policies::parse` is the only way to make a policy set |
| A policy that raises an error during a check | The answer is `Deny` |
| Probes (test requests run before a replacement takes effect) | None until you add them with `with_probes` on a store handle |
| A replacement that fails a probe | Refused. The current policies stay in place |
| A replacement made through a handle without the probes | Not tested by them |

## Audit

You pass an `AuditMode` to `Janiform::new`. There is no default.

| | `DiagnosticOnly` | `Required { sink, on_fail }` |
|---|---|---|
| Events through `tracing`, target `janiform::audit` | yes | yes |
| Records written to your `AuditSink` | no | yes, and Janiform waits for each answer |
| If a write fails while a permission is checked | – | `check` returns an error instead of `Allow`. A `Deny` stays a `Deny` |
| If a write fails during sign-in, sign-out or another HTTP route | – | Your `on_fail` decides: go on, or refuse with a status you choose |

Janiform installs no `tracing` subscriber, so events go nowhere until your
app installs one. It sets no time limit on a sink.
[Warnings and errors in the log](log-messages.md) says what each line means.

## Certificate-bound access tokens

| Setting | Default | What it does |
|---|---|---|
| `Client::with_certificate_binding()` | off | Every access token this client gets works only with the TLS certificate it was requested with |
| `ProtectedResource::require_certificate_binding()` | off | Refuses tokens that are not bound to a certificate |

- **Which clients.** Only those you register in code with
  `Client::private_key_jwt`. `Clients::new` refuses the setting on any other.
  The client still proves who it is with its signed assertion. A token
  request without a proven certificate is refused as well.
- **Which certificate.** The exact one (the leaf). Another trusted
  certificate does not match, and neither does a renewal with the same key.
- **A bound token is always checked,** whoever issued it and whatever these
  two settings say now. The binding is in the token's `cnf` claim.
- **Where the proof comes from.** Your server code calls
  `PeerLeaf::from_possession` after a completed full handshake, and
  `PeerLeaf::install` on every request before Janiform's routes and layers.
  There is an example in [`src/peer.rs`](../src/peer.rs). A header is not
  proof, and neither is a resumed TLS session.
- **Not included:** binding for public clients, signing a client in by its
  certificate, and SPIFFE X.509 identities.
