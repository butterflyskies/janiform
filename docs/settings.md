# Settings and defaults

This page is for the developer adding Janiform to an app. You make these
settings in your Rust code. The tables list what each choice is and what
you get if you don't choose. For the reasons to pick one over another, read
[Choosing your settings](choosing-settings.md).

If you run an app that somebody else built, start with the
[runbooks](runbooks/README.md) instead.

For more limits and lifetimes, see the
[settings table for several instances](runbooks/multi-instance.md#settings).

## Checking your sign-in settings

Put your app's sign-in settings in `SignInSettings` and call `check` when the
app starts. It gives you what you need to set up Janiform, or an error that
says which setting is wrong. Janiform reads no environment variables or files
itself, so where the values come from is up to you.

You also pass a `SignInMode`, from your app's own on/off switch:

| Setting | `Off` | `Login` | `LoginAndTokens` | If it's not set |
|---|---|---|---|---|
| `issuer` | Refused | Required | Required | An error, when it's required |
| `client_id` | Refused | Required | Required | An error, when it's required |
| `client_secret` | Refused | Optional | Optional | The app is a public client |
| `redirect_url` | Refused | Required | Required | An error, when it's required |
| `audience` | Refused | Refused | Required | An error, when it's required |
| `session_ttl` | Refused | Optional | Optional | 8 hours (`DEFAULT_SESSION_TTL`) |

- **With sign-in off, any setting that is set is an error.** Someone who fills
  in the settings and forgets the switch finds out when the app starts, and
  not when a stranger opens it. The error lists every setting that is set.
- **Your own settings are yours to check.** If your app has a sign-in setting
  Janiform doesn't see, such as a list of who may sign in, refuse it yourself
  when sign-in is off.
- **An empty string counts as not set.** So an empty `client_secret` means no
  secret, and a secret that failed to load looks the same. If your app should
  have one, check that it isn't empty first.
- **`redirect_url` decides where the routes go.** With `/callback` as its
  path, `routes_at` is `Root`: use `merge`. With `/auth/callback`, it's
  `Nested("/auth")`: pass that path to `nest`. Any other ending is refused,
  and so is a path that could be read two ways, such as `//callback` or
  `/callback/`. It has to be a web address, written in full, with no `#` in
  it. Use `https`. Plain `http` works only on your own computer
  (`localhost`, `127.0.0.1` or `[::1]`), because Janiform's cookies are
  `Secure` and a browser won't send them anywhere else without it. A space or a line break anywhere is refused too, since the sign-in
  service would see a different address.
- **`audience` can't be the same as `client_id`.** The sign-in service puts
  the client ID in its ID tokens, and those must not pass for access tokens.
- **`session_ttl` is at least one second.**

If more than one thing is wrong, the error is about the first. The reasons
for each rule are in [ADR-0031](adr/0031-sign-in-settings.md), and the
[notes example](../examples/notes/main.rs) uses `check`.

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

## How long access lasts

After a person approves an app (a *client*), the client exchanges a one-time
code for its first token. From then on, Janiform keeps the access it has as a
*grant*. These apply only if your app
[issues its own tokens](authorization-server.md#host-facing-surface). The
settings are on `AuthorizationServerConfig`.

| Setting | Default | Change it with |
|---|---|---|
| How long a refresh token lasts if it isn't used | 7 days | `with_refresh_token_ttl` |
| How long a client can go on refreshing under one grant. After that it has to send the person to `/authorize` again | 30 days | `with_grant_ttl` |
| How long a client has to exchange its one-time code for a token | 120 seconds | You can't. It leaves a minute to spare when the clocks of two copies of your app differ by the 60 seconds Janiform allows |
| How recently the person must have signed in when a client asks for access | No limit | `with_max_auth_age` |
| Whether an approval is remembered, so that the next request skips the consent page | Yes, except for a [public client](#public-clients) | You can't |

With `with_max_auth_age`:

- **The age is measured when the client asks,** and in whole seconds. The
  person has up to 10 minutes after that to approve on the consent page, and
  refreshing a token doesn't check it again.
- **Someone whose sign-in is too old** is sent to sign in again. A
  remembered approval doesn't get around it.
- **Your sign-in service has to send the time of the sign-in** (`auth_time`)
  in its ID token. If it doesn't, every approval is refused with a 400. Dex
  v2.41.1 doesn't send it, so don't set this if people sign in through that
  version.
- **Test it before your users do.** When it first reads the sign-in
  service's settings, Janiform logs
  [a warning](log-messages.md#approving-a-client) if the service lists what
  it sends and `auth_time` isn't there. It starts anyway, because that list
  can be incomplete. If there's no list, it logs a note at `INFO`. Approve a
  client once as a test.

## Limits on tokens and approvals

These also apply only if your app
[issues its own tokens](authorization-server.md#host-facing-surface). The
limit on token requests is counted in the grant store, so every copy of your app that
shares the store shares it. Give each copy the same settings.

| Limit | Default | Change it with | Over it |
|---|---|---|---|
| Token requests for the whole deployment | 100 a second, with bursts of 1,000 | `with_issuance_rate`, `with_issuance_capacity` | 503. Usually with a `Retry-After`; see [public clients](#public-clients) |
| Token requests from one client | A tenth of both | `with_client_share` | The same |
| Grants in use, for one person and for one client | 100,000 each | `with_caps`, or `with_client_grant_cap` for the client's alone | `/token` answers `invalid_grant`, and the code is used up. The client has to send the person to `/authorize` again |
| Unused codes that haven't run out, for one client | 1,000 | `with_caps` | The client is sent back with `temporarily_unavailable` |
| Unused codes that haven't run out, for one person | 20 at one client, 100 in all | `with_principal_code_cap`, `with_principal_total_code_cap` | The same |

The first two are on `AuthorizationServerConfig`. The others are on the
grant store you use: `MemoryGrantStore`, `SqliteGrantStore` or
`PostgresGrantStore`.

- **One client can't use up everyone's tokens** while its share is below the
  whole. A bigger share lets one client, or a stolen credential, take more.
- **A grant stops counting** about a minute after its last access token runs
  out. With the default 5-minute access tokens, that's about six minutes
  after the last refresh. Its refresh token still works after that, and using it makes the
  grant count again. So the limit is on grants in use, not on every approval
  anyone has given. A revoked grant stops counting at once, and its refresh
  token stops working.
- **When a token request is refused after its code was used,** Janiform
  revokes the grant. If the store fails just then, the unused grant stops
  counting about a minute after the code would have run out. Either way the
  client has to start again.

The runbook for several instances says
[what to do about a 503](runbooks/multi-instance.md#token-or-revoke-answers-503).

## Public clients

A *public client* is one that can't keep a secret, such as a command-line
tool or a desktop app. You register one with `Client::public`. A client that
identifies itself with a [metadata document](adr/0016-client-registration-order.md)
is public too. Three things are different, and none has a setting:

- **The person sees the consent page every time.** Another program on the
  same computer could pretend to be this client, so an earlier approval
  isn't enough. A client with refresh tokens can get new access tokens
  without the page. For a client you register, you decide that with
  `Client::refresh_token`. A client with a metadata document decides it
  itself, by listing `refresh_token` in the document's `grant_types`.
- **Made-up codes and tokens don't count toward the limits.** Anyone can send
  one in a public client's name, so a request counts only once its code or
  token has passed the checks. Janiform still has to look each one up, so
  put a rate limit in front of `/token`. A client with a metadata document
  has no share of its own, since anyone can make up more clients of that
  kind. Its token requests count against a share kept for the person who
  approved it.
- **Over the limit, its code is already used up.** The 503 has no
  `Retry-After`, because trying the same code again can't work. The client
  has to start again. A refresh token isn't used up: that 503 has a
  `Retry-After`, and the same token works later.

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
