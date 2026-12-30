# Janiform

**Embedded authentication and authorization for Rust MCP servers and web apps.**

A user clicks **Edit** in your web app. An MCP client calls `edit_note`
on their behalf. One request carries a session cookie and the other a
bearer token. Both raise the same question: **Can this caller edit this note?**

Janiform verifies the caller and gives your axum handler a typed
`VerifiedPrincipal`. You can use the same [Cedar](https://www.cedarpolicy.com/)
policy for both requests. Change the policy and the next check sees it,
even for someone already signed in.

Janiform runs in your process. You mount its routes and Tower layers,
choose your stores and supply the facts your app knows, like who owns a
note. There's no separate Janiform service to deploy.

[Try it](#try-it) · [Protect a route](#protect-a-route) ·
[Deployment](#deployment) · [Status](#status) · [Documentation](#documentation)

## Try it

From a source checkout with Rust 1.95 or newer, run the
[example host](tests/check_host.rs) as an integration test:

```sh
cargo test --locked --test check_host
```

The three tests exercise the browser path. They sign in against a local
test provider and count edits. No external account or database is
needed. The host requires an audit record for each decision.

| Request | Response from the example | Edit performed? |
|---|---|---|
| Owner edits their note | 200 OK | Yes |
| Same user tries to edit someone else’s note | 403 Forbidden | No |
| No session | 401 Unauthorized | No |
| Policy store fails | 503 Service Unavailable | No |
| Owner has permission, but the audit sink fails to acknowledge it | 503 Service Unavailable | No |

Here's the entire policy:

```cedar
permit(principal, action == Action::"edit", resource is Notes::Note)
when { resource.owner == principal };
```

The [schema](tests/common/policy.rs) gives each note an owner and a
numeric level. The host supplies both from its own records, never from
the request. In the handler, `who` is the verified caller. Here is the
check from the example, with a counter standing in for the actual edit:

```rust
let facts = Facts::new()
    .attr("owner", Facts::entity_of(&host.owner(&note)))
    .attr("level", 1);
let checked = host
    .jf
    .check(
        &who,
        &Action::new("edit"),
        &Resource::new("Notes::Note", note),
        &facts,
    )
    .await;
// The host reads only the decision; it never looks at `audit`.
match checked {
    Ok(c) if c.decision == Decision::Allow => {
        host.edits.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    }
    Ok(_) => StatusCode::FORBIDDEN,
    Err(_) => StatusCode::SERVICE_UNAVAILABLE,
}
```

**What if the audit sink goes down?** In `AuditMode::Required`,
`check` returns an error if the sink fails to acknowledge an allow.
The same error branch that handles a broken policy store catches it.
In either audit mode, permission to edit is distinct from a successful
edit. Your app enforces the decision and records what actually happened.

## Protect a route

Take the notes app from the opening. Each note has a public read link
and an **Edit** button. Alice and Bob are two users of the app. Four
requests show what each part of Janiform does.

### 1. Alice opens the link signed out

Alice can still read the note. The app wraps its router in Janiform's
*layer*, `jf.layer()`. The layer looks for a caller on every request.
When the layer finds a live session, the layer attaches the caller to
the request. When the layer finds none, the layer attaches nothing and
lets the request through. The read handler doesn't ask for a caller, so
the read handler serves Alice signed out.

> **A layer alone leaves a route public.** The layer identifies a
> caller. Only the extractor or the guard, below, requires one.

### 2. Alice clicks Edit

The edit handler takes a `VerifiedPrincipal` argument. Axum fills that
argument with Janiform's *extractor* before the handler runs. Signed
out, Alice gets 401 Unauthorized, and the edit handler doesn't run.
Signed in, Alice reaches the edit handler, and she can edit her own
note. The app checks that she owns the note before it lets her edit.

A `VerifiedPrincipal` names Alice by *issuer* and *subject*. The issuer
is the identity provider that vouched for Alice. The subject is the id
that provider gave her. Janiform uses the issuer **and** subject to
identify the caller in Cedar. A matching username alone is not enough.

### 3. Bob clicks Edit on Alice's note

Bob signs in, and his login is good. Bob doesn't own the note, so the
app refuses the edit with 403 Forbidden. Three questions decide the
request:

- **Who's asking?** Janiform verifies Bob's login. That check is
  *authentication*. The `VerifiedPrincipal` the edit handler receives
  says Bob.
- **Whose note is it?** The app looks up the note's owner in its own
  records: Alice. The app names Alice with a plain `Principal`, one the
  app builds to name someone in the facts, through `Facts::entity_of`.
- **Can Bob edit Alice's note?** The app calls Janiform's `check` with
  Bob as the caller and Alice as the owner. The owner-only policy in
  [Try it](#try-it) says no. That check is *authorization*.

Janiform does the authentication. The app writes the authorization as
Cedar policy, and the app enforces the decision that `check` returns.
Only Janiform's layers make a `VerifiedPrincipal`, and `check` takes
nothing else as the caller. A `Principal` verifies nothing, so a
`Principal` doesn't compile as a caller.

<details open>
<summary>Editing Alice’s note (19-second screencast)</summary>

![Anyone can read the note. A signed-out edit gets 401. Alice saves her edit. Bob gets 403 and her edit stays.](docs/notes.gif)

[Replay the screencast](docs/notes.gif)

</details>

### 4. An MCP client calls `edit_note`

The app also serves its tools, `edit_note` among them, from an MCP
service. The *guard*, `require_principal()`, puts every tool behind the
same sign-in requirement, with no change to the MCP service. The guard
refuses any request that carries no `VerifiedPrincipal`, with the
extractor's own response. The MCP client presents a bearer access token
instead of a cookie. The bearer layer, `rs.layer()`, verifies the token
and attaches a `VerifiedPrincipal` for the token's subject, under an
issuer Janiform is configured to trust. A bearer principal has no
session ([ADR-0017](docs/adr/0017-principal-of-an-issued-token.md)).
The `edit_note` tool calls `check` with that caller, and the same edit
policy decides.

> **A guard alone lets any signed-in caller in.** The guard can turn
> away an anonymous request. The guard can't tell whose note Bob is
> editing. `edit_note` must still call `check` and refuse to edit
> Alice's note for Bob.

### What to mount

| Entry point | What to mount | What the caller presents |
|---|---|---|
| [Browser sign-in](docs/sign-in-diagrams.md) | `jf.routes().await?` under your auth path and `jf.layer()` around the router | A live session after OpenID Connect sign-in with PKCE (S256) |
| [MCP resource server](docs/adr/0010-bearer-resource-server-mode.md) | `rs.layer()` around the protected subtree and `rs.metadata()` at the root outside the guard | A signed JWT access token for this resource in the `Authorization: Bearer` header |

For example, given a configured `Janiform` handle `jf` and your own
Tower service `mcp_service`, mount the bearer endpoint like this:

```rust
use axum::Router;
use janiform::{require_principal, ProtectedResource};

let resource = ProtectedResource::new("https://mcp.example.com/mcp");
let rs = jf.resource_server(&resource).await?;
let protected = Router::new()
    .nest_service("/mcp", mcp_service)
    .route_layer(require_principal())
    .layer(rs.layer());
let app: Router = protected.merge(rs.metadata());
```

Assemble every protected route **before** calling `route_layer`. It
doesn't cover later additions or a fallback. Keep the identity layer
outside the guard, as above, so it runs first
([ADR-0009](docs/adr/0009-require-principal-for-a-subtree.md)).

The bearer layer checks the signature, issuer, audience and time limits,
rejects ID tokens as credentials and strips the authorization header
before the handler runs. It doesn't use cookies or query parameters.
On refusal, the guard's [challenge](docs/adr/0011-resource-metadata-and-bearer-challenge.md)
points clients to the metadata. If you set a required scope with
`with_scope`, a valid token without it gets a 403. Tokens from Keycloak
need [extra settings](docs/runbooks/keycloak.md) before they are accepted.

If janiform issues the tokens itself
([`with_authorization_server`](docs/authorization-server.md#host-facing-surface)),
start its revocation refresher too, before you serve. Until the refresher
has read the grant store once, this handle answers 503 to every token it
issued whose signature and claims verify, unless it already holds that
token's revocation, which is a 401:

```rust
use std::time::Duration;

tokio::spawn(jf.revocation_refresher()?.run());
tokio::time::timeout(Duration::from_secs(30), jf.revocations_ready()).await??;
```

## Certificate-bound access tokens

For static assertion clients, `Client::with_certificate_binding()` keeps
`private_key_jwt` authentication and also requires proof of the TLS client
certificate at issuance. A copied token works only with the exact same leaf,
not another trusted certificate or a same-key renewal. A confidential refresh
may obtain a fresh token bound to the newly presented leaf.

The terminating host supplies `PeerLeaf::from_possession` only after a
completed full handshake and calls `PeerLeaf::install` on every request before
Janiform's routes and layers. See the host example in
[`src/peer.rs`](src/peer.rs). Neither a header nor a resumed session supplies
proof. Upgrade every resource validator and issuer before opting a client in.

Both resource modes enforce every token's `cnf` independently of the client's
current registration. `ProtectedResource::require_certificate_binding()` also
refuses ordinary unbound tokens. Without that switch, ordinary tokens keep
working. Public-client binding, certificate client authentication and SPIFFE
X.509 identity mapping are not included. The [ADR and rollout
notes](docs/adr/0026-certificate-bound-tokens.md#first-implementation-slice)
describe the boundaries, revocation and rollback.

## Deployment

- **Use an existing issuer or issue tokens yourself.** The optional
  [authorization server](docs/authorization-server.md) supports service
  accounts using `private_key_jwt` or a [SPIFFE JWT-SVID](docs/adr/0025-spiffe-workload-identity.md),
  authorization codes with PKCE and
  user consent, refresh token rotation and revocation.
- **Know which algorithms it relies on.** Janiform signs its own access
  tokens with ML-DSA-65, a post-quantum signature, on a new key store. Such
  a token puts at least about 4.8 KB in the `Authorization` header of every
  request, more with its scopes, which every proxy on the path must accept,
  and every server that checks it must support ML-DSA. Where one can't,
  select Ed25519 with `AuthorizationServerConfig::with_signing_algorithm`.
  An Ed25519-only store goes on with Ed25519 until the host selects ML-DSA
  ([ADR-0027](docs/adr/0027-signature-algorithms.md)). By default a
  key signs for 6 hours and a token lives 5 minutes. Tokens from an
  outside issuer may use RSA, ECDSA or EdDSA, which are not post-quantum,
  or ML-DSA-65 or ML-DSA-87, which are. An upstream provider's ID tokens may
  not use ML-DSA yet. Janiform's outgoing TLS prefers hybrid key exchange;
  that does not change its certificates or token signatures.
- **Choose outbound HTTP compatibility.** The default `TlsPolicy::PreferHybrid`
  offers X25519MLKEM768 first but permits classical key exchange and
  TLS 1.2. The peer selects the group, so this is not proof of hybrid
  protection. Classical connections lack that protection, including for
  traffic recorded for later decryption. Call `ProviderConfig::require_hybrid()`
  to require TLS 1.3 hybrid exchange for discovery, token exchange and
  signing-key fetches; configure `ClientMetadataDocuments::require_hybrid()`
  separately for CIMD. Strict mode refuses legacy peers and plain HTTP,
  including loopback development issuers. It disables TLS resumption.
  PostgreSQL and the host's incoming TLS have separate policies. See
  [outbound TLS](docs/runbooks/outbound-tls.md) for setup and build implications.
- **Choose where state lives.** Use memory for tests,
  [SQLite for one instance](docs/runbooks/one-instance.md) (default
  feature), or [Postgres for several](docs/runbooks/multi-instance.md)
  (`postgres` feature). Sharing the pending store lets a different
  instance finish a login. You can also implement the store traits.
- **Check policy changes before they take effect.** Janiform validates
  policies against your schema. Add [probes](docs/adr/0022-policy-store-write-side.md)
  to a store handle to test proposed replacements. If a probe fails,
  that handle leaves the current policies in place. Policy evaluation errors deny access.
- **Choose how to audit.** Route `janiform::audit` events through your
  `tracing` subscriber, or also require delivery to your own
  [`AuditSink`](docs/adr/0006-required-audit-delivery.md). The sink
  sets its own timeouts.

## Status

Early: version `0.1.0` on crates.io, and the API may still change
before `1.0.0`. Each part
below is either built, meaning it is on `main` with its tests, or
planned, meaning it is designed or tracked and does not exist on `main`.

| Part | Status | Where |
|---|---|---|
| OpenID Connect sign-in, callback and logout routes | built | ADR-0005 |
| Sessions: the principal layer, the extractor, `require_principal()` | built | ADR-0001, ADR-0009 |
| Bearer access tokens for a resource server, with protected resource metadata | built | ADR-0010, ADR-0011 |
| More than one required scope for a resource | planned | ADR-0015 |
| The scopes a caller's token grants, for a policy to decide on (`VerifiedPrincipal::scopes`) | built | ADR-0015 |
| The client a caller's token was issued to, for a policy to tell a person from an app acting for them (`VerifiedPrincipal::client`) | built | ADR-0017 |
| Cedar policy checks, with probes on a policy replacement | built | ADR-0007 |
| Audit: diagnostic and required delivery | built | ADR-0006 |
| Audit: retrying and buffering in the sink | planned | design.md, open questions |
| Authorization server, increments 1 to 5: signing keys, client credentials, authorization code with consent, Client ID Metadata Documents, refresh and revocation | built | #25, authorization-server.md |
| Authorization server, increment 6: the backend-neutral store contract | built | #73 |
| Postgres grant and signing-key stores, behind `postgres` | built | #88 |
| Embedded SQLite grant and signing-key stores, behind `sqlite`, on by default | built | #72, ADR-0019 |
| Durable (SQLite and Postgres) stores for sessions and policies: sessions keyed by the cookie's digest, and the policy store's write side | built | #108, ADR-0021, ADR-0022 |
| A lookup of a person's sessions by issuer and subject, answering digests a host revokes one by one (card P2) | built | #122, ADR-0021 D90 |
| An audited act on the handle that ends every session of a person (`end_sessions`), separate from `revoke_subject` | built | #126, ADR-0020, ADR-0021 D90 |
| Pending logins and pending authorizations in the stores: one pending store every instance shares, so no route needs sticky routing | built | #147, ADR-0021 D93, ADR-0024 |
| Backup: export and import over the store traits (`export`, `import` on the handle), which also moves an instance between backends | built | #109, #128, ADR-0023 |
| An owner task that refreshes each key set | planned | #50, ADR-0018 |
| A registered workload authenticating with a SPIFFE JWT-SVID, for client credentials only | built | #96, ADR-0025 |
| Authorization server, increment 7: certificate-bound tokens | first static-assertion binding slice; certificate authentication and durable public binding deferred | [ADR-0026](docs/adr/0026-certificate-bound-tokens.md) |
| Signing janiform's own tokens with ML-DSA-65, by default for a new key store, or ML-DSA-87 | built | #256, #266, ADR-0027 |
| Accepting another issuer's ML-DSA-65 and ML-DSA-87 access tokens at a resource server | built | #257, ADR-0027 |
| Signing and accepting janiform's own tokens with RS256, which RFC 9068 section 2.1 requires support for | planned | #258 |
| Hybrid post-quantum key exchange for janiform's outbound HTTPS, preferred by default and required where the host selects it | built | #255, ADR-0028, [outbound TLS](docs/runbooks/outbound-tls.md) |
| A management API and admin router | planned | #90, ADR-0020 |
| Every administrative act on the handle names its actor (`Actor`), asserted by the host | built | #143, ADR-0020 D86 |

All five stores (sessions, policies, grants, signing keys, and pending
logins and authorizations) sit behind traits, and janiform ships each in
memory, in an embedded SQLite file behind `sqlite`, and on Postgres
behind `postgres` (ADR-0021 D90, ADR-0024).

**Platforms:** janiform is built and tested on Linux. Native Windows is
not supported yet (#238): the `sqlite` feature, on by default, uses Unix
file permissions. On Windows, use WSL; it has not been tested there.

The repository is public at
[github.com/butterflyskies/janiform](https://github.com/butterflyskies/janiform).

## Documentation

- [`docs/design.md`](docs/design.md): what janiform is for, how the work
  divides between janiform and its host, and where it is headed.
- [Sharing with an audience](docs/sharing-with-an-audience.md): a Cedar
  check for both the sender's right to share and every recipient's right
  to read the same report.
- [`docs/authorization-server.md`](docs/authorization-server.md): the
  design for janiform issuing its own access tokens (#25), with its
  increment plan.
- [`docs/runbooks/`](docs/runbooks/): one runbook per deployment shape,
  starting with
  [several instances on a shared store](docs/runbooks/multi-instance.md).
- [`docs/spec-matrix/`](docs/spec-matrix/): the normative sentences of
  five specs janiform rests on, one row each. Three of the five are
  covered only in part so far, and other specs have no table yet.
  [`docs/spec-validation.md`](docs/spec-validation.md) is the proposal for
  checking decisions against them.
- [`docs/adr/`](docs/adr/): the design decisions, each with its status:
  accepted, or proposed with what of it is built so far.
  Where the design page and an ADR disagree, the ADR is right.
  - [0001](docs/adr/0001-non-rejecting-principal-layer.md): the principal
    layer never rejects and is not an audit point.
  - [0002](docs/adr/0002-pkce-s256-only.md): PKCE uses S256 only.
  - [0003](docs/adr/0003-invariant-led-testing.md): property and
    model-based tests over stated invariants, led by risk.
  - [0004](docs/adr/0004-host-supplied-clock.md): session expiry is judged
    against a host-supplied clock.
  - [0005](docs/adr/0005-oidc-routes-and-login-state.md): OIDC routes,
    login state and cookies.
  - [0006](docs/adr/0006-required-audit-delivery.md): required audit
    delivery at login, callback and logout.
  - [0007](docs/adr/0007-check-and-cedar.md): policy checks with Cedar,
    denying by default and on error.
  - [0008](docs/adr/0008-jwks-refresh-on-unknown-kid.md): refetch the
    signing keys for an unknown key id.
  - [0009](docs/adr/0009-require-principal-for-a-subtree.md): a layer
    that requires a principal for a whole subtree.
  - [0010](docs/adr/0010-bearer-resource-server-mode.md): bearer access
    tokens for a resource server.
  - [0011](docs/adr/0011-resource-metadata-and-bearer-challenge.md):
    protected resource metadata and the bearer challenge.
  - [0012](docs/adr/0012-host-supplied-authorization-server-stores.md):
    authorization-server state lives behind host-supplied stores.
  - [0013](docs/adr/0013-access-token-format-and-audience.md): issued
    access tokens are RFC 9068 JWTs for exactly one resource. RS256,
    which that profile requires support for, is still missing (#258).
  - [0014](docs/adr/0014-signing-key-rotation.md): signing keys rotated
    through the key store with overlap. ADR-0027 replaces its choice of
    Ed25519 only.
  - [0015](docs/adr/0015-host-declared-scopes.md): the host declares its
    scopes; janiform ships none.
  - [0016](docs/adr/0016-client-registration-order.md): pre-registered
    clients first, then Client ID Metadata Documents.
  - [0017](docs/adr/0017-principal-of-an-issued-token.md): an issued
    token names the same principal its session would.
  - [0018](docs/adr/0018-key-set-owner-tasks.md): an owner task refreshes
    each key set.
  - [0019](docs/adr/0019-embedded-sqlite-store.md): an embedded SQLite
    store, for one instance.
  - [0020](docs/adr/0020-management-surface.md): every administrative act
    goes through the handle, names its actor, and is audited.
  - [0021](docs/adr/0021-what-a-shipped-store-keeps.md): what a shipped
    store keeps, and what it loses on purpose.
  - [0022](docs/adr/0022-policy-store-write-side.md): the policy
    store's write side: a replaced set is read at the next check, an
    unreadable store decides nothing, and probes gate the replacements
    made where they are held.
  - [0023](docs/adr/0023-backup-export.md): backup export and import
    over the store traits, the same on every backend, with private keys
    and sessions left out unless asked.
  - [0024](docs/adr/0024-pending-state-in-the-store.md): pending logins
    and pending authorizations in one pending store, with a cap counted
    across the deployment, a lifetime the store enforces, and no start
    on a failed write.
  - [0025](docs/adr/0025-spiffe-workload-identity.md): a registered
    workload authenticates with a SPIFFE JWT-SVID, for client credentials
    only.
  - [0026](docs/adr/0026-certificate-bound-tokens.md): mutual TLS and
    certificate-bound access tokens. Its first slice, binding for static
    clients that use `private_key_jwt`, is built.
  - [0027](docs/adr/0027-signature-algorithms.md): more than one
    signature algorithm for janiform's own tokens, with ML-DSA-65 as the
    default for the first key of an empty store.
  - [0028](docs/adr/0028-outbound-hybrid-tls.md): hybrid key exchange
    for the TLS connections janiform opens, preferred by default, with a
    strict mode for HTTPS.
  - [0029](docs/adr/0029-service-acting-for-a-user.md): a service acts
    for a user by token exchange, with the user as `sub` and the service
    as `act`. Proposed, not built.
- [`docs/operator-stories.md`](docs/operator-stories.md): operator tasks,
  failure and recovery outcomes, and the decisions still needed before
  those outcomes can be promised.
- [`CHANGELOG.md`](CHANGELOG.md): what changed, release by release.

## Building and testing

Run Janiform's tests from a repository checkout with Rust 1.95 or newer.
The crate package omits the local model used by the pending-store tests.

    cargo build

The full suite also exercises sign-in against a real identity provider, a pinned
[Dex](https://dexidp.io/) binary started as a local process. On Linux x86-64:

    export JANIFORM_DEX_BIN="$(scripts/fetch-dex.sh)"
    cargo test --locked

## Contributing

Contributions are welcome: bug reports with a reproduction, tests, fixes,
documentation and review. A report of a security weakness is especially
welcome, even without a fix. See [CONTRIBUTING.md](CONTRIBUTING.md);
automated and AI-assisted contributors should also read
[AGENTS.md](AGENTS.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
