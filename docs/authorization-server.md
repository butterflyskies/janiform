# janiform as an authorization server

This page is the design for janiform issue #25: janiform issues its own
OAuth 2.1 access tokens for its host's MCP resources. It is a proposal.
Nothing on it is built, and like [the design page](design.md) it is design
direction, not a record. The decisions it rests on are proposed as
[ADR-0012](adr/0012-host-supplied-authorization-server-stores.md) to
[ADR-0017](adr/0017-principal-of-an-issued-token.md). Where this page and
an ADR disagree, the ADR is right.

Every choice the maintainer has not yet made is marked **Decision for
review (Dn)**, with a recommendation. The list of them is at the end
([Decisions for review](#decisions-for-review)).

It builds on what `main` has: the OpenID Connect client (`src/oidc.rs`,
ADR-0002, ADR-0005), the host clock (`src/clock.rs`, ADR-0004), required
audit delivery (`src/audit.rs`, ADR-0006), key refresh on an unknown `kid`
(`src/jwks.rs`, ADR-0008) and the bearer validator (`src/bearer.rs`,
ADR-0010). It also builds on #24 part 2, which is in review as janiform#29:
protected resource metadata and the bearer challenge, ADR-0011 (in review,
janiform#29), with `Janiform::resource_server`, `ProtectedResource` and
`ResourceServer`. Names from #29 are not on `main` yet.

Every type, trait and method on this page that is not in `src/` today is
new, and its name is provisional.

## Contents

- [What changes](#what-changes)
- [Components and boundaries](#components-and-boundaries)
- [Host-facing surface](#host-facing-surface)
- [Request flows](#request-flows)
- [Access tokens](#access-tokens)
- [Signing keys and rotation](#signing-keys-and-rotation)
- [The scope declaration](#the-scope-declaration)
- [The stores](#the-stores)
- [Audit](#audit)
- [Security invariants](#security-invariants)
- [Threats considered](#threats-considered)
- [Increment plan](#increment-plan)
- [Decisions for review](#decisions-for-review)
- [What this page does not cover](#what-this-page-does-not-cover)

## What changes

Today janiform has two roles. Toward the company's identity provider it
is an OpenID Connect client: `/login`, `/callback` and `/logout` sign a
person in and create a session. Toward MCP clients it is a resource
server: `bearer_layer` (and, with #29, `resource_server`) accepts access
tokens some other authorization server issued.

With #25 it gains a third role, an authorization server for the host's
own resources, "batteries included". An MCP client registers (or is
registered), sends the user's browser to janiform's `/authorize`, and
redeems a code at janiform's `/token`. Janiform signs the person in
through the same upstream OpenID Connect login (later SAML) and asks for
consent. Janiform never stores a password: the upstream provider remains
the only place a person authenticates.

```
  MCP client ──/authorize──▶ janiform AS ──/login──▶ company SSO (OIDC)
      │                         │  ▲                       │
      │                         │  └──────/callback────────┘
      │◀──code + iss + state────┘ (after consent)
      ├──/token (code, verifier, resource)──▶ janiform AS ──▶ at+jwt, refresh
      └──Authorization: Bearer at+jwt──▶ host's /mcp (janiform's validator)
```

The upstream OpenID Connect client is unchanged in what it checks
(ADR-0005). It gains one thing: a login started by `/authorize` comes back
to the consent step instead of to `/` (D17).

## Components and boundaries

| Component | Owns | Does not |
|---|---|---|
| **Issuer core** | the key ring and its rotation, signing, the published key set, the authorization server metadata document | speak HTTP; it is called by the routes and the validator |
| **Scope declaration** (`Scopes`) | names, descriptions, implications, the closure and `satisfies` | decide policy; scopes say what a client may ask for, Cedar decides each operation |
| **Client registry** | pre-registered clients, and later CIMD resolution and DCR | store secrets in clear |
| **Authorization endpoint** (`/authorize`, consent) | request validation, the pending-request table, the consent page and its answer, code creation | authenticate the person; the upstream login does |
| **Token endpoint** (`/token`) | client authentication, the three grants, issuance | read cookies |
| **Revocation endpoint** (`/revoke`) | RFC 7009 | read cookies |
| **Upstream login** (`src/oidc.rs`) | the OIDC login, unchanged checks | know about clients or scopes |
| **Validator** (`src/bearer.rs`) | ADR-0010's checks, ADR-0011's challenge, now also for janiform's own tokens with an in-process key source | issue anything |
| **Stores** (host) | durable state: grants, codes, refresh tokens, consents, keys | decide anything |

The host supplies what only it can: storage (`GrantStore`,
`SigningKeyStore`, ADR-0012), the scope declaration (ADR-0015), the
pre-registered clients (ADR-0016), the lifetimes, the clock, the audit
sink, and optionally a consent renderer (D14). Janiform owns the protocol,
the order of checks, issuance, rotation and the audit records of its own
decisions. As elsewhere, no OAuth or OIDC type appears in the
application-facing API: handlers still receive a `Principal`.

**Where things are mounted** (**Decision for review (D19)**). The
authorization server has one issuer, an `https` URL the host configures.
Its endpoints are fixed paths under the issuer (`{issuer}/authorize`,
`{issuer}/consent`, `{issuer}/token`, `{issuer}/revoke`, `{issuer}/jwks`),
so the host nests the router at the issuer's path, and the metadata
router, which janiform builds at the RFC 8414 section 3.1 location for
that issuer, at the origin's root. The issuer must share its origin with
`ProviderConfig::redirect_url`, because the session and pending-request
cookies are `__Host-` cookies (ADR-0005). Recommendation: as stated;
janiform derives every URL from the issuer and checks the origin at
build time.

## Host-facing surface

This is the outline AGENTS.md section 5.1 asks for before code. Every name
here is new and provisional. `Janiform::new` does not change (AGENTS.md
section 5.4); the authorization server arrives as a `with_*` builder.

```rust
// New. Validated at construction (ADR-0015).
let scopes = Scopes::new([
    Scope::new("notes:read", "Read your notes").advertised(),
    Scope::new("notes:write", "Create and change your notes").implies(["notes:read"]),
])?
.with_default(["notes:read"]);

// New. Pre-registered clients (ADR-0016). Secrets are given as SHA-256
// digests of 256-bit random secrets.
let clients = Clients::new([
    Client::public("desktop-mcp", ["http://127.0.0.1/callback"]),
    Client::service("nightly-indexer", indexer_secret_digest)
        .scopes(["notes:read"])
        .resources(["https://app.example.com/mcp"]),
])?;

// New. #[non_exhaustive], built by `new` and `with_*` like ProviderConfig.
let server = AuthorizationServerConfig::new(
    "https://app.example.com/oauth",      // issuer
    ["https://app.example.com/mcp"],      // the resources it issues for
)
.with_access_token_ttl(Duration::from_secs(300));

let jf = Janiform::new(config, sessions, audit)?
    .with_clock(clock)
    .with_authorization_server(server, scopes, clients, grants, keys)?; // new

let resource = ProtectedResource::new("https://app.example.com/mcp")   // #29
    .with_scope("notes:read");
let rs = jf.resource_server(&resource).await?;                         // #29
let mcp = Router::new()
    .nest_service("/mcp", mcp_service())
    .route_layer(require_principal())
    .layer(rs.layer());
let app = Router::new()
    .merge(rs.metadata())                                               // #29
    .merge(jf.authorization_server_metadata()?)                         // new
    .nest("/oauth", jf.authorization_server_routes().await?)            // new
    .nest("/auth", jf.routes().await?)
    .merge(mcp);
```

- `with_authorization_server` validates the configuration (zero
  lifetimes, a resource that fails ADR-0010's `check_resource`, an issuer
  that is not `https`, an issuer whose origin differs from the redirect
  URL's) and fails with a `ConfigError` variant; `ConfigError` is
  `#[non_exhaustive]`, so new variants are not a break.
- **`resource_server` with an authorization server configured**
  (**Decision for review (D22)**): the resource must be one the
  authorization server issues for; the validator checks `iss` against
  the authorization server's issuer and reads keys from the key ring in
  process, with no discovery; the protected resource metadata names that
  issuer in `authorization_servers` (ADR-0011 names
  `ProviderConfig::issuer_url` there today); and the principal follows
  ADR-0017. Recommendation: this, so a host has one entry point for a
  resource and cannot point clients at one issuer while validating
  another's tokens.
- **No public mint function** (**Decision for review (D26)**). Nothing
  lets the host create a token outside the grants. Increment 1 tests
  issuance from inside the crate (AGENTS.md section 5.2, unit tests that
  need crate internals). Recommendation: keep it so; a mint function
  would be a path around consent and audit.

## Request flows

Statuses below are baselines. Under `AuditMode::Required`, a failed write
at one of the new audit points lets `OnAuditFailure::Reject(status)`
replace them, as at login (ADR-0006; see [Audit](#audit)).

### Client credentials (increment 2)

For a pre-registered service account (RFC 6749 section 4.4). No browser,
no consent, no refresh token.

`POST {issuer}/token` with `grant_type=client_credentials`, `resource`,
and optionally `scope`. Checks, in order:

1. The client authenticates with `client_secret_basic` or
   `client_secret_post`, not both, and is a registered service account:
   SHA-256 of the presented secret equals the stored digest, compared in
   constant time. Otherwise `invalid_client` (401 with a `Basic`
   challenge when Basic was used, RFC 6749 section 5.2).
2. The client is registered for `client_credentials`; otherwise
   `unauthorized_client`.
3. Exactly one `resource`, one the authorization server issues for and
   the client is allowed; otherwise `invalid_target` (RFC 8707 section 2;
   D7, D23).
4. Every requested scope is declared (`invalid_scope`, D10) and within the
   client's allowed scopes (`invalid_scope`). No `scope` gives the
   client's allowed set intersected with the declared default (D9).
5. Issue: `sub` = `client_id`, no `jf_idp` claim (ADR-0017).

The response is RFC 6749 section 5.1 JSON (`access_token`, `token_type`
`Bearer`, `expires_in`, `scope`) with `Cache-Control: no-store`. An error
carries the RFC 6749 error code and no `error_description`: responses
carry no detail, which goes to `tracing` at `debug` (AGENTS.md section
5.3).

### Authorization code with PKCE, upstream login and consent (increment 3)

**`GET {issuer}/authorize`.** Checks, in order. The first two are answered
on janiform's own error page (400, no detail), never by a redirect,
because the redirect target is not yet trusted (RFC 6749 section
4.1.2.1):

1. `client_id` names a known client (pre-registered; later CIMD).
2. `redirect_uri` is present and equals one of the client's registered
   URIs, as a string, except the port of a loopback IP literal (D16).

From here on, a refusal redirects to that URI with `error`, the request's
`state` verbatim, and `iss` (RFC 9207 section 2):

3. `response_type` is `code`; otherwise `unsupported_response_type`.
4. `code_challenge` is present, is 43 base64url characters, and
   `code_challenge_method` is `S256`. A missing method is refused, since
   RFC 7636 would read it as `plain`; there is no setting for `plain`
   (ADR-0002, extended to the server side). Otherwise `invalid_request`.
5. Exactly one `resource`, one the authorization server issues for;
   otherwise `invalid_target` (D7).
6. Every requested scope is declared; otherwise `invalid_scope` (D10). No
   `scope` gives the declared default (D9).

The request is then held as a pending authorization in a bounded
in-process table (D3), keyed by a 256-bit random id, bound to the browser
by a `__Host-janiform_authorize` cookie with the attributes of ADR-0005,
and alive for `LOGIN_TTL`. The table has a bound like
`MAX_PENDING_LOGINS`, never evicts a live entry early, and answers 503
when full.

**Who is signing in.** If the request carries a live janiform session
cookie, its principal is used (**Decision for review (D18)**;
recommendation: yes, it is the same person on the same origin;
`prompt=login` and `max_age` are not supported at first). Otherwise
janiform starts the upstream login itself, through the same `Oidc` code
path as `/login`, with the pending authorization id recorded in the
pending login (`Pending` in `src/oidc.rs` gains a field). The callback
runs ADR-0005's checks unchanged, creates the session as today, and,
finding the id, redirects to `{issuer}/consent` instead of `AFTER_AUTH`
(**Decision for review (D17)**). The continuation is an id janiform made
and holds, never a URL from the request, so this is not the `return_to`
ADR-0005 deferred as an open redirect. Recommendation: build it in
increment 3 and amend ADR-0005's "After login and logout the browser is
redirected to `/`" in the same PR.

Today `Janiform::routes()` builds a new `Oidc` on every call (`src/lib.rs`),
each with its own pending-login table. The callback that completes an
authorization's login must be the instance that started it, so the
handle has to build one `Oidc` and share it between `routes()` and the
authorization server routes. That is an internal change in increment 3.

**`GET {issuer}/consent`** renders the consent page for the pending
authorization named by the cookie, for the principal of the live
session. The page shows the client (its name, how it was registered, the
redirect URI's host, a warning for a localhost-only client), the resource,
and each requested scope with its description and the scopes it implies.
It carries a form whose hidden token is the pending id. The response
sets `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options:
DENY`, `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

**Consent theming** (**Decision for review (D14)**). Janiform renders a
plain default page, with every string HTML-escaped. A host may supply a
`ConsentRenderer` (new trait) that receives the scope declaration's
entries for this request, a view of the client, the resource and the form
fields janiform requires, and returns HTML; escaping is then the host's
job, and the rustdoc says so. Janiform sets the headers above whoever
renders. No template engine. Recommendation: as stated, the scope note's
default.

**Remembered consent** (**Decision for review (D13)**). Recommendation:
none in increment 3; every authorization shows the page. Later, consent
may be remembered per principal, client and resource, for pre-registered
clients only, and skipped when the requested scopes are within the
remembered ones.

**`POST {issuer}/consent`** with `decision=allow|deny` and the form
token. Checks, in order:

1. `Origin`, when present, is the issuer's origin; otherwise 403, nothing
   changes (as logout, ADR-0005).
2. The form token equals the `__Host-janiform_authorize` cookie.
3. The pending authorization is in the table, and is removed on first use.
4. It is younger than `LOGIN_TTL` on the host clock.
5. The request carries a live session whose principal is the one the
   pending authorization was shown to.

Failures 1 to 5 answer 400 on janiform's error page (403 for 1). On
`deny`, the browser is redirected with `error=access_denied`, `state` and
`iss`. On `allow`: the audit record is written, then a code is created
(256-bit random, 60 s default lifetime, D6) and stored as its digest with
the client, redirect URI, code challenge, principal, granted scopes and
resource, and the browser is redirected to the redirect URI with `code`,
`state` and `iss`. A code is never issued from a `GET`.

**`POST {issuer}/token` with `grant_type=authorization_code`.** Checks, in
order:

1. Client authentication: a confidential client as above; a public client
   by `client_id` alone. Otherwise `invalid_client`.
2. `take_code(digest)` (ADR-0012), which removes the code atomically.
   `Unknown`: `invalid_grant`. `Redeemed { grant }`: the grant is revoked
   (RFC 6749 section 4.1.2), and the answer is `invalid_grant`.
3. The code was issued to this client; otherwise `invalid_grant`.
4. `redirect_uri` is present and equals the code's (RFC 6749 section
   4.1.3); otherwise `invalid_grant`.
5. The host clock is before the code's expiry; the code is dead at it.
6. `BASE64URL(SHA256(code_verifier))` equals the stored challenge,
   compared in constant time, with a verifier of 43 to 128 characters of
   RFC 7636's alphabet; otherwise `invalid_grant`.
7. `resource`, if present, equals the code's; otherwise `invalid_target`.
8. Issue the access token, and a refresh token if the client is
   registered for the `refresh_token` grant (D11). The grant (with its
   first refresh token) is stored before the response is sent.

Taking the code before the other checks means a stolen code presented by
the wrong client is spent. It was compromised already, and taking first
is what makes redemption single-use without a second round trip to the
store.

### Refresh with rotation (increment 4)

`POST {issuer}/token` with `grant_type=refresh_token`. Every refresh
rotates, for public and confidential clients alike (**Decision for review
(D11)**; the MCP specification requires rotation for public clients,
citing the OAuth 2.1 draft, section 4.3.1).

1. Client authentication, as above.
2. The refresh token's digest is read. Unknown, expired, of a revoked
   grant, or of another client: `invalid_grant`.
3. A used token: the grant is revoked, `invalid_grant`, audit reason
   `refresh_reused`.
4. `scope`, if present, is within the grant's scopes; `resource`, if
   present, is the grant's; otherwise `invalid_scope` or `invalid_target`.
   A refresh never widens a grant.
5. The audit record is written, then `rotate_refresh(presented, next,
   now)`. `Rotated`: issue the access token and `next`. `Reused` (another
   request rotated between 2 and 5): the store has revoked the grant;
   `invalid_grant`, and a second record (`Rejected`, `refresh_reused`),
   as the callback writes a second record when its save fails
   (ADR-0006).

There is no grace window for a retried refresh (recommendation in D11): a
client that loses the response to a refresh and retries with the old
token loses the grant and signs in again. A refresh token expires at the
earlier of its own lifetime (default 7 days) and the grant's absolute
lifetime (default 30 days, D6).

### Revocation (increment 4)

`POST {issuer}/revoke` (RFC 7009) with `token` and optionally
`token_type_hint`. The client authenticates as at the token endpoint.

- A refresh token of this client: its grant is revoked, with every
  refresh token in it.
- A refresh token of another client, an unknown token, or garbage: no
  change.
- An access token (**Decision for review (D12)**): recommendation, no
  change. It stays valid until `exp` at every validator, including
  janiform's, which consults no store per request (D24). RFC 7009
  section 2 says implementations MUST support revoking refresh tokens and
  SHOULD support revoking access tokens, so this recommendation departs
  from a SHOULD; the short access token lifetime is the bound. The
  alternative, a grant reference in the token and a store read on every
  bearer request, can come later.

The answer is 200 with an empty body in every case above (RFC 7009
section 2.2), so the endpoint does not reveal whether a token existed.
An unauthenticated confidential client gets `invalid_client`.

A host can also revoke every grant of a principal (`revoke_subject`, new),
for example when the company deprovisions a person; see
[Threats](#threats-considered).

## Access tokens

ADR-0013 records this. Header and claims, exactly:

| Part | Member | Value |
|---|---|---|
| header | `alg` | `EdDSA` (ADR-0014) |
| header | `typ` | `at+jwt` (RFC 9068 section 2.1; RFC 8725 section 3.11) |
| header | `kid` | RFC 7638 thumbprint of the Current key |
| claims | `iss` | the authorization server's issuer, verbatim |
| claims | `sub` | the upstream subject, or the `client_id` for a service (ADR-0017) |
| claims | `aud` | one string: the resource the request named (RFC 8707) |
| claims | `client_id` | the client the token was issued to |
| claims | `scope` | granted names, space-separated, not expanded (D8) |
| claims | `iat` | host clock at issuance, whole seconds |
| claims | `exp` | `iat` + access token lifetime |
| claims | `jti` | 16 random bytes, base64url |
| claims | `jf_idp` | user tokens only: the upstream issuer (ADR-0017) |

No `nbf`, `crit`, `cty`, `auth_time`, `acr`, `amr` or personal data
(name, email). RFC 9068 section 2.2 requires `iss`, `exp`, `aud`, `sub`,
`client_id`, `iat` and `jti`.

**Lifetimes are host settings** on `AuthorizationServerConfig`, each with
a default and each refused at zero (**Decision for review (D6)**):

| Lifetime | Default |
|---|---|
| access token | 5 minutes |
| authorization code | 60 seconds (RFC 6749 section 4.1.2 recommends at most 10 minutes) |
| pending authorization (browser leg) | `LOGIN_TTL`, 10 minutes |
| refresh token | 7 days |
| grant, absolute | 30 days |
| key rotation period | 30 days |
| key publish lead | 1 hour |

The defaults are the proposal; the maintainer may prefer others. The
Retired window of a key is the access token lifetime and cannot be set
below it.

**How the validator sees them.** With an authorization server configured,
`resource_server` (D22) builds the validator of `src/bearer.rs` with:
`issuer` set to the authorization server's issuer; a key source that is
the key ring, cached behind an `ArcSwap` as `KeySet` is, instead of a
`jwks_uri`; and the principal mapping of ADR-0017. ADR-0010's checks run
unchanged, in order, then ADR-0011's scope check with
`Scopes::satisfies` (ADR-0015), then the `jf_idp` check (ADR-0017, new
refusal tag `upstream`). `KeySet` today holds a `JsonWebKeySetUrl` and
fetches over HTTP (`src/jwks.rs`); it gains a second source kind,
internal, whose refresh re-reads the key store.

## Signing keys and rotation

ADR-0014 records this.

- **Algorithm** (**Decision for review (D4)**): Ed25519 only, signed
  through openidconnect's `CoreEdDsaPrivateSigningKey`, which the test
  provider already uses (`tests/common/fake_idp.rs`). No new dependency.
  RSA or ECDSA signing through `rsa` or `p256` would reopen the two
  advisory ignores in `deny.toml`, each of which rests on janiform doing
  no private-key operation with those crates.
- **States**: Next (published, not signing; at most one), Current
  (published, signing; exactly one), Retired (published until
  `retired_at` + access token lifetime). The ring has a generation number.
- **The published key set** (`GET {issuer}/jwks`) holds the public half
  of every Next, Current and Retired key: `kty` `OKP`, `crv` `Ed25519`,
  `x`, `use` `sig`, `alg` `EdDSA`, `kid`. Never `d`. During a rotation it
  holds up to three keys: the Retired one tokens may still carry, the
  Current one, and the Next one.
- **Key material**: the ring stores each private key as its 32-byte
  Ed25519 seed. Generating one moves the PKCS#8 wrapper `ed25519_pem` from
  `tests/common/fake_idp.rs` into `src`: a random seed behind the fixed
  16-byte DER prefix of an Ed25519 private key, as PEM, which
  `CoreEdDsaPrivateSigningKey::from_ed25519_pem` reads. `rand` and
  `base64` are already dependencies.
- **The signer holds no ring.** Before each signing it reads the ring
  from the store (`load()`): one key store read per issuance, that is per
  `/token` request that issues a token, and none per bearer validation
  (D24). A failed read fails the request (ADR-0012); there is no cached
  ring to fall back to. So a rotation by any instance, by the clock or by
  the host, reaches every instance's next issuance.
- **The first key.** When `load()` finds no key (a store never written,
  generation 0), the signer creates one and writes it as Current with
  `replace(0, ring)`. A signer whose write conflicts uses the ring that
  won, so instances racing on an empty store produce exactly one key.
  The first key has no publish lead: there is no earlier key for it to
  overlap. Until then the published key set is empty.
- **Rotation is lazy**, at issuance, with compare-and-set on the store
  (**Decision for review (D5)**): a Next key is created a publish lead
  before the rotation period ends; at the end, Next becomes Current and
  Current becomes Retired; expired Retired keys are dropped. Two
  instances racing write one ring; the loser uses the ring that won. The
  host may also rotate at once (`rotate_signing_key(compromised)`, new);
  with `compromised` the Current key is dropped instead of retired.
  Because every signing starts from `load()`, an instance other than the
  one the host called signs with the new key from its next issuance; it
  does not wait for its own clock rule.
- **Janiform's own validator** reloads the ring from the store on an
  unknown `kid`, under ADR-0008's rules: reject-only precheck first, at
  most once per interval on the host clock, one reload at a time, the
  reload replaces the cache. Every instance sharing the store accepts a
  new key from its first token, unless an attacker has spent that
  instance's interval with forged unknown-`kid` tokens, which ADR-0010
  already accepts as a bound.
- **A remote validator** (another process, `bearer_layer` over HTTP)
  sees the key set only through ADR-0008's refetch. The Retired window is
  what keeps live tokens verifiable after it refetches for a new key.
  Remote validation of janiform's tokens needs RFC 8414 discovery in
  `bearer_layer`, which today reads only OpenID Connect discovery
  (ADR-0010, Consequences); that is follow-up work, not in the increments
  below.

## The scope declaration

ADR-0015 records this.

```rust
// New, provisional.
pub struct Scope { /* name, description, implies, advertised */ }
impl Scope {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self;
    pub fn implies<I: IntoIterator<Item = S>, S: Into<String>>(self, names: I) -> Self;
    pub fn advertised(self) -> Self;
}
pub struct Scopes { /* validated; no public constructor besides new */ }
impl Scopes {
    pub fn new(entries: impl IntoIterator<Item = Scope>) -> Result<Self, ScopeError>;
    pub fn with_default<I: IntoIterator<Item = S>, S: Into<String>>(self, names: I) -> Result<Self, ScopeError>;
    pub fn satisfies(&self, granted: &[&str], required: &[&str]) -> bool;
}
```

- **Validation**: names are RFC 6749 section 3.3 `scope-token`s, each
  declared once; implied names and defaults are declared; no cycles;
  `offline_access` is refused, as ADR-0011 refuses it.
- **Semantics**: the closure of a set adds everything reachable through
  `implies`. `G` satisfies `R` exactly when `R` is within the closure of
  `G`. An undeclared name in `granted` grants nothing.
- **Readers**: the consent page (descriptions, and implied scopes under
  each); the token endpoint (unknown names refused, D10; no scope granted
  outside the declaration; defaults for an empty request, D9); the
  authorization server metadata (`scopes_supported`: every name); the
  protected resource metadata (`scopes_supported`: the advertised names);
  the challenge and the 403 of ADR-0011 (the required scope, now checked
  with `satisfies`).
- **Tokens carry granted names unexpanded** (D8), so a narrowed hierarchy
  applies to tokens already issued.

## The stores

ADR-0012 records this (**Decision for review (D2)**: two traits; **D3**:
the browser leg in process). Both traits follow the existing seams:
`Send + Sync + 'static`, methods returning `BoxFut`, held as
`Arc<dyn ...>`, added to `tests/dyn_compat.rs`.

`GrantStore` (new). Tokens and codes appear only as `TokenDigest`, the
SHA-256 of the token.

| Operation | Atomicity required |
|---|---|
| `put_code(CodeRecord)` | none beyond a single write |
| `take_code(digest, now) -> Fresh(CodeRecord) \| Redeemed { grant } \| Unknown` | linearizable remove: at most one caller gets `Fresh`; a tombstone naming the grant lives until the code's expiry |
| `put_grant(GrantRecord, RefreshRecord)` | grant and first refresh token together |
| `refresh(digest) -> Option<RefreshView>` | a read, used for the early checks |
| `rotate_refresh(presented, next, now) -> Rotated(grant) \| Reused { grant } \| Unknown` | one step: if `presented` is current, unused, unexpired and the grant live, mark it used and make `next` current; if it is a used token of a live grant, revoke the grant in the same step |
| `revoke_grant(grant)` | after `Ok`, no rotation of that grant succeeds |
| `revoke_subject(issuer, subject)` | every grant of that principal, as `revoke_grant` |
| `consent` / `put_consent` / `revoke_consent` | only with D13's remembered consent |

`SigningKeyStore` (new):

| Operation | Atomicity required |
|---|---|
| `load() -> KeyRing` | a consistent snapshot; a store never written returns the empty ring, generation 0. Called before every signing |
| `replace(expected_generation, KeyRing) -> Replaced \| Conflict` | compare-and-set on the generation |

`KeyRing` and its keys have redacted `Debug` impls, as `SessionId` and
`ProviderConfig` do. `MemoryGrantStore` and `MemorySigningKeyStore` hold
everything under one `Mutex` each, every critical section a single
operation, recovering from poisoning as `MemorySessionStore` does. A SQL
store can meet the contract with a transaction around a conditional
`UPDATE ... WHERE used = false` and a check of the affected row count.

Pre-registered clients are a value, not a store (ADR-0016, D15). The
pending-authorization table is in process (D3).

## Audit

`AuditPoint` and `AuditRecord` are `#[non_exhaustive]` (`src/audit.rs`),
so new points and fields are not breaks. Proposed (**Decision for review
(D27)**): new points `Authorize` (the consent answer), `Token` (every
token request outcome, each grant) and `Revoke`; and new optional record
fields `client_id`, `grant_type`, `scope` and `resource`. A record never
carries a code, a token, a digest, a secret or a key id. Each new point
is an HTTP route, so `OnAuditFailure` decides on a failed write, as at
login. Write order, so that `Reject` can always prevent what it rejects
(ADR-0006):

- **Consent allow**: validate, write, then create the code. On `Reject`,
  no code and no redirect with one.
- **Token, authorization code**: take the code (the code is spent either
  way, as the callback's pending login is), validate, write, then store
  the grant and answer. On `Reject`, no grant and no token.
- **Token, client credentials**: validate, write, then answer.
- **Token, refresh**: validate, write, then rotate. If the rotation finds
  reuse, a second record follows.
- **Revoke**: revoke, then write, as logout does: a failing sink cannot
  keep a grant alive.

Refusals are audited with stable reason tags (`invalid_client`,
`invalid_grant`, `invalid_scope`, `invalid_target`, `code_reused`,
`refresh_reused`, `consent_forged`, `pending_expired`, ...), which hosts
will match on (AGENTS.md invariant 12). Key rotation is logged at `info`
with counts and the generation, not audited (ADR-0014).

## Security invariants

Each is stated so that a test can fail it, in the manner of ADR-0003.
"Refused" means no token, no code and no stored state.

**Tokens**

1. Every token janiform issues has exactly the header and claims in the
   table in [Access tokens](#access-tokens), and is a compact JWS.
2. Every token janiform issues is accepted by janiform's own validator
   for its resource and yields the principal ADR-0017 names; it is
   refused, with tag `audience`, for every other configured resource.
3. A token that differs from an issued one in exactly one of: `typ`,
   `alg`, `kid` (to an unpublished one), `iss`, `aud`, `exp` (to the host
   clock or earlier), `sub` (empty), `jf_idp` (another value), one
   signature byte, or the signing key (an unpublished one), is refused
   with ADR-0010's or ADR-0017's tag for that check.
4. `aud` is exactly the one resource the request named, verbatim, and
   that resource is configured. A request with none, several or an
   unconfigured one is refused with `invalid_target`.
5. `exp − iat` equals the configured access token lifetime, and `iat` is
   the host clock at issuance.
6. A token's scope is within the declaration, within what the client may
   have, and within what was requested (or the default); a refreshed
   token's scope is within the grant's.

**Keys**

7. No published key carries a private member, and no `Debug` output of a
   key or ring contains private key bytes.
8. At every instant exactly one key signs, and it is in the published set.
9. A key is published from before its first signature until at least the
   last `exp` of a token it signed, unless the host rotated it as
   compromised.
10. Concurrent rotations on one store produce one ring; two Current keys
    never coexist across instances. Concurrent first issuances on an
    empty store create exactly one key. Once a rotation through any
    handle sharing the store has returned, by the clock rule or by
    `rotate_signing_key`, no issuance begun later through any handle
    signs with the key it retired or dropped.

**Codes**

11. A code is redeemed at most once, under any concurrency; a second
    redemption revokes the grant the first produced.
12. A code is redeemed only by its client, with its redirect URI, for its
    resource, with a verifier whose S256 hash is its challenge, before its
    expiry on the host clock. The checks run in the order listed in
    [Request flows](#authorization-code-with-pkce-upstream-login-and-consent-increment-3),
    and each position is tested.
13. Codes, refresh tokens and pending-authorization ids are 256 bits from
    a CSPRNG. Codes and refresh tokens reach the store only as SHA-256
    digests. None of them, nor a client secret or an access token,
    appears in a log line, an audit record, an error, a response body
    other than the one that hands it to its client, or a `Debug` output.

**Authorization endpoint**

14. The browser is redirected to a client only at a URI registered for
    that client (exact, except a loopback IP literal's port). An unknown
    client or unregistered redirect URI gets janiform's error page,
    never a redirect.
15. Every authorization response to a client, code or error, carries
    `iss` equal to the issuer and the request's `state` verbatim.
16. A request without `code_challenge`, or with a method other than
    `S256`, or with no method, is refused. No setting changes this.
17. A code is issued only by a `POST` to the consent route from the
    issuer's origin (or with no `Origin`), carrying a form token equal to
    this browser's `__Host-janiform_authorize` cookie, for a pending
    authorization that is unused and unexpired, from a live session of
    the principal the page was shown to.
18. The consent page is never framed (`frame-ancestors 'none'`,
    `X-Frame-Options: DENY`), and the default page escapes every string
    that came from a client.
19. The principal in a code is the one the upstream login or the live
    session authenticated, never a value from the request.

**Refresh and revocation**

20. A refresh token is used at most once, under any concurrency.
    Presenting a used one revokes its grant; no later refresh of that
    grant succeeds.
21. A revoked or expired grant never yields a token again.
22. `/revoke` answers alike for a token that exists and one that does
    not, and changes only grants of the authenticated client.

**Clients**

23. Client secrets are compared as SHA-256 digests in constant time;
    client credentials are issued only to a confidential client registered
    for that grant; its token's `sub` is its `client_id` and it carries no
    `jf_idp`.
24. Every user token carries `jf_idp`, and every client token does not.

**Time, transport and audit**

25. The host clock is the only source of time for every check and stamp
    above (ADR-0004).
26. Token and revocation responses carry `Cache-Control: no-store`; no
    token or code is ever placed in a URL fragment, and no access or
    refresh token in any URL.
27. The token and revocation endpoints never read a cookie.
28. Under `AuditMode::Required` with `Reject`, a rejected consent leaves
    no code, a rejected token request leaves no grant and returns no
    token, and a rejected revocation has still revoked.

## Threats considered

- **Authorization code injection.** An attacker splices a code issued to
  someone else into a client's callback. PKCE S256 binds the code to the
  verifier of the session that asked for it (invariants 12, 16); the
  code is bound to its client and redirect URI (12).
- **Code interception and replay.** Codes are single-use under
  concurrency, short-lived, and their reuse revokes the grant (11).
- **Mix-up.** A client that talks to several authorization servers is
  tricked into sending janiform's code elsewhere, or another server's
  code to janiform. Every response carries `iss` (RFC 9207, invariant
  15), and the metadata says so with
  `authorization_response_iss_parameter_supported: true`. The issuer is
  distinct from the upstream provider's.
- **Token replay across resources.** A token for one resource used at
  another. One audience per token (4), compared verbatim by every
  janiform validator (2), and ADR-0010's refusal of a missing resource.
- **Token confusion.** Janiform issues no ID tokens; its access tokens
  carry `typ: at+jwt`, which ADR-0010 requires.
- **Refresh token theft and reuse.** Rotation on every use, reuse
  revoking the family (20), digests in the store (13). The access tokens
  already issued live until `exp` (D12, D24).
- **Open redirect.** Exact redirect matching (14); errors before the
  redirect is trusted go to janiform's own page; the upstream login's
  continuation is an id janiform holds, never a URL (D17); no
  `return_to`.
- **Consent bypass.** Login CSRF into consent, a forged consent `POST`,
  clickjacking the allow button, or a `GET` that issues a code: the
  origin check, the cookie-bound form token, single use, the frame
  headers, and no code from a `GET` (17, 18). Remembered consent, if
  adopted, is restricted to pre-registered clients (D13).
- **Client impersonation.** A malicious app claims a well-known client's
  name. Pre-registered clients are the host's own; CIMD names are shown
  as the client's claim with the redirect host and a localhost warning
  (ADR-0016). A loopback redirect can be served by any local process,
  which no registration method prevents.
- **Clock skew through the host clock.** Every time decision reads the
  host clock (25), with no skew allowance (ADR-0010). A host clock ahead
  of a resource server's lengthens tokens' life there by the difference;
  one behind shortens it. A host clock that steps back extends codes,
  pending authorizations and refresh tokens by the step, as it extends
  sessions (ADR-0004), and rotation sees keys as younger. The host keeps
  its clock right; tests pin every boundary with `ManualClock`.
- **Upstream deprovisioning.** Janiform keeps no upstream refresh token,
  so a grant outlives the person's upstream account. Bounded by the
  grant's absolute lifetime, and by `revoke_subject` for a host that
  learns of a departure.
- **Store compromise.** Read access yields digests, not tokens or codes.
  It does yield private signing keys from the key store, which is why the
  key store is a separate trait (D2) a host can back with a secret
  manager.
- **Key compromise.** `rotate_signing_key(compromised)` stops every
  instance signing with the key from its next issuance (invariant 10), and
  stops janiform's validators accepting it at their next reload; remote
  validators stop at their next refetch.
- **Denial of service.** The pending-authorization table is bounded (as
  ADR-0005's), and hosts facing the internet rate-limit `/authorize` as
  they should `/login`. The token endpoint's work per request is a hash,
  a grant store read for the grants that have one and, when it issues, a
  key store read. Forged unknown-`kid` tokens are bounded by ADR-0008's
  interval. CIMD fetches are bounded in time, size and rate (increment 5).
- **Server-side request forgery** through CIMD: increment 5 (ADR-0016).
- **Subject collision** between a service account's `client_id` and an
  upstream subject: janiform's validator tells them apart by `jf_idp`
  (ADR-0017, invariant 24); for third-party resource servers, the host
  chooses service-account ids that cannot collide.

## Increment plan

Each increment is its own PR. Each starts with its invariants and
red tests (ADR-0003), records a mutant per invariant in the model test's
module doc, adds `CHANGELOG.md` entries, and amends the ADRs it changes.

**1. Issuer core, no endpoints.** `Scopes`, `SigningKeyStore` and
`MemorySigningKeyStore`, `AuthorizationServerConfig`,
`with_authorization_server` (with the stores and clients it will need,
or only the parts this increment uses), the key ring and lazy rotation,
the published key set, at+jwt issuance (crate-internal), the
authorization server metadata document as a value, and `resource_server`
validating janiform's own tokens (D22). Key generation from a 32-byte
seed, with the PKCS#8 wrapper moved from `tests/common/fake_idp.rs` into
`src` (ADR-0014), and the signer's `load()` before each signing.
Prerequisite: #29 (`resource_server`, ADR-0011) merged to `main`, since
the validator half extends it. Tests prove:
- the round trip (invariants 1, 2, 5, 24) for random subjects, clients,
  scopes, resources and clock values, through a router with the real
  layer;
- one field off (3), each refused with the right tag;
- rotation (7 to 10) by a model test of random rotate, issue, verify and
  clock steps against a three-state model, with two handles sharing one
  memory store to stand for two instances; the steps include
  `rotate_signing_key`, with and without `compromised`, through either
  handle, and after each one the test asserts that no later issuance
  from either handle carries the retired or dropped key's `kid`;
- the first key: both handles issue concurrently on an empty memory
  store, and the store then holds exactly one key, which signed both
  tokens;
- `Scopes` validation and `satisfies` against a model closure;
- the metadata: `issuer` verbatim, `code_challenge_methods_supported`
  `["S256"]`, `scopes_supported` the declared names,
  `authorization_response_iss_parameter_supported` `true`, and no
  endpoint listed before it exists;
- `cargo deny check` passes with no new ignore.

**2. Client credentials.** Pre-registered clients, `/token` for
`client_credentials`, `/jwks`, the metadata route, the `Token` audit
point. Tests prove invariants 4, 6, 23, 26, 27 and the token half of 28,
with a model test over random token requests (client, secret, method,
both methods, grant type, scopes, resources), and end to end: a token
from `/token` opens `/mcp` through the real layer; a log-capture test
that no secret or token appears in any event.

**3. Authorization code.** `/authorize`, the pending table, the upstream
continuation (D17) and the shared `Oidc`, the consent page and renderer
trait, the consent `POST`, codes in `GrantStore`, code redemption, RFC
9207 `iss`, the `Authorize` audit point; ADR-0005 amended. Tests prove
invariants 11 to 19: a model test of authorization sequences (valid and
invalid clients, redirects, challenges, resources, scopes; sessions live
or not; consent allowed, denied, forged, replayed, late; codes redeemed
right, twice, concurrently, late, by the wrong client, with the wrong
verifier, redirect or resource); a property that every `Location` from
`/authorize` and `/consent` is a registered redirect URI or janiform's own
login or consent route; positive flows against Dex as the upstream,
negatives from the controlled provider, each beside a control that
succeeds.

**4. Refresh, grants and revocation.** `refresh_token` grant with
rotation, `/revoke`, `revoke_subject`, the `Revoke` audit point, the
`GrantStore` contract tests a host can run. Tests prove invariants 20 to
22 and the rest of 28: a model test of grant families (refresh with the
current or an old token, revoke either token kind, clock steps), and
concurrency tests in which N refreshes of one token race and exactly one
succeeds and the grant is then revoked.

**5. Client registration.** CIMD first (fetch, SSRF bounds, cache,
consent display); DCR as its own PR only if a named client needs it
(D15).

## Decisions for review

Each has a recommendation; the ADR or section named holds the reasoning.

| # | Question | Recommendation | Where |
|---|---|---|---|
| D1 | Which principal does an issued token name? | The same principal as the person's session (upstream subject and issuer, via a signed `jf_idp` claim); the authorization server's issuer for service accounts | ADR-0017 |
| D2 | One store trait or two? | Two: `GrantStore` and `SigningKeyStore` | ADR-0012 |
| D3 | Where does the browser leg's state live? | In process, bounded, cookie-bound, like pending logins; codes and grants in the store | ADR-0012 |
| D4 | Signing algorithm | Ed25519 only, through openidconnect's existing signer | ADR-0014 |
| D5 | Who rotates keys? | Janiform, lazily at issuance on the ring read from the store, compare-and-set; plus a host call for immediate rotation, seen by every instance's next issuance | ADR-0014 |
| D6 | Default lifetimes | Access 5 min, code 60 s, refresh 7 d, grant 30 d, rotation 30 d, publish lead 1 h | Access tokens |
| D7 | Resources per token | Exactly one; none or several refused with `invalid_target` | ADR-0013 |
| D8 | `scope` claim expanded or not | Granted names, unexpanded | ADR-0015 |
| D9 | Request with no scope | The host's declared default, else empty | ADR-0015 |
| D10 | Unknown requested scope | Refuse with `invalid_scope` | ADR-0015 |
| D11 | Refresh rotation and reuse | Rotate for every client; strict, no grace window | Request flows |
| D12 | Revoking an access token | No effect before `exp`; documented | Request flows |
| D13 | Remembered consent | None in increment 3; later only for pre-registered clients | Request flows |
| D14 | Consent theming | Plain default page; optional host `ConsentRenderer`; no template engine | Request flows |
| D15 | Registration order | Pre-registered (increment 2), CIMD (5), DCR only if needed; clients as a value until DCR | ADR-0016 |
| D16 | Loopback redirect ports | Any port for a loopback IP literal (RFC 8252 section 7.3); `localhost` exact | ADR-0016 |
| D17 | Upstream login continuation | An id in the pending login; callback redirects to the consent route; amend ADR-0005 | Request flows |
| D18 | Reuse a live session at `/authorize` | Yes; no `prompt=login` or `max_age` at first | Request flows |
| D19 | Mounting and URLs | Endpoints fixed under the issuer; metadata at the root; issuer origin equals the redirect URL's | Components |
| D20 | CORS for browser-based clients | Token, revocation, key set and metadata answer CORS for any origin without credentials; never the consent routes. ADR-0011 serves its metadata without CORS; the two should agree | (this row) |
| D21 | Client secrets | Host gives SHA-256 digests of 256-bit random secrets; Basic or post; no `private_key_jwt` yet | ADR-0016 |
| D22 | How a host validates janiform's tokens | `resource_server` switches to the in-process issuer when one is configured; metadata names it | Host-facing surface |
| D23 | `resource` at client credentials | Required, as at the code grant | ADR-0013 |
| D24 | Store read per bearer request | None; grant revocation does not end live access tokens. (Issuance reads the key store once per token, at `/token`, not per bearer request) | Request flows |
| D25 | OpenID Connect discovery document | Not published; janiform is not an OpenID Provider; RFC 8414 metadata only | (this row) |
| D26 | Public mint function | None | Host-facing surface |
| D27 | New audit points and fields | `Authorize`, `Token`, `Revoke`; `client_id`, `grant_type`, `scope`, `resource` | Audit |
| D28 | A compromised key at another instance's validator | Open: accept the window (it reloads on the first new-`kid` token it sees; one seeing only compromised-key tokens never does), or a bounded cache lifetime on the host clock. The compromise call reloads the caller's own validator either way | ADR-0014, Consequences |

D20 and D25 have no ADR yet. For D25: the MCP specification lets an
authorization server provide either discovery mechanism and requires
clients to try both, so RFC 8414 metadata alone is enough for MCP
clients.

## What this page does not cover

- SAML upstream login (later; ADR-0017 leaves room for it).
- Sender-constrained tokens (DPoP, mTLS), pushed authorization requests,
  token exchange, introspection.
- `private_key_jwt` client authentication.
- A management API for clients, grants and keys (design.md, "Open
  questions"), beyond `revoke_subject` and `rotate_signing_key`.
- RFC 8414 discovery in `bearer_layer`, for remote janiform resource
  servers.
- Per-operation scopes (ADR-0015, Consequences).
