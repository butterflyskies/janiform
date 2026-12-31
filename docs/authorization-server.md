# janiform as an authorization server

This page is the design for janiform issue #25: janiform issues its own
OAuth 2.1 access tokens for its host's MCP resources. It began as a
proposal. Increments 1 to 6b of the [increment plan](#increment-plan) are
built on `main`: increment 6 is the backend-neutral store contract
(#73) and the Postgres store behind the `postgres` feature
(janiform#88), and 6b the SQLite store behind the `sqlite` feature
(janiform#72). Increment 7 has its first certificate-binding slice; the
remaining certificate-authentication and public-binding work is planned. Like
[the design page](design.md) it is design direction, not a record. The decisions it rests on are proposed as
[ADR-0012](adr/0012-host-supplied-authorization-server-stores.md) to
[ADR-0017](adr/0017-principal-of-an-issued-token.md). Where this page and
an ADR disagree, the ADR is right.

Every choice the maintainer has not yet made is marked **Decision for
review (Dn)**, with a recommendation. A choice the maintainer has made in
the #30 design thread is marked **Decided (Dn)**, and the text states what
was decided. The list of them is at the end
([Decisions for review](#decisions-for-review)).

It builds on what `main` has: the OpenID Connect client (`src/oidc.rs`,
ADR-0002, ADR-0005), the host clock (`src/clock.rs`, ADR-0004), required
audit delivery (`src/audit.rs`, ADR-0006), key refresh on an unknown `kid`
(`src/jwks.rs`, ADR-0008) and the bearer validator (`src/bearer.rs`,
ADR-0010). It also builds on #24 part 2, merged as janiform#29
(`70a7c38`): protected resource metadata and the bearer challenge,
ADR-0011, with `Janiform::resource_server`, `ProtectedResource` and
`ResourceServer`.

Where this page and the rustdoc name a type, trait or method differently,
the rustdoc is right: this page began as the design.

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
server: `resource_server` (#29) accepts access tokens some other
authorization server issued.

With #25 it gains a third role, an authorization server for the host's
own resources, "batteries included". An MCP client registers (or is
registered), sends the user's browser to janiform's `/authorize`, and
redeems a code at janiform's `/token`. Janiform signs the person in
through the same upstream OpenID Connect login (SAML not planned) and asks for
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
| **Client registry** | pre-registered clients with their public keys, and later CIMD resolution and DCR | hold a shared client secret or a client's private key |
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
application-facing API: handlers still receive a `VerifiedPrincipal`.

**Where things are mounted** (**Decided (D19)**). The
authorization server has one issuer, an `https` URL the host configures.
Its endpoints are fixed paths under the issuer (`{issuer}/authorize`,
`{issuer}/consent`, `{issuer}/token`, `{issuer}/revoke`, `{issuer}/jwks`),
and janiform mounts them at the issuer's path, with its metadata at the
RFC 8414 section 3.1 location for that issuer, at the origin's root
(D19a, below). The issuer must share its origin with
`ProviderConfig::redirect_url`, because the session and pending-request
cookies are `__Host-` cookies (ADR-0005). Janiform derives every URL
from the issuer and checks the origin at build time. Hosts are advised to
give the issuer a path (`https://app.example.com/oauth`), so that their own
routes at the root are untouched; janiform's paths are then all under it,
and the `/.well-known/` metadata route is the only one at the root. The
path must not cover the host's own: `compose` refuses an issuer path
that, on whole segments, is or begins the redirect URL's path or a
same-origin resource's (`ConfigError::IssuerPathShadows`), so `…/auth`
beside sign-in at `/auth/callback` is refused, where it would make the
callback janiform's 404.
**Janiform owns the whole issuer prefix** (**Decided (D19a)**). The host
does not compose the routes: `compose(app)` takes the host's app router and
returns one in which janiform's routes and metadata are matched first
and the app is the fallback (`nest(issuer_path, …)` with
`fallback_service(app)`). A request on a janiform endpoint never reaches
the app, with any method (a wrong method is janiform's 405), and any
other path under the prefix is a 404, not the app's: the prefix is
reserved, not only the five endpoints. Each case was run on axum 0.8.9.
axum's own overlap check would not give this: it refuses only a
same-method overlap, and an app `GET /token` beside janiform's
`POST /token`, or any app route beside an `any` route, builds quietly.
`compose` starts nothing and sends nothing; it is the tested recipe in one call, and a host that re-wraps its result can still undo it, so the docs state the prefix's ownership too. Probing the composed router at startup was rejected, since a probe that
finds a collision has already run the app's handler. Increment 2
tests these cases, as the first routes arrive; increment 3 adds its own
(D31).

**A root issuer** (**Decided (D19b)**, the maintainer: "Yeah we should require a path, I'm good with making the verbiage and impl require a path"). `compose(app)` refuses an
issuer with no path (`https://example.com`) with a named `ConfigError`,
raised before axum's own panic ("Nesting at the root is no longer
supported. Use merge instead."), which would point the host at `merge`,
where nothing is reserved (on axum 0.8.9). A deployment that wants
janiform on its own origin (`https://auth.example.com`) mounts janiform
alone there, with no app to compose; the `__Host-` cookie rule ties
`redirect_url` to that origin.

## Host-facing surface

This is the outline AGENTS.md section 5.1 asks for before code.
`Janiform::new` does not change (AGENTS.md
section 5.4); the authorization server arrives as a `with_*` builder.

```rust
// New. Validated at construction (ADR-0015).
// The default for a request with no `scope` is a required choice (D9).
let scopes = Scopes::new(
    [
        Scope::new("notes:read", "Read your notes").advertised(),
        Scope::new("notes:write", "Create and change your notes").implies(["notes:read"]),
    ],
    DefaultScopes::Some(vec!["notes:read".into()]),
)?;

// New. Pre-registered clients (ADR-0016). A confidential client is given
// its public keys, an inline JWKS; it authenticates by `private_key_jwt`
// (D21).
let clients = Clients::new([
    Client::public("desktop-mcp", ["http://127.0.0.1/callback"]),
    Client::private_key_jwt("nightly-indexer", indexer_public_jwks)
        .scopes(["notes:read"])
        .resources(["https://app.example.com/mcp"])
        .client_credentials(), // D37: a grant only when given
])?;

// New. Private fields, built by `new` and `with_*` like ProviderConfig.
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
    .nest("/auth", jf.routes().await?)
    .merge(mcp);
let app = jf.compose(app)?; // new (D19a); synchronous as built in increment 2: janiform's routes and metadata first, app as fallback

let refreshing = tokio::spawn(jf.revocation_refresher()?.run()); // new (#71): the revocation list's poll; at shutdown, `refreshing.abort()` then await it
tokio::time::timeout(Duration::from_secs(30), jf.revocations_ready()).await??; // new (#71): its first successful read, before serving, bounded since it never resolves while no poll succeeds
```

- `with_authorization_server` validates the configuration (zero
  lifetimes; a resource that fails `check_resource` (#29), applied whole:
  `https`, or `http` only for a loopback host, a trailing slash kept as written (D29); an
  issuer that is not `https`; an issuer whose origin differs from the
  redirect URL's) and fails with a `ConfigError` variant. `ConfigError` is
  a plain enum: a new variant is a break, taken when needed and noted in
  the CHANGELOG (maintainer: "We can break the API later"; janiform
  drops `#[non_exhaustive]` repo-wide).
- **Clients are built by constructors** (**Decided (D21)**):
  `Client::public(id, redirect_uris)` and
  `Client::private_key_jwt(id, keys)`. The authentication method enum is
  private, so a further method would be a new constructor, an addition
  and not a break.
- **`resource_server` with an authorization server configured**
  (**Decided (D22)**): the resource must be one the
  authorization server issues for; the validator checks `iss` against
  the authorization server's issuer and reads keys from the key ring in
  process, with no discovery; the protected resource metadata names that
  issuer in `authorization_servers` (ADR-0011 names
  `ProviderConfig::issuer_url` there today); and the principal follows
  ADR-0017. A host has one entry point for a resource and cannot point
  clients at one issuer while validating another's tokens. From the
  switch on, a bearer token from the upstream IdP gets a 401 whose
  challenge names janiform's metadata, and an MCP client reauthorizes
  against janiform by itself: one reauthorization per client, a clean
  cutover. Cookie sessions are janiform's own and are not affected.
  Accepting a second issuer on one resource (during a migration) is not
  planned; it is its own decision if a migration needs it.
- **No public mint function** (**Decided (D26)**). Nothing
  lets the host create a token outside the grants. Increment 1 tests
  issuance from inside the crate (AGENTS.md section 5.2, unit tests that
  need crate internals). A mint function would be a path around consent
  and audit; internal jobs use a service account by `private_key_jwt`
  (D21).

## Request flows

Statuses below are baselines. Under `AuditMode::Required`, a failed write
at one of the new audit points lets `OnAuditFailure::Reject(status)`
replace them, as at login (ADR-0006; see [Audit](#audit)).

### Client credentials (increment 2)

For a pre-registered service account (RFC 6749 section 4.4). No browser,
no consent, no refresh token.

`POST {issuer}/token` with `grant_type=client_credentials`, `resource`,
and optionally `scope`. Checks, in order:

1. A static SPIFFE client sends its JWT-SVID as `client_assertion`, with
   `client_assertion_type`
   `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`
   ([draft-ietf-oauth-spiffe-client-auth-03](https://www.ietf.org/archive/id/draft-ietf-oauth-spiffe-client-auth-03.txt)
   section 3.2, a working draft). `client_id` is optional when the client is
   registered under its SPIFFE ID (section 3.1). The type alone selects this
   method. Verify the SVID under [ADR-0025](adr/0025-spiffe-workload-identity.md).
   This client cannot use any other grant or authentication method.
   Otherwise the service authenticates by `private_key_jwt` (RFC 7523 section 3,
   **Decided (D21)**) and is a registered service account. The request
   carries `client_assertion_type`
   `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and
   `client_assertion`, a JWT that passes every check below; otherwise
   `invalid_client` (401, RFC 6749 section 5.2):
   - its signature verifies with one of that client's registered public
     keys;
   - `iss` and `sub` both equal the `client_id`;
   - `aud` is exactly janiform's issuer identifier, as the sole audience
     (draft-ietf-oauth-rfc7523bis-11, against audience injection);
   - `exp` is present, after the host clock, and within a short maximum
     lifetime of it;
   - `jti` is present and at most 256 bytes (`MAX_JTI_BYTES`; RFC 7519
     sets no limit, and the cap lets a store size its key);
   - the request is then charged to the issuance limit,
     `charge_issuance` (D12a, D35, below): over the deployment's bucket
     or the client's share, 503 with `Retry-After`, not
     `invalid_client`, and no `jti` is recorded;
   - `use_assertion` (below) has not seen the `jti`: a second use before
     the assertion's `exp` is refused. RFC 7523 leaves replay protection
     optional; janiform requires it. The store keeps each use until
     `exp` + 60 s, as the revocation entries are kept (Revocation,
     below), because instances ask it with their own clocks: a use
     forgotten at `exp` by an instance whose clock is ahead could be
     asked about again by one still before `exp`, and accepted twice.
     The 60 s covers the skew plus the time from the clock read to the
     store's compare-and-set, which matters only for a networked backend
     (the `GrantStore` contract).

   A client uses only its registered method; there is no fallback from
   one method to another. Shared client secrets
   (`client_secret_basic`, `client_secret_post`) are not planned.

   The metadata advertises `token_endpoint_auth_methods_supported`
   `["private_key_jwt", "none"]` (`none` for public clients, from
   increment 3; increment 2 lists `private_key_jwt` alone, since no
   public client exists yet), plus `spiffe_jwt`
   (section 4 of the SPIFFE draft) only when enabled.
   It lists in
   `token_endpoint_auth_signing_alg_values_supported`, the assertion
   algorithms accepted. **Decision for review (D33)**, proposed in
   increment 2: `EdDSA` (Ed25519) only, verified with `verify_strict`
   as janiform's own tokens are (D32), so a client registers only
   Ed25519 public keys. Scripts and CI can make an assertion in one
   command: `step crypto jwt sign` (step CLI 0.31.0) was checked to
   produce a valid one with an Ed25519 key. **Decision for review
   (D34)**: the maximum assertion lifetime, `exp − now`, is 5 minutes
   (RFC 7523 section 5 leaves it to the server); an `exp` exactly that
   far ahead is accepted. **Decision for review (D36)**: the header's
   `typ`, when present, is `JWT` or `client-authentication+jwt` (any
   case, with or without `application/`), as
   draft-ietf-oauth-rfc7523bis-11 section 4 recommends and does not
   require; any other value, `at+jwt` included, is refused, so an
   access token is never read as an assertion; `crit` is refused.
2. The client is registered for `client_credentials`; otherwise
   `unauthorized_client`.
3. Exactly one `resource`, one the authorization server issues for and
   the client is allowed; otherwise `invalid_target` (RFC 8707 section 2;
   D7, D23).
4. Every requested scope is declared (`invalid_scope`, D10) and
   satisfied by the client's allowed scopes through the declared
   implications, `Scopes::satisfies` (ADR-0015; otherwise
   `invalid_scope`): a client allowed `admin`, which implies
   `notes:read`, may ask for `notes:read`. No `scope` gives the names of
   the declared default that the client's allowed scopes satisfy (D9).
   The token carries the names granted, unexpanded (D8).
5. For an opted-in static assertion client, require this connection's
   possession proof (`invalid_request` if absent), after the resource and
   scope checks. An invalid requested scope therefore remains `invalid_scope`
   even without proof. Then issue: `sub` = `client_id`, no `jf_idp` claim
   (ADR-0017), with this leaf's `cnf` when opted in (ADR-0026).

The response is RFC 6749 section 5.1 JSON (`access_token`, `token_type`
`Bearer`, `expires_in`, `scope`) with `Cache-Control: no-store` and
`Pragma: no-cache`. `expires_in` is the time left to the token's `exp`
once it is signed, in whole seconds rounded down and at least 1, so it can
be a little under the configured lifetime; a token that has expired by then
is not answered, and the request gets a 500 (#234). An error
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

A `state` longer than `MAX_STATE_BYTES` (512 bytes, as decoded) is then
refused on the same error page, before any later check, so it is
neither stored in the pending table nor echoed in a redirect.

From here on, a refusal redirects to that URI with `error`, the request's
`state` verbatim, and `iss` (RFC 9207 section 2). For a client registered
by metadata document it is janiform's error page instead, 400, whether or
not a session is live (invariant 36; janiform#289):

3. `response_type` is `code`; otherwise `unsupported_response_type`.
4. `code_challenge` is present, is 43 base64url characters, and
   `code_challenge_method` is `S256`. A missing method is refused, since
   RFC 7636 would read it as `plain`; there is no setting for `plain`
   (ADR-0002, extended to the server side). Otherwise `invalid_request`.
5. Exactly one `resource`, one the authorization server issues for;
   otherwise `invalid_target` (D7).
6. Every requested scope is declared; otherwise `invalid_scope` (D10). No
   `scope` gives the declared default (D9).

The request is then held as a pending authorization (**Decided (D3)**),
keyed by a 256-bit random id, bound to the browser by a
`__Host-janiform_authorize` cookie with the attributes of ADR-0005, and
alive for `LOGIN_TTL`. D3 held it in a bounded in-process table; as
built (ADR-0021 D93, ADR-0024; janiform#156), it is a row of the
handle's pending store, which every instance of a deployment shares, so
the browser leg needs no sticky routing, and neither does login. The
store's cap, `MAX_PENDING_AUTHORIZATIONS` by default, as
`MAX_PENDING_LOGINS` is for logins, counts the whole deployment, never
evicts a live row early, and `/authorize` answers 503 at it.

**Who is signing in.** If the request carries a live janiform session
cookie, its principal is used (**Decided (D18)**: it is the same person
on the same origin).

**Freshness, by host choice** (**Decided (D18a)**). A
host may require, for sensitive grants, a maximum age of the person's
upstream authentication. Janiform then asks the IdP with OIDC `max_age`
and **verifies the signed `auth_time`** in the returned ID token: missing
or too old is refused, never passed through. `prompt=login` alone is not
evidence of a fresh sign-in (the IdP may answer from its own session),
so it is not offered on its own. The check runs **before** the
remembered-consent shortcut (D13), and if reauthentication returns a
different person, the pending consent is discarded, never carried over.
**When freshness is measured** (**Decided (D18b)**, the maintainer's 🤘 on the text
below; drawn from Dex, Authelia and Hydra, and ChatGPT's contract):

> `max_age` is evaluated against the server-recorded creation time of the
> authorization request. Consent must complete within the configured
> request lifetime. Freshness is not re-evaluated on refresh. So at
> initial grant authorization, the authentication is at most `max_age` +
> the request lifetime old; a host that needs a tighter bound shortens the
> request lifetime.

In janiform the request lifetime is the pending authorization's
`LOGIN_TTL` (the lifetimes table, below). Refreshes do not renew the
authentication; the original authentication continues ageing throughout
the grant's life. OIDC Core §3.1.2.1 does not say
what the elapsed time is measured to; this is the reading Authelia and
Hydra implement.
ADR-0005's session record gains the upstream `auth_time`, since neither
the callback's time nor the cookie's age stands for it. Built in
increment 3.

**A provider that may not send `auth_time`** (**Decided (D52)**). With a
maximum authentication age set, janiform reads the provider's
`claims_supported` in the discovery document it already fetches once per
handle. A list without `auth_time` is a warning at discovery that
compatibility is unconfirmed, and janiform starts all the same: OpenID
Connect Discovery 1.0, section 3, says the list "might not be an
exhaustive list". No list is an `info` line. Every sign-in still refuses
a missing or stale `auth_time`. The pinned Dex, v2.41.1, omits
`auth_time` from `claims_supported`, and its ID tokens carry none
(`tests/authorize_upstream.rs`), so under a maximum age every Dex
sign-in is refused as stale. Otherwise
janiform starts the upstream login itself, through the same `Oidc` code
path as `/login`, with the pending authorization id recorded in the
pending login (`Pending` in `src/oidc.rs` gains a field). The callback
runs ADR-0005's checks unchanged, creates the session as today, and,
finding the id, redirects to `{issuer}/consent` instead of `/`
(`AFTER_AUTH`) (**Decided (D17)**). The continuation is an id janiform
made and holds, never a URL from the request, so this is not the
`return_to` ADR-0005 deferred as an open redirect. It is built in
increment 3, and ADR-0005's "After login and logout the browser is
redirected to `/`" now reads "to `/`, or to the consent route when the
login was started by an authorization", amended by increment 3.

The two `LOGIN_TTL` windows start at different times: the pending
authorization's at `/authorize`, the pending login's when janiform starts
the upstream login, which may be later. A slow login can therefore
outlive the pending authorization. The callback still creates the
session, and the consent route answers 400 because the pending
authorization has expired; the client starts again.

Today `Janiform::routes()` builds a new `Oidc` on every call (`src/lib.rs`),
each with its own pending-login table. The callback that completes an
authorization's login must be the instance that started it, so the
handle has to build one `Oidc` and share it between `routes()` and the
authorization server routes. That is an internal change in increment 3.
It fixes this inside one process, not across processes (janiform#31).

**`GET {issuer}/consent`** renders the consent page for the pending
authorization named by the cookie, for the principal of the live
session. The page shows the client (its name, how it was registered, the
redirect URI's host, or its scheme when it has no host, a warning for a
localhost-only client), the resource,
and each requested scope with its description and the scopes it implies.
It carries a form whose hidden token is the pending id. With no live
pending authorization for the cookie (none, used, or older than
`LOGIN_TTL`), it answers 400 on janiform's error page. The response
sets `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options:
DENY`, `Cache-Control: no-store` and `Referrer-Policy: same-origin`
(**Decided (D46)**). Not
`no-referrer`: under it a browser posts the form with `Origin: null`
(Fetch, "append a request `Origin` header"), which the consent answer
refuses, so no consent could be given; `same-origin` sends no referrer
to any other origin and keeps the issuer's `Origin` on the form's
`POST`. When the host's freshness requirement (D18a) refuses the
session's authentication, typically just after the callback, the page
answers 400 on the error page and writes the `Authorize` record the
consent answer writes for it, `Rejected` tagged `auth_stale`, once per
pending authorization: a refresh of the page answers 400 again and adds
no record (**Decided (D53)**).

**Consent theming** (**Decided (D14)**). Janiform renders a
plain default page, with every string HTML-escaped. A host may supply a
`ConsentRenderer` (new trait) that receives the scope declaration's
entries for this request, a view of the client, the resource and the form
fields janiform requires, and returns HTML; escaping is then the host's
job, and the rustdoc says so. Janiform sets the headers above whoever
renders. No template engine, for now; a built-in
engine would be its own decision.

**Remembered consent** (**Decided (D13)**: in increment 3, for
pre-registered clients only, and never for a public client, **Decided
(D50)**). A public client, native or command-line on a loopback
redirect URI, cannot prove it is the client registered under its id:
any program on the machine can name it, so a fresh authorization by one
always shows the page (RFC 8252, section 8.6), and no consent is
written for it. Refresh tokens are unchanged by this. Consent is remembered per principal,
client and resource, with the scopes approved; the page is skipped only
when the requested scopes are within the remembered ones, and the host
can revoke a remembered consent. Skipping the page never issues a code
from a `GET`: `/authorize` answers with a page that posts the consent
answer for the browser (proposed, D42). A CIMD client (increment 4) always sees
the page: its metadata describes it, and does not mean the host vouches
for it; remembering for CIMD clients would be its own decision.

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
(256-bit random, 120 s lifetime, D6, D51) and stored as its digest with
the client, redirect URI, code challenge, principal, granted scopes and
resource, and the browser is redirected to the redirect URI with `code`,
`state` and `iss`. A code is never issued from a `GET`. `put_code` is
refused when the principal already holds its cap of live codes at that
client (D54) or its larger cap across all clients (D57), or the client
its own, larger, cap ([The stores](#the-stores)); then no code is
created.

**`POST {issuer}/token` with `grant_type=authorization_code`.** Checks, in
order:

1. Client authentication: a confidential client as above, charged to
   the issuance limit as there (D35); a public client by `client_id`
   alone, charged nothing yet (**Decided (D49)**). Otherwise
   `invalid_client`.
   For a static assertion client opting in to certificate binding, require
   this connection's possession proof now, before step 2 (ADR-0026 D112).
   Missing proof answers `invalid_request`: the assertion is consumed but
   the code is not inspected or spent, even if it was previously redeemed.
2. `take_code(digest, grant, now)` (ADR-0012), with a new grant id
   janiform made. In one atomic step the code moves to `Redeemed { grant
   }` and a grant record with that id appears as `Pending`. `Unknown`:
   `invalid_grant`. `Redeemed { grant }`: that grant is revoked (RFC 6749
   section 4.1.2), and the answer is `invalid_grant`. Revocation is sticky
   on a `Pending` grant. `AtCapacity` (the grant cap, [The
   stores](#the-stores)): the code is spent, and no grant or token
   results.
3. The code was issued to this client; otherwise `invalid_grant`.
4. `redirect_uri` is present and equals the code's (RFC 6749 section
   4.1.3); otherwise `invalid_grant`.
5. The host clock is before the code's expiry; the code is dead at it.
6. `BASE64URL(SHA256(code_verifier))` equals the stored challenge,
   compared in constant time, with a verifier of 43 to 128 characters of
   RFC 7636's alphabet; otherwise `invalid_grant`.
7. `resource`, if present, equals the code's; otherwise `invalid_target`.
   Once 3 to 7 have passed, a public client's request is charged to the
   issuance limit, the deployment's bucket and its own share together,
   both or neither (D49). Over either, or with its clock disputed, it
   answers 503 with no `Retry-After`, the code spent and its grant
   revoked, so the client starts the authorization again; the record is
   tagged `issuance_limit_code_spent` or `issuance_clock_code_spent`. A
   `Retry-After` would send the client back with the same request, to
   meet the spent code and be refused as `code_reused`.
8. `activate_grant(grant, refresh, live_until)`: compare-and-set
   `Pending → Active`, storing the first refresh token (if the client is
   registered for the `refresh_token` grant, D11) and `live_until`
   (D12a) in the same step. It fails on `Revoked`,
   and the answer is then `invalid_grant` with no token. On `Activated`,
   issue the access token and that refresh token. The grant is active
   before the response is sent.

Taking the code before the other checks means a stolen code presented by
the wrong client is spent. It was compromised already, and taking first
is what makes redemption single-use without a second round trip to the
store.

Reserving the grant at the take is what lets a replay win against the
first redemption. A replay that arrives while the winner is between steps
2 and 8 finds `Redeemed`, revokes the `Pending` grant, and the winner's
activation then fails: neither request gets a token, and no live grant
remains. Only the request that took the code activates its grant. Every
refusal after step 2 (a check, an audit `Reject`, an issuance that fails
after step 8) revokes the grant the take reserved, best-effort, and
keeps its own answer (**Decided (D48)**); a grant a crash or a failed
revoke leaves `Pending` yields nothing, and stops counting toward the
cap at its code's expiry plus 60 s (D47).

**Why a public client's charge waits for the code** (**Decided
(D49)**; the maintainer's answer to Decision 3, option A). A public client identifies itself by
`client_id` and does not authenticate, and anyone can send that id. Charged to its share at client
authentication, as a confidential client is, a stranger could keep that
share empty with requests that carry no code at all, and the client's
users would be refused with 503. Charged to the deployment's bucket
there, as this design first had it, the same stranger, naming any one
public client, empties the deployment, and every client is refused. So
a public client's request is charged nothing until `take_code` answers
`Fresh` and steps 3 to 7 have passed (the code's client, redirect URI,
expiry and PKCE verifier), when the request has shown a live code of
that client; it is then charged to the deployment's bucket and its own
share together, both or neither, as a confidential client's is. A flood
of junk codes then costs nobody any allowance. Nothing in janiform
limits that flood, though: each junk request is still a lookup in the
host's grant store, so bounding it falls to a rate limit the host puts
in front of janiform. The cost: a public client over the limit learns it
after its code is spent, and starts again; the take is the only read of
the code, so the charge cannot move ahead of it without a second round
trip to the store.

### Refresh with rotation (increment 5)

`POST {issuer}/token` with `grant_type=refresh_token`. Every refresh
rotates, for public and confidential clients alike (**Decided (D11)**;
the MCP specification requires rotation for public clients, citing the
OAuth 2.1 draft, section 4.3.1).

1. Client authentication, as above.
2. The refresh token's digest is read. Unknown, of a revoked grant, or
   of another client: `invalid_grant`.
3. A used token: the grant family is revoked, `invalid_grant`, audit
   reason `refresh_reused`. This runs before the expiry check, so a used
   token that has since expired still revokes the family: an attacker
   holding a stolen descendant is cut off when the ancestor turns up
   late.
4. The token's own expiry, on the host clock: expired, `invalid_grant`.
   For an opted-in static assertion client, require this connection's
   possession proof next, before scope or resource checks (ADR-0026).
   Missing proof is `invalid_request`, leaves this unused refresh unspent,
   and wins over an invalid requested scope. Reuse has already been checked.
5. `scope`, if present, is within the grant's scopes; `resource`, if
   present, is the grant's; otherwise `invalid_scope` or `invalid_target`.
   A refresh never widens a grant.
6. The audit record is written, then `rotate_refresh(presented, next,
   now, live_until)`. `Rotated`: issue the access token and `next`. `Reused` (another
   request rotated between 2 and 6): the store has revoked the grant, and
   answers its live entry, if any, which this instance holds at once
   (invariant 47); `invalid_grant`, and a second record (`Rejected`, `refresh_reused`),
   as the callback writes a second record when its save fails
   (ADR-0006).

There is no grace window for a retried refresh (**Decided (D11)**): a
client that loses the response to a refresh and retries with the old
token loses the grant and signs in again. A refresh token expires at the
earlier of its own lifetime (default 7 days) and the grant's absolute
lifetime (default 30 days, D6). The digests of used refresh tokens are
kept until the grant's absolute end, so step 3 can find any of them for
as long as the grant could live. Once a reuse or a revocation has
revoked the grant, the store may forget it and its digests (D47): a
used token is then unknown, and refused `invalid_grant` all the same.

That is a sizing bound for the store, not a cap it enforces: it holds
one used digest per rotation of each live grant until that grant's
end (`MemoryGrantStore` forgets a revoked grant's sooner), and a grant
that refreshes every few minutes for 30 days holds thousands. Every rotation is charged to the issuance
limit (D35, D75), so the used digests held across the deployment are at
most `I` × grant lifetime + `B`: 100 × 30 days + 1,000, about 2.6 ×
10⁸ at the defaults, each a 32-byte digest with its expiry and flag.
That is the worst case the limit allows, not a figure to expect; a
host's store is sized for its own refresh rate times the grant
lifetime, and `MemoryGrantStore` holds them in process memory.

### Revocation (increment 5)

`POST {issuer}/revoke` (RFC 7009) with `token` and optionally
`token_type_hint`. The endpoint accepts `private_key_jwt` (EdDSA)
and `none` for public clients. Discovery lists these methods separately
from those for the token endpoint.

A client registered for `spiffe_jwt` cannot revoke its own token
here. The host can call `Janiform::revoke_subject` with janiform's issuer
and the registered OAuth client ID, which is the SPIFFE ID only when the
client is registered under it. That revokes the subject's outstanding tokens, not the workload credential. To stop new logins too,
withdraw the registration or its trust before revoking the subject.

- A refresh token of this client: its grant is revoked, with every
  refresh token in it.
- A refresh token of another client, an unknown token, or garbage: no
  change.
- An access token (**Decided (D12)**): its `(iss, jti)` is
  added to the revocation list, and janiform's validator refuses it from
  then on (below). RFC 7009 section 2 says implementations MUST support
  revoking refresh tokens and SHOULD support revoking access tokens;
  this supports both.

**The revocation list** (**Decided (D12)**; maintainer's
direction, #30 design thread). Every issued
token carries its grant id (`jf_grant`, user tokens) and its subject's
generation (`jf_gen`) beside `jti`. The store holds a list of three
kinds of entry:

- `(iss, jti)`: one access token, written by `/revoke`. Keyed by issuer
  as well, since `jti` is unique only per issuer (RFC 9068), and written
  only for janiform's own issuer.
- a grant id: written when a grant is revoked (`/revoke` with a refresh
  token, refresh reuse, `revoke_grant`). It refuses every token of that
  grant, with no time test.
- a subject's cutoff generation: written by `revoke_subject`, which
  advances the subject's generation in the store in the same step as it
  revokes the subject's grants. A grant records the generation current
  when it is created, and its tokens carry it; a token whose generation
  is below the cutoff is refused. A new sign-in after the revocation
  makes a grant at the new generation and passes. The order comes from
  the store, not from clocks, so equal timestamps and a clock set back
  cannot misorder a grant and a revocation.

An entry lives until the newest token it could match has expired, plus
60 s of skew: a `jti` entry until that token's `exp` + 60 s, a grant or
subject entry until its record's `live_until` (D12a). After that no token
it could match is still valid. The 60 s is the
same allowance D28 gives `exp − now`, and it errs the safe way: ADR-0010
allows no skew when *accepting* a token, because a key dropped early
refuses (fails closed), but a revocation entry dropped early would
accept (fail open), so its life is kept long enough to outlast every
token it could match.

**Two boundaries.** A service account's token has no grant, so its
`jf_gen` is read at issuance, and issuance and `revoke_subject` are
ordered by the store as a grant's creation is; the race is tested from
both sides. And `jf_grant` and `jf_gen` are read only from janiform's
own tokens: in external authorization server mode, like `jf_idp`
(ADR-0017), an outside issuer's claims of the same names are ignored.

**Each instance holds the list in memory** behind an `ArcSwap`, so the
validator reads no store on a request (D24). A revocation made on this
instance is swapped in at once. Revocations made on another instance
arrive by this instance's poll, every third of the maximum trusted age
(10 s by default), which its refresher drives; that is the one way the
list is refreshed. A store's change notice (for example Postgres
`LISTEN/NOTIFY`) is not wired: one could be added beside the poll,
which would stay as the floor, so a missed notice never looked fresh,
but janiform does not use one today. With one instance no other instance writes
anything to poll for, though every list needs its refresher's first
poll before it accepts a token, and a fail-closed list needs the
refresher to stay fresh (see "What drives the poll" below).

**When entries are written.** Normal use writes none: a refresh rotates
the refresh token and issues a new access token, and the old access
token simply expires. Entries mark the exceptions, each where a grant
goes `Active → Revoked` or a token is revoked by name:

| Event | Who | Entry |
|---|---|---|
| `/revoke` with a refresh token (a client signing out) | client | grant |
| A used refresh token presented again (theft, D11) | `/token` | grant |
| A code redeemed twice (replay) | `/token` | grant |
| `GrantStore::revoke_grant` (end one OAuth grant; store-direct, not a handle method) | host | grant |
| `revoke_subject` (revoke a subject's existing grants and tokens, not block future sign-in) | host | subject cutoff |
| `/revoke` with an access token (rare: a service token, which has no refresh token) | client | `(iss, jti)` |
| A grant reaching its absolute end | none | none; its tokens end by `exp` |

**Entries only for live tokens; limits on issuance** (**Decided (D12a)**;
maintainer, #30 design thread). A revoked grant or subject
needs an entry only while a JWT it issued can still be accepted; one
whose tokens have all expired is fully ended by its store record, since
it can no longer refresh.

- **`live_until`.** A grant record carries `live_until`, written in the
  same compare-and-set step that issues a token (`activate_grant`,
  `rotate_refresh`) as max(previous `live_until`, the new token's `exp`
  + 60 s): a shortened lifetime never forgets an older token. A
  subject's generation record carries the same field for tokens issued
  to a service account (which have no grant). Revocation is a
  compare-and-set on the same record, so it reads `live_until` in the
  step that revokes; issue and revoke cannot interleave on one record.
- **Grant and subject entries are always written** when `live_until` is
  still ahead, and live until it; when it has passed, none is written.
  A theft, a replay or a deprovisioning always ends live tokens at once
  on the instance that revoked, and at the others' next successful poll.
  A subject's entry is replaced by its newest generation, never added
  beside it.
- **Issuance is limited** (where it is charged: D35, decided below the
  stores table) by a token bucket on `/token` across the
  deployment (rate `I` per second, burst `B`; host-set, with defaults:
  D35), covering first tokens, refreshes and service-account tokens
  alike, with a per-client share, one fixed fraction of `B` and `I`.
  Over it, `/token` answers 503 with `Retry-After`. Built for client
  credentials (janiform#43); the grants of increments 3 and 5 charge it
  as they are built.
- **`/revoke` with an access token** writes its `(iss, jti)`, for a token
  of janiform's own issuer that is still live. Over the per-client share
  of the same limit it answers 503 with `Retry-After`; RFC 7009 section
  2.2.1: the client "must assume the token still exists" and "may retry
  after a reasonable delay". A refused revocation is never reported as
  done.

**The bound follows.** Every entry stands for at least one JWT that can
still be accepted, and a JWT is covered by at most one entry of each
kind (its `jti`, its grant, its subject), so live entries ≤ 3 × the JWTs
issued in the last `T` = access token lifetime + 60 s, ≤ 3 × (`I` × `T` +
`B`). The factor 3 is carried in the bound, not removed by
deduplication in code.
Entries are not fixed-size as built: the list in memory keys each kind
by string, as the store's `Revocation` carries it. A token entry is
keyed by janiform's own `jti`, 16 random bytes as 22 base64url
characters (entries are held only for its own issuer, so the issuer is
not held per entry); a grant entry by its grant id, 32 random bytes as
43 characters; a subject cutoff by the issuer and subject strings as
given, with a generation, so its size follows the upstream's `sub` (or
the client id, for a service account). Each has an expiry. The design
planned fixed 16-byte keys and a hash of `(iss, sub)`; a store or a
later list may take that shape, and the count bound below is the same
either way. The ceiling in memory is that count
times the measured size of one slot in the map, times the number of
snapshots alive at once. `ArcSwap` does not limit that number to two:
a reader holding an old snapshot keeps it alive through later swaps.
So the guard from `load()` is confined to the synchronous
membership check; it never escapes it and never crosses an `await`.
Then a snapshot outlives a swap only by one lookup, and the snapshots
alive are the current one plus those swapped out during the longest
lookup. A test under load measures the per-slot size and the snapshots
observed, which checks the accounting; it does not bound what
scheduling allows. So the entry count is the bound, and the byte figure
stays an estimate unless retained snapshots get an enforced limit.
The list in memory carries no separate cap: a count
above that bound is logged at error. It means that the instances'
clocks differ (D35), or that a limit failed, which is a bug.

**Freshness.** The list has a maximum trusted age (default 30 s): a
failed poll keeps the old list and its age, and never counts as fresh.
A list no poll has yet read is stale too, and refuses with 503 every
token whose signature and claims verify, and that the list does not
hold, whatever the host chose (#71, Decision 1); the list is read only
after those checks, so a token they refuse is still `invalid_token`.
Past that age the instance is stale: it still refuses every entry it
holds until that entry expires, and a revocation it has not seen falls
back to `exp` (default), or, if the host chose fail-closed, every such
token is refused with 503 until the list is fresh again. A fail-closed host
should know what it chooses: recovery is a complete reload, not a new
sign-in, so the refusals are 503, never an invalid token that sends
clients into a login loop.

**What drives the poll** (**Decided**, #71, Decision 1). The handle gives the host a
refresher, `Janiform::revocation_refresher()`, and the host spawns it
(`tokio::spawn(refresher.run())`): janiform owns the timing, the host
its runtime and the refresher's shutdown: it aborts the task, and
awaits its handle before taking another refresher, since dropping a
tokio `JoinHandle` leaves the task running and `abort()` cancels it
asynchronously. The runtime needs its timer: under one built without
`enable_time` the task panics at its first tick and
`revocations_ready()` never resolves. It is the one way the list is
refreshed. It polls at once, then
every `RevocationRefresher::interval()`, a third of the maximum
trusted age (10 s at the default 30 s), so a healthy list is never
stale and one failed poll does not make it so; a failed poll is
logged and tried again at the next tick. A handle gives one refresher
at a time. `Janiform::revocations_ready()` resolves at the list's
first successful poll, for the host to await before it serves; it
proves that first read only, and does not see a refresher that stops
later. It never resolves while no poll has succeeded: with no
refresher running, when every poll fails, or when the task ends before
its first success (aborted, or panicked for want of a timer), so the
host bounds the wait with a timeout.

With the refresher running, a revocation made on one instance reaches
the others within one interval plus one poll: the next poll starts
within an interval, and the revocation is held when it ends. A poll
slower than the interval lengthens this by as much as it is slower.
Until the list's first successful poll, the instance refuses every
token whose signature and claims verify, and that the list does not
hold, with 503, with either choice: a list never polled is stale, and
falling back to `exp` applies only to a list that has been. If the
refresher stops after
that, the instance polls no more: with fall-back to `exp` its list
holds what the last poll read and the revocations made through it
since, and it accepts any other revoked access token until the token's
`exp`; with fail-closed it refuses those tokens with 503 once its list
is older than the maximum trusted age. A revoked grant
refreshes nowhere either way, since that is the store's record.

**Acceptance work for increment 5:** the
backing store's own capacity under churn, using the host's existing
limits where they suffice, and a test that tries to exceed `3 × (I × T + B)`
through issuance.

A remote resource server that validates by key set cannot see the list;
for it, `exp` is the bound.

The answer is 200 with an empty body in every case above (RFC 7009
section 2.2), so the endpoint does not reveal whether a token existed.
An unauthenticated confidential client gets `invalid_client`. A request
with no `token`, or an empty one, is `invalid_request`, 400, after
client authentication: RFC 7009 section 2.1 makes `token` REQUIRED,
and errors are answered as RFC 6749 section 5.2 says. Every answer
carries `Cache-Control: no-store` (invariant 26).

A host can also revoke every grant of a principal (`revoke_subject`, new),
for example when the company deprovisions a person; see
[Threats](#threats-considered).

### Cross-origin requests (D20)

**Decided (D20).** A browser-based MCP client calls janiform from another
origin, so some routes answer CORS:

- **Token, revocation, key set and authorization server metadata** answer
  CORS for any origin (`Access-Control-Allow-Origin: *`), never with
  credentials, and answer an `OPTIONS` preflight allowing the
  `Authorization` and `Content-Type` request headers. None of them reads
  a cookie (invariant 27), so a foreign origin learns from them nothing a
  direct request would not show.
- **The consent routes never answer CORS.** They read the session and
  pending-authorization cookies. As built (increment 3), the issuer's
  routes are registered through a route table whose two kinds hold this
  by construction (proposed, D45).
- **No response carries `Access-Control-Allow-Credentials`.**
- **The challenge is readable.** Janiform's layer always adds
  `Access-Control-Expose-Headers: WWW-Authenticate` to the 401 and 403
  challenges it writes (ADR-0011), so a browser client can read where to
  sign in.
- **The host's `/mcp` is the host's policy.** Allow-origin and preflight
  there are not janiform's to choose. The rustdoc gives a short tower-http
  `CorsLayer` recipe, without credentials, with the `CorsLayer` outermost:
  outside janiform's layer and `require_principal()`. Mounted inside
  them, a preflight, which carries no token, gets 401, and the
  challenges lack an allow-origin header, so the browser hides them.
- **The resource metadata route** of #29 (ADR-0011) gets the same CORS,
  without credentials, in a follow-up PR after #29,
  together with a permanent CI browser test: two loopback origins, and
  the test asserts that the foreign origin reads nothing it should not
  and changes no grant.

## Access tokens

ADR-0013 records this. Header and claims, exactly:

| Part | Member | Value |
|---|---|---|
| header | `alg` | the Current key's: `EdDSA`, `ML-DSA-65`, `ML-DSA-87` or `RS256` (ADR-0014, ADR-0027) |
| header | `typ` | `at+jwt` (RFC 9068 section 2.1; RFC 8725 section 3.11) |
| header | `kid` | RFC 7638 thumbprint of the Current key |
| claims | `iss` | the authorization server's issuer, verbatim |
| claims | `sub` | the upstream subject, or the `client_id` for a service (ADR-0017) |
| claims | `aud` | one string: the resource the request named (RFC 8707) |
| claims | `client_id` | the client the token was issued to |
| claims | `scope` | granted names, space-separated, not expanded (D8) |
| claims | `iat` | host clock at the start of the issuance, whole seconds: the reading `live_until` is counted from, or the one before the key ring's load if the clock was set back in between (#245) |
| claims | `exp` | `iat` + access token lifetime |
| claims | `jti` | 16 random bytes (128 bits), base64url; required, not tracked |
| claims | `jf_idp` | user tokens only: the upstream issuer (ADR-0017) |
| claims | `jf_grant` | user tokens only: the grant's id, opaque (D12) |
| claims | `jf_gen` | the subject's generation when the grant (or, for a service, the token) was made (D12) |

No `nbf`, `crit`, `cty`, `auth_time`, `acr`, `amr` or personal data
(name, email). RFC 9068 section 2.2 requires `iss`, `exp`, `aud`, `sub`,
`client_id`, `iat` and `jti`, and janiform's issuer mints all seven:
`client_id` is the client that made the token request, `jti` 128 random
bits.

**All seven are required by the validator** (janiform#32), for every access token it reads, janiform's own or an external
authorization server's. A token missing any one is refused, and the
challenge says `invalid_token` (RFC 6750 section 3.1). `jti` is required
but not tracked: janiform keeps no record of the `jti`s it has seen, and
whether to detect replay by `jti` is a separate matter, not decided
here. On `main` (`70a7c38`), `Claims` in `src/bearer.rs` parses `iss`, `sub`,
`aud`, `exp`, `nbf` and, when a scope is required, `scope`, so a token without `iat`, `jti` or `client_id` passes; that
PR closes the gap against `main`, not one of the increments below.

**Lifetimes are host settings** on `AuthorizationServerConfig`, each with
a default and each refused at zero (**Decided (D6)**):

| Lifetime | Default |
|---|---|
| access token | 5 minutes |
| authorization code | 120 seconds (**Decided (D51)**; RFC 6749 section 4.1.2 recommends at most 10 minutes), not yet a setting |
| pending authorization (browser leg) | `LOGIN_TTL`, 10 minutes |
| refresh token | 7 days |
| grant, absolute | 30 days |
| key rotation period | 6 hours |
| key publish lead | 1 hour |

The defaults are **Decided (D6)**. The Retired window of a key is the
access token lifetime (ADR-0014), and cannot be set below it.

**How the validator sees them.** With an authorization server configured,
`resource_server` (D22) builds the validator of `src/bearer.rs` with:
`issuer` set to the authorization server's issuer; a key source that is
the key ring, cached behind an `ArcSwap` as `KeySet` is, instead of a
`jwks_uri`; and the principal mapping of ADR-0017. ADR-0010's checks run
unchanged, in order, then ADR-0011's scope check against the closure of
the token's scopes, which the caller then carries (ADR-0015), then the `jf_idp` check (ADR-0017, new
refusal tag `upstream`). The caller also carries the token's issuer and
`client_id` (ADR-0017, Amendment). `KeySet` today holds a `JsonWebKeySetUrl` and
fetches over HTTP (`src/jwks.rs`); it gains a second source kind,
internal, whose refresh re-reads the key store.

**One enforcement path for access tokens.** Self-issued and external
authorization server modes run the same code. They differ only in
configuration: the expected `iss`, the key source, and whether `jf_idp`
is honoured (self-issued) or ignored outright (external; ADR-0017). The
order is fixed. RFC 9068 validation runs first, against the trusted
configuration only: issuer, audience, algorithms and key source. Only
after it succeeds does the mode's identity mapping run, which reads
`jf_idp` in self-issued mode and nothing extra in external mode. So the
validator holds two issuer fields (ADR-0017): the expected `iss`, which
in self-issued mode is janiform's own issuer, and the principal's
issuer, which for a user's token is the configured upstream `jf_idp`
names. An external issuer cannot name a configured upstream and claim
its users, because external mode never reads the claim.

All three kinds of credential, a cookie session, an ID token at login
(ADR-0005) and an access token, end in a `VerifiedPrincipal`, and the
same authorization checks run after that. They share crypto and parsing
helpers, but the token profiles they accept stay distinct: the ID token
path at the callback is deliberately separate from the access token path
(RFC 8725 section 3.12), and neither accepts the other's tokens.

The access token conformance tests are one table, run against both
modes. For each of the seven required claims it has a case with the claim
missing, one with it `null`, and one with a value of the wrong type
(where a NumericDate is due for `iat` and `exp`, and a string for `jti`
and `client_id`), each refused,
beside a valid seven-claim token as the control, accepted.

## Signing keys and rotation

ADR-0014 records this.

- **Algorithm** (**Decided (D4)**, replaced by ADR-0027 D114 and D115):
  ML-DSA-65, ML-DSA-87, Ed25519 or RS256, as the host selects for new keys
  (`AuthorizationServerConfig::with_signing_algorithm`). With none
  selected, a new key has the Current key's algorithm, and the first key
  of an empty ring is ML-DSA-65. A rotation promotes the Next key whatever
  its algorithm, so a change of selection can take two rotations to reach
  the Current key. ML-DSA is signed and verified by `aws-lc-rs`, already
  in the tree through rustls (D120). Ed25519 is signed
  through openidconnect's `CoreEdDsaPrivateSigningKey`, which the test
  provider already uses (`tests/common/fake_idp.rs`). RS256 is for a
  server that can check nothing else; its keys are 3,072 bits, and
  `aws-lc-rs` makes, reads and uses them (D123, D124).
  RSA or ECDSA signing through `rsa` or `p256` would reopen the two
  advisory ignores in `deny.toml`, each of which rests on janiform doing
  no private-key operation with those crates.
- **On upgrade,** each key a ring holds keeps its algorithm, and a new one
  takes the Current key's, so an Ed25519-only ring goes on as it was until
  its host selects another algorithm. An empty ring, that of a new deployment or of
  one that has issued no token yet, now starts with ML-DSA-65 unless the
  host selects another algorithm. Before such a ring is first used:
  - make room for the header. It is at least about 4.8 KB on every request
    and grows with the token's scopes (below), and every proxy on the path
    must accept it;
  - check that every resource server can check ML-DSA. A separate janiform
    one can once it is upgraded (ADR-0027 D119);
  - upgrade every instance that shares the key store, or select Ed25519
    until they all are. The first upgraded instance to issue writes an
    ML-DSA key, and an older one cannot read the ring from then on.
- **Before selecting RS256,** upgrade every instance that shares the key
  store: a version that knows Ed25519 and ML-DSA alone, 0.1.1 included,
  cannot read the ring once it holds an RS256 key in any state. Going back to
  such a version takes a rotation to another algorithm, and a ring with no
  RS256 key left (ADR-0027, "Rolling over between algorithms").
- **Making an RSA key takes time** (D125): 0.13 s to 0.88 s over 60 keys in a
  release build on one development machine, typically 0.3 s. It runs on tokio's
  blocking pool, so it holds no async worker. A
  request that needs a new key waits for it: the first on an empty store, and
  one in each rotation period, which makes the Next key. Requests that wait
  together on one handle share one generation, and a request that gives up
  leaves it running for the next. A compromise rotation starts one of its
  own, which can run beside an earlier one.
- **The header's size grows with the token's scopes.** The whole
  `Authorization` line, in bytes, for a client's token:

  | Scope | Ed25519 | RS256 | ML-DSA-65 | ML-DSA-87 |
  |---|---|---|---|---|
  | 10 bytes | 484 | 910 | 4,815 | 6,573 |
  | 64 workspaces, 1,599 bytes | 2,602 | 3,028 | 6,933 | 8,691, refused |
  | 3,199 bytes | 4,736 | 5,162 | 9,067, refused | 10,825, refused |

  The 64 workspaces are `workspace:000:notes:read` to
  `workspace:063:notes:read`; certificate binding adds about 87 bytes.
  "Refused" is by nginx 1.28.3 on its defaults, over loopback, with a 400
  before the request reached the API. The RS256 column is computed, 426
  bytes more than Ed25519's, a difference a test measures on real tokens
  (`src/issuer/rs256.rs`); neither proxy was run with it. Envoy 1.39.6 on its
  default header limit, over loopback and HTTP/1.1, passed a line of every
  other size in the table. It took one of up to 61,385 bytes with only `Host`
  and `Connection` beside it, and answered 431 above that; a request's other
  headers count against the same limit. No other proxy was tested, so test
  the ones on your path. The number of scopes alone doesn't say whether a
  token fits. To measure without logging the token, log only this number
  where the request is sent: `"Authorization: Bearer ".len() +
  token.len() + 2`. A request a proxy refuses never reaches janiform's
  logs.
- **During a rollover,** of the algorithm or of the key alone, an otherwise
  valid token passes if the reader already has its signing key or fetches
  it successfully on that request. A reader whose last load held the Next
  key accepts its first token with no unknown-`kid` reload. One that lacks
  the key and is free to refresh fetches it on that token. One that lacks it
  while its unknown-`kid` refresh is on cooldown answers 401 until a
  successful refresh supplies the key: an unknown-`kid` one after the
  cooldown or, in a janiform validator, a periodic one, which the
  cooldown does not hold back. A separate janiform resource server fetches
  `/jwks` at discovery, for an unknown `kid`, and once its set is 5 minutes
  old (D28; `tests/remote_rollover.rs`).
- **States**: Next (published, not signing; at most one), Current
  (published, signing; exactly one), Retired (published for at least
  `retired_at` + access token lifetime, and removed at the ring's first
  write after that, not by the clock; a compromise rotation drops it at
  once, ADR-0014). The ring has a generation number.
- **The published key set** (`GET {issuer}/jwks`) holds the public half
  of every Next, Current and Retired key, with `use` `sig`, `alg` and
  `kid`: for an Ed25519 key `kty` `OKP`, `crv` `Ed25519` and `x`, never
  `d`; for an ML-DSA key `kty` `AKP` and `pub` (RFC 9964), never `priv`;
  for an RS256 key `kty` `RSA`, `n` and `e`, never `d` or another private
  member.
  In normal rotation
  (periods longer than the Retired window) it holds up to three keys: the
  Retired one tokens may still carry, the Current one, and the Next one.
  A manual rotation inside the Retired window of an earlier one keeps
  each Retired key published until its own window ends, so the set may
  then hold several Retired keys.
- **`/jwks` serves a snapshot** (janiform#45). Anyone may call it, so it
  does not read the key store per request. Its refresh period is
  `jwks_refetch_interval` (60 s by default), lowered to half the publish
  lead and half `key_ring_deadline` if longer and raised to 1 s if
  shorter: half, as the own validator reloads from half its deadline, so
  a refresh is due well before the snapshot can no longer be served, and
  a request that arrives while one loads is still answered with the set.
  A failed refresh is next tried by the first request a full period
  later, whichever setting made the period. When the failure came less than a period before the
  serve limit, requests from the limit until the retry can get a 500 even
  if the store has recovered: at the defaults, up to a minute of them.
  (Half `key_ring_deadline` never ends up the period above the floor:
  configuration refuses an interval that is not below it.) The 1 s floor is
  applied last, so a lead or deadline of 2 s or less leaves no such
  margin, and one under 1 s makes the period longer than the serve
  limit: on a healthy store, every request from the age of the lead
  until the snapshot is 1 s old gets a 500. Config accepts any lead and
  deadline above zero; refusing such values would be a new
  `ConfigError`, a decision for the maintainer. A request that finds the
  snapshot a period old refreshes it, if a period has passed since the
  last attempt, failed or not, both on the monotonic reading, and the
  snapshot's age counts from before its load. One refresh runs at a
  time, and a request that finds one running serves the snapshot as it
  is, without waiting. With no snapshot to serve (none loaded yet, or the
  one there is too old), it waits for that refresh for at most 5 seconds:
  a burst at an instance's first use, or after an idle spell, would
  otherwise get a 500 for all but its first request (janiform#309). After
  the wait it is answered from the snapshot there is by then, or with a
  500, and does not read the store. The refresh runs in a task of its own,
  so a request dropped while it runs does not stop it (janiform#50). A load
  that hangs is given up as failed after 15 seconds, and until then no
  other refresh runs on that instance. Once the snapshot is too old, each other request waits,
  and gets a 500 only if there is still nothing to serve: a signer or a
  rotation on this instance can put a new snapshot there meanwhile. The wait uses tokio's timer, as the own
  validator's does (below). A failed refresh leaves
  the snapshot and its age; the last good set is served while younger
  than both `key_ring_deadline` (D28) and the publish lead, then the
  route answers 500 until a refresh succeeds. The instance's own writes
  (the first key, a lazy rotation, a host rotation) reach the snapshot at
  once, since the signer and the rotation hand it the rings they read and
  write; another instance's reach it at the next refresh. So a key
  published with its lead is in every instance's answers by a lead
  after it was written to the store. The lead itself counts from the
  clock reading the signer took before it read the ring, which is
  before that write, and on the writing instance's clock. So another
  instance can answer without the key after it first signs: one whose
  last good load began before the write ended, and whose later
  refreshes have failed or are still loading when the key first signs.
  It can do so for as long as lay between that clock reading and the
  end of the write (the read, the plan and the write), plus the skew
  between the two clocks. A key that signs with no
  lead may be missing from another instance's answers for up to a
  refresh period (ADR-0014, Consequences). The answer carries
  `Cache-Control: public, max-age=N`, with `N` the largest whole number
  of seconds for which the snapshot's age plus `N` stays below the
  refresh period, so a client that honours it holds no older set than
  the instance serves. The 500 carries `no-store`.
- **Key material**: the ring stores each private key as its 32-byte
  seed, and an RS256 one as a PKCS#8 document. An Ed25519 key is stored with
  `seed` and no `alg`; an ML-DSA key with `alg` and `ml_dsa_seed`, so a
  version that knows Ed25519 alone fails to read the ring rather than
  misreading the key (ADR-0027 D117). An RS256 key is stored with `alg` and
  `rsa_pkcs8`, which any earlier
  version refuses in the same way (D124); a key that isn't RSA of 3,072 bits
  is refused when it is read.
  Generating an Ed25519 key moves the PKCS#8 wrapper `ed25519_pem` from
  `tests/common/fake_idp.rs` into `src`: a seed from the OS random number
  generator (RFC 8725 section 3.5) behind the fixed
  16-byte DER prefix of an Ed25519 private key, as PEM, which
  `CoreEdDsaPrivateSigningKey::from_ed25519_pem` reads. `rand` and
  `base64` are already dependencies.
- **The signer holds no ring.** Before each signing it reads the ring
  from the store (`load()`): one key store read per issuance, that is per
  `/token` request that issues a token, and not on every bearer validation
  (D24): janiform's own validator reads it only to reload its copy (below). `GET {issuer}/jwks` reads it at most once per refresh period
  per instance (`jwks_refetch_interval`, at most half the publish lead and half the key ring deadline, at least 1 s), whatever its request rate (janiform#45, above). A failed read fails the request (ADR-0012); there is no cached
  ring to fall back to. So a rotation by any instance, by the clock or by
  the host, reaches every instance's next issuance.
- **The first key.** When `load()` finds no key (a store never written,
  generation 0), the signer creates one and writes it as Current with
  `replace(0, ring)`. A signer whose write conflicts uses the ring that
  won, so instances racing on an empty store produce exactly one key.
  The first key has no publish lead: there is no earlier key for it to
  overlap. Until then the published key set is empty.
- **Rotation is lazy**, at issuance, with compare-and-set on the store
  (**Decided (D5)**): a Next key is created a publish lead
  before the rotation period ends; at the end, Next becomes Current and
  Current becomes Retired; expired Retired keys are dropped. Two
  instances racing write one ring; the loser uses the ring that won. The
  host may also rotate at once (`rotate_signing_key(compromised)`, new);
  with `compromised` every key in the ring is dropped, Current, Next and
  Retired, since a compromise yields every private key in it, and a new
  key becomes Current (ADR-0014). A key the same handle began before that
  call, and writes while it runs, is dropped too (ADR-0027 D125).
  Because every signing starts from `load()`, an instance other than the
  one the host called signs with the new key from its next issuance; it
  does not wait for its own clock rule.
- **Janiform's own validator** reloads the ring from the store on an
  unknown `kid`, under ADR-0008's rules: reject-only precheck first, at
  most once per interval on the host clock, one reload at a time (within
  the copy's deadline, a request that finds one running does not wait for
  it, and is refused if the copy lacks the key), the reload replaces the cache. An instance
  whose copy lacks a new key fetches it on that key's first token, with two
  exceptions. An earlier unknown `kid` may have spent that instance's
  interval: a forged token's, which ADR-0010 already accepts as a bound, or
  another new key's, whether its reload succeeded or not. The new key's
  tokens are then refused until a successful reload supplies the key: a
  periodic one, on an interval of its own, or an unknown-`kid` one once the
  interval has passed. And a valid token signed by
  a key the copy lacks (a new key with no publish lead, after a
  compromise rotation or a host rotation with no Next key) is refused
  with 401 if it arrives, within the copy's deadline, while another
  request's reload is running, even when that reload brings the key in.
  It verifies once that reload has finished, if the resulting copy is still within its deadline: the
  age counts from before the load, so a slow one can use the deadline up.
  The refused request spends no interval. Waiting for the
  reload instead would let a store whose load hangs hold every such
  request open, and any sender can name a key the copy lacks. Past the
  deadline a request does wait for a reload that is running, for at most
  5 seconds: no token can be accepted against the stale copy, and an instance that
  was idle would otherwise refuse all but the first of a burst of valid
  requests (janiform#307). After that wait it does not repeat the reload:
  if the copy is still past its deadline, the request is refused. If the
  copy lacks the token's key, the request may still run the unknown-`kid`
  reload, and then waits for it. Either reload runs in a task of its own,
  so a request dropped while it runs, by a client that hangs up or a
  host's timeout, does not stop it (janiform#50), and a load is given up as
  failed after 15 seconds. So the request that starts a reload waits for at
  most 15 seconds, and one that arrives while it runs for at most 5, or not
  at all within the deadline. A token can need two reads, the reload that is
  due and then one for its `kid`: 30 seconds at most, or 20 if it joined the
  first. A host's HTTP timeout may be shorter than any of these: it ends
  that request, and the reload goes on. This is a stopgap until the owner
  tasks of ADR-0018. The wait and that limit use tokio's timer,
  so the runtime that builds the resource server, which loads the copy
  first, and the one that serves requests must have it enabled
  (`enable_time` or `enable_all`).
- **A remote validator** (another process, a `resource_server` pointed
  at this issuer over HTTP)
  sees the key set only through its own fetches: ADR-0008's, for an unknown
  `kid`, and D28's, from the refresh age. The Retired window is
  what keeps live tokens verifiable after it refetches for a new key.
  Remote validation of janiform's tokens needs RFC 8414 discovery in
  `resource_server`, which today reads only OpenID Connect discovery
  (ADR-0010, Consequences); that is follow-up work, not in the increments
  below.

**Decided (D28).** The window at another instance's validator
(per-instance state, janiform#31) is closed this way:

1. **Key ages are measured on a monotonic reading.** ADR-0004's host clock
   gains one if it lacks it (it has only `now() -> SystemTime` today,
   `src/clock.rs`): std `Instant` by default, drivable in tests. Janiform's
   own key ring has a hard deadline at 5 minutes (it is reloaded before
   it reaches it). An external key set is refreshed at 5 minutes, with a
   hard deadline at 15 minutes. All are host-configurable, the own ring's
   as the external set's, so both key sources behave alike (the maintainer's
   decision). The provider's `max-age` may cause an earlier
   refresh, never a later one. The age counts from the last *successful*
   load.
2. **Past the deadline, fail closed.** Every request checks the deadline,
   and a token is refused while the key set is past it. A failed refresh
   never resets the age.
3. **`iat` is required**, as part of the full RFC 9068 section 2.2 claim
   set ([Access tokens](#access-tokens)): the RFC 9068 profile that `typ:
   at+jwt` already demands. `Claims` in `src/bearer.rs` gains it in
   janiform#32.
4. **`exp − now ≤ access token lifetime + 60 s`.** This bounds the
   remaining life of a token forged with a compromised key, whatever
   `exp` it carries. `exp > iat` is kept as a sanity check. There is no
   check against a future `iat`, since ADR-0010 allows zero skew.

Built for the own key ring in `src/own_keys.rs`, and for an external key set
at a resource server in `src/jwks.rs` (janiform#292; ADR-0008, "The age limit
at a resource server"): `ProviderConfig::with_jwks_refresh_age` and
`ProviderConfig::with_jwks_deadline`. The external provider's `max-age` is
not read. An ID token at sign-in is not held to the limit.

Tests: the wall clock rolls partly back while the monotonic reading
advances, and the key set still expires after 5 real minutes; and a key
is removed, the deadline passes with the store unavailable, and the token
is refused.

## The scope declaration

ADR-0015 records this.

```rust
pub struct Scope { /* name, description, implies, advertised */ }
impl Scope {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self;
    pub fn implies<I: IntoIterator<Item = S>, S: Into<String>>(self, names: I) -> Self;
    pub fn advertised(self) -> Self;
}
/// What a request with no `scope` receives (D9). Required at construction,
/// so no host gets "none" by omission.
pub enum DefaultScopes {
    /// The token carries an empty scope: it identifies its holder and passes
    /// only where no scope is required.
    None,
    /// These declared names; an undeclared or empty list is a `ScopeError`.
    Some(Vec<String>),
}
pub struct Scopes { /* validated; no public constructor besides new */ }
impl Scopes {
    pub fn new(entries: impl IntoIterator<Item = Scope>, default: DefaultScopes) -> Result<Self, ScopeError>;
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
  outside the declaration; a requested or default name granted when the
  client's allowed scopes satisfy it, D9); the
  authorization server metadata (`scopes_supported`: every name, left out
  when none is declared); the
  protected resource metadata (`scopes_supported`: the advertised names);
  the challenge and the 403 of ADR-0011 (the required scope, now checked
  with `satisfies`).
- **Tokens carry granted names unexpanded** (D8), so a narrowed hierarchy
  applies to tokens already issued.

## The stores

ADR-0012 records this (**Decided (D2)**: two traits, `GrantStore` and
`SigningKeyStore`, with one compare-and-set vocabulary; **Decided
(D3)**: the browser leg in process, moved to a pending store of its own
by ADR-0021 D93 and ADR-0024, as built). Both traits follow the existing
seams: `Send + Sync + 'static`, methods returning `BoxFut`, held as
`Arc<dyn ...>`, added to `tests/dyn_compat.rs`.

**One compare-and-set vocabulary.** Every atomic step in both traits has
the same shape: the caller names the state it expects (a generation, a
code not yet redeemed, a current refresh token, a `Pending` grant), and
the store writes only if that still holds, and says which way it went. A
generic compare-and-set key/value adapter, on which both traits could be
built, may come later.

**Admission limits.** Authentication bounds who writes, not how often. A
client or a signed-in principal could otherwise fill the store with live
codes or grants. The store contract therefore includes a cap on live
codes and on live grants, per principal and per client, and refuses a
write once either is reached. A principal's cap of live codes is far
below a client's, so one person cannot hold all of a client's codes and
lock out its other users, and it counts her codes at each client apart
(**Decided (D54)**): twenty unredeemed codes at one client do not refuse
her a code at another. A second, larger cap counts her live codes at
every client together, pre-registered or not (**Decided (D57)**): a
CIMD id costs nothing to mint, so without it one person could hold
her cap at each of unboundedly many ids. `MemoryGrantStore` sets it to
100 (`DEFAULT_PRINCIPAL_TOTAL_CODE_CAP`), five clients' worth of the
cap at one client and a tenth of one client's cap. A grant counts toward the cap from the take
(D38) until it is revoked, and no longer than its code's expiry plus
60 s while `Pending`, or its `live_until` once `Active` (**Decided
(D47)**): the cap bounds the grants alive at once, not the grants a
person or client may ever have. It is part of the contract, not an
in-process counter, so it holds across instances (janiform#31).

`GrantStore` (new). Tokens and codes appear only as `TokenDigest`, the
SHA-256 of the token. A grant is `Pending`, `Active` or `Revoked`.

| Operation | Atomicity required |
|---|---|
| `put_code(CodeRecord) -> Stored \| AtCapacity` | a single write, refused when the code's principal already holds its cap of live codes at the code's client (D54) or its larger cap across all clients (D57), or its client its own, larger, cap |
| `take_code(digest, grant, now) -> Fresh { code, generation } \| Redeemed { grant } \| Unknown \| AtCapacity` | one linearizable step: at most one caller gets `Fresh`, and for it the code becomes a tombstone `Redeemed { grant }` and a grant record with that id appears as `Pending`, at the subject's generation read in the same step, which `Fresh` answers for the first access token's `jf_gen` (D12); the tombstone lives until the code's expiry. `AtCapacity` when the principal or client already holds the cap of live grants at `now`: the code is spent and no grant appears (answered `invalid_grant`, recorded `grant_capacity`). A grant is live until it is revoked, and a `Pending` one no longer than its code's expiry plus 60 s, an `Active` one no longer than its `live_until` (D47); a store may forget a grant once it is not live, but an unrevoked `Active` one only past its absolute end too, since a refresh reads it, and its used digests, until then (D6, D11) |
| `activate_grant(grant, refresh, live_until) -> Activated \| Revoked` | compare-and-set `Pending → Active`, storing the first refresh token, if any, and `live_until` (D12a) in the same step; fails on `Revoked`, and on a grant the store does not hold (one it forgot included). `refresh` is a `RefreshIssue`: the token's digest, its `expires_at` (the earlier of its own lifetime and the grant's absolute end, D6) and the grant's absolute end, `grant_ends_at`, which the store keeps as the grant's. From `live_until` the grant no longer counts toward the cap (D47) |
| `refresh(digest) -> Option<RefreshView>` | a read, used for the early checks |
| `rotate_refresh(presented, next, now, live_until) -> Rotated(grant) \| Reused { grant, entry } \| Unknown` | one step: if `presented` is current, unused, unexpired and the grant live, mark it used, make `next` current and raise `live_until` to the max of its old value and the new one (D12a); if it is a used token of a live grant, revoke the grant in the same step, whether or not the used token has expired, and answer the grant's entry live at `now`, the one written, so the instance that revoked holds it with no second call (invariant 47). A used token of a grant already revoked answers `Reused` with the earlier revocation's live entry, from a store that still holds the grant, or `Unknown`, from one that has forgotten it as D47 allows; nothing rotates, and the request is `invalid_grant` either way. `next` is a `RefreshIssue`, as for `activate_grant`; "unexpired" is `now` before `presented`'s `expires_at`. The grant's absolute end is the `grant_ends_at` stored at activation: where `next` names another, activation's wins, so a rotation never moves the end, and a token is dead at that end whatever its own `expires_at` says (D6). Used digests of an unrevoked grant are kept until the grant's absolute end, and may go with a revoked grant (D47): one per rotation per live grant, at most `I` × grant lifetime + `B` across the deployment ("Refresh with rotation") |
| `revoke_grant(grant, now) -> Option<Revocation>` | after `Ok`, no rotation of that grant succeeds, and a `Pending` grant never activates: revocation is sticky. In the same step, a grant entry is written when the grant's `live_until` is ahead of `now` (D12a), and answered, so the revoking instance holds it at once; `None` when none was written. A grant already revoked writes nothing again, and answers as `rotate_refresh` does for a reuse of one: the earlier revocation's live entry, or `None` from a store that has forgotten the grant (D47). Refresh step 3 calls it on a used token, and the instance holds what it answers |
| `issue_service(issuer, subject, live_until) -> generation` | one linearizable step on a service account's subject record ("Two boundaries"; D12a): raise its `live_until` to the max of its old value and the new one, and answer its generation, the token's `jf_gen` (0 for a subject with no record). Ordered against `revoke_subject` as a take is: after it, the new generation; before it, `live_until` raised in time for the revocation to write the subject's entry |
| `revoke_subject(issuer, subject, now) -> SubjectRevocation` | every grant of that principal, as `revoke_grant`, and the subject's generation advanced, in one step; a grant reserved by `take_code` records the generation current in that same linearizable step (D12). In the same step every code of that principal not yet taken is forgotten, so its later `take_code` answers `Unknown`: a code issued before the revocation is never redeemed after it. A subject entry is written when the subject's `live_until` is ahead of `now`, replacing any older one (D12a). Answers the new generation and every entry written |
| `revoke_client(client, now) -> Vec<Revocation>` | every grant of that client, as `revoke_grant` at `now`, and, in the same step, every code of that client not yet taken forgotten, so its later `take_code` answers `Unknown`; answering every entry written (D74, proposed) |
| `revoke_token(issuer, jti, until, now)` / `revocations_since(cursor, now) -> RevocationPage` | the revocation list: an entry is written with its expiry, and the store may forget, in the same step, the entries dead at `now`; the read returns the entries written after a cursor that are still live at `now`, with the cursor to ask with next, for the poll (D12) |
| `use_assertion(client, jti, exp, now) -> Fresh \| Replayed` | compare-and-set: at most one caller gets `Fresh` for a client's `jti`, which is then refused as `Replayed` until its `exp` (D21) and kept until `exp` + 60 s, so a caller whose clock is ahead cannot drop a use another instance still sees as live. A `jti` is at most 256 bytes (`MAX_JTI_BYTES`). Entries are bounded by the assertions accepted within the maximum assertion lifetime (D34) plus 60 s; where the `/token` bucket (D12a) is charged, and so the bound under load, is D35, below |
| `charge_issuance(share, limit, instance, now) -> Charged \| Exhausted { retry_after } \| ClockDisputed { behind, retry_after }` | one linearizable step over two token buckets, the deployment's and `share`'s, a pre-registered client's or a principal's (D12a, D35, D57), charged both or neither by every call, a public client's redemption only once its code checks out (D49): each kept as `full_at`, the instant it is full again (none: full); a caller more than 60 s (`MAX_CLOCK_SKEW`) behind the store's clock (the `t` of its last charge) is `ClockDisputed` and moves nothing, until the dispute of its `instance`, measured on that instance's clock, has lasted 60 s with no trusted call (charged or refused) and that instance's `now` is 60 s past its last give-way, if any, when the store gives way (its clock to `now`, every bucket lowered to empty there, and the give-way recorded); a dispute begins again when its instance's `now` is more than 120 s (`DISPUTE_WINDOW`) past its start; otherwise a charge is taken at `t`, the later of `now` and the store's clock; with capacity `C` and interval `T`, a charge fits from `start` = max(`full_at`, `t`) when `start + T − t ≤ C × T`; when it fits both, both become `start + T` and the clock `t`, otherwise nothing more changes and `retry_after` is the longer wait. `retry_after` is the wait on the caller's own clock. No charge lowers a `full_at`. A clock behind by up to 60 s sees the buckets as the clock ahead left them; a clock further off is handled as in D35, below. A share's bucket may be forgotten once full at the store's clock. Of concurrent charges, no more succeed than the buckets hold |
| `consent` / `put_consent` / `add_consent_scopes` / `revoke_consent` | remembered consent (D13): a read, and three single writes keyed by principal, client and resource. `add_consent_scopes` makes the union of what is held and the names given in one step, and is how janiform remembers a consent, only for a pre-registered client that is not public (D50): a `revoke_consent`, another add or a `put_consent` is ordered wholly before or after it, so a revocation that lands while a consent is remembered is not undone and two remembered at once both count (#74); on SQL, one upsert statement or a `SELECT ... FOR UPDATE` transaction. Janiform reads the consent first only to skip an add that would change nothing. `put_consent` replaces what is held, for a host that sets a consent outright |

**Where the `/token` bucket is charged** (**Decided (D35)**; the
maintainer, janiform#43, 2026-10-30, accepting the proposal of
increment 2). The two readings this table left open were per request,
before client authentication, and per issued token. The decision is
neither: **once per request that authenticates as a client**, after the
assertion's signature and claims have verified and before
`use_assertion`, against the deployment's bucket and that client's
share, whatever the request then asks for. **One exception, a public
client** (**Decided (D49)**): it only identifies itself by `client_id`, so
its code redemption is charged nothing before `take_code`, and to the
deployment's bucket and its own share together once the take is `Fresh`
and steps 3 to 7 have passed (above, "Why a public client's charge waits
for the code"). **A CIMD client** (**Decided (D57)**) is a public
client whose id costs nothing to mint, so its redemption is charged to
the share of the principal its code was issued to, not to a share of
its id. One person's ten ids hold one share, not ten, and the store
keys no bucket by an id. A pre-registered client keeps its own share:
the host fixes how many there are. The principal's share is the same
size as a client's, and is used only by that principal's CIMD clients.

- Charged before client authentication, any sender, with no key at
  all, drains the deployment's issuance, and the per-client share is
  keyed by a client id the sender only claims, so anyone can starve a
  named client by naming it.
- Charged per issued token, the bucket bounds the JWTs issued, which is
  what D12a's bound on the revocation list needs, but not the
  `use_assertion` entries: a client whose key is stolen, or which
  misbehaves, writes a fresh `jti` with every request that asks for a
  scope or resource it lacks, each refused after its `jti` is recorded,
  without limit.
- Charged at this point, both bounds hold. Tokens issued ≤
  requests charged, so D12a's bound is unchanged; and the live
  `use_assertion` entries ≤ `I × (L + 60 s) + B`, `L` the maximum
  assertion lifetime (D34), since an entry lives at most `L` + 60 s
  (kept 60 s past its `exp`, `use_assertion` above) and each was
  charged. Only a holder of a registered key can be charged at all.
- The cost: someone who has captured one valid assertion (in transit or
  in a log, the threat named in [Threats](#threats-considered)) can
  replay it until its `exp`, and each replay is charged to that
  client's share before `use_assertion` refuses it, so the replays can
  keep the share empty. The client is then refused issuance (503) until
  the assertion's `exp`, at most `L` after the capture, plus the time
  its share takes to refill once the replays stop: one client interval,
  `1 / (I × share)` (0.1 s at the defaults below), before its next
  token, and `B / I` (10 s at the defaults) before its whole burst is
  back. The share confines the denial to that one client: the replays
  spend at most the share's rate of the deployment's bucket, and every
  other client keeps the rest. The attacker gains no token.

**As built (janiform#43).** The bucket lives in the grant store, as a
new atomic step of ADR-0012's contract, `charge_issuance` (table
above), run by its contract tests (`tests/grant_store.rs`): one bucket
for the deployment, shared by every instance on the store, so D12a's
bound holds for the deployment and not `N` times over for `N`
instances. A client's share is **one fixed fraction of `B`, the same
for every client** (**Decided**, janiform#43; no per-client setting),
and the same fraction of `I`: a share refilling at the whole rate
would let one client hold the deployment's whole rate once its burst
was spent. Each request is charged to both buckets, and is refused
unless both hold a charge; a refused charge takes from neither. The
charge is in `authenticate` (`src/token.rs`), after the signature,
`aud`, `exp` and `nbf` checks and the `jti`'s presence and length, and
before `use_assertion`. Over the limit `/token` answers 503 with
`Retry-After` in whole seconds, rounded up and at least 1 (D12a), and
no body, since it is not an RFC 6749 error (`Retry-After` is not
listed in `Access-Control-Expose-Headers`, so a browser-based client
cannot read it: no such client exists before increment 3, which should
expose it); its audit record is
`Rejected`, tagged `issuance_limit`, with no client, like every refusal
before `use_assertion`. A refused request records no `jti`, so the same
assertion succeeds once the bucket refills.

**Defaults** (**Decided**: the limit has sensible defaults, so a host
need not know it exists; janiform#43). Each is an optional
`AuthorizationServerConfig` setting:

| Setting | Default | Why |
|---|---|---|
| `I`, `with_issuance_rate` | 100 requests a second | a token lives 5 minutes (D6), so 100 a second serves 30,000 clients or sessions renewing once per lifetime, more than one host of an embedded library is sized for |
| `B`, `with_issuance_capacity` | 1,000 requests | ten seconds of `I`: a restart of many workers that each ask for a token at once is not refused |
| client share, `with_client_share` | 1/10: 100 at once and 10 a second per pre-registered client, and per principal for its CIMD clients (D57) | a service account asks once per lifetime per worker, so 100 at once covers a fleet's restart; one client, one replayed assertion, or one person with any number of CIMD ids, cannot spend more than a tenth of the deployment's issuance |

`with_authorization_server` refuses a zero rate or capacity, a share
outside (0, 1], and a share of under one request of `B`.

**Bounds at the defaults.** `T` = 360 s (the 5-minute token lifetime
plus 60 s), and `L` + 60 s = 360 s for a `jti` (D34). With every clock
agreeing, D12a's revocation list holds at most 3 × (100 × 360 + 1,000)
= 3 × 37,000 = 111,000 entries, and `use_assertion` at most 100 × 360 +
1,000 = 37,000. With clocks up to 60 s apart (below), a window holds 60
s more refill: 3 × (100 × (360 + 60) + 1,000) = 3 × 43,000 = **129,000**
entries, and 100 × 420 + 1,000 = **43,000** `jti` entries. Those are the
bounds; the first pair holds only with clocks in step.

The buckets refill on the latest of the callers' host clocks within
the runbook's skew: the store takes each charge at the later of its
`now` and its own clock, the time of its last charge. A call from an
instance whose clock is behind by up to 60 s (the multi-instance
runbook, item 4) then sees the buckets as the instance ahead left them.
While they hold charges it is served: on its own clock they would look
up to 60 s from full, and it would refuse every request for the skew.
When the instance ahead has emptied a bucket and gone quiet, though, the
bucket refills on the time of that instance's last charge, and the
caller behind waits up to the skew longer than a caller in step would;
`retry_after`, and so `Retry-After`, counts that wait on the caller's
own clock, so a client is not sent back once a second to be refused.
The price of the other direction is that a clock ahead runs the buckets
up to 60 s ahead of real time for as long as that drift lasts: the
offset does not grow, so over any window `W` the deployment issues at
most `I × (W + 60 s) + B`, the bounds above.

**A clock more than 60 s off** (an NTP step, a resumed virtual
machine). The store cannot tell, from one call, whether the caller's
clock or its own is wrong: a caller far ahead of the store's clock
looks the same as a store that has been idle, and a caller far behind
looks the same as a store whose clock a far-ahead caller set. So:

- **A caller more than 60 s behind the store's clock is disputed.** It
  is answered `ClockDisputed`, which `/token` turns into 503 with
  `Retry-After` (at most 60 s: the time until the store would give way,
  counting no more than 60 s of a cooldown, below; janiform#55) and an
  audit record tagged `issuance_clock`, and it
  moves nothing: no bucket, and not the store's clock. Lowering a
  bucket from a clock behind would make it read full to every correct
  instance, so nothing a disputed caller sends may do it.
- **The store gives way** only once one instance's dispute has lasted
  60 s, on that instance's own clock, with no call it trusts in
  between (any call that is not disputed, charged or refused, ends every
  dispute), and not within 60 s of its last give-way to that instance
  (below). Then its clock goes to the caller's `now`, and every bucket
  is lowered to empty there, the one point where a `full_at` is lowered.
  Janiform names the instance in each charge (`InstanceId`, made once
  per composed token endpoint, from 16 random bytes), so a dispute is
  never measured from one clock's start to another clock's `now`: with
  one start shared by every caller, two instances behind by amounts more
  than 60 s apart made the store give way at once, on every pair of
  calls (reviews 2803 and 2804 of janiform#53). The id is per endpoint,
  not one per process, because each endpoint reads one `Clock`, and two
  hosts in one process on different clocks must not share one.
- **A dispute begins again** when its instance's disputed `now` is
  before its start or more than 120 s (`DISPUTE_WINDOW`) after it, so
  one clock that flaps between two offsets far behind cannot end its
  own dispute at once. The cost: an instance must call between 60 s and
  120 s into its dispute to win it, so one that calls less than once a
  minute can miss that window every time and is never given way to (it
  stays refused, 503). A clock that jumps forward by between 60 s and
  120 s while disputed still ends its own dispute early: within the
  window, the store has no way to tell that jump from time passing.
- **One give-way per instance per 60 s on its clock.** The store
  records each instance's `now` when it gives way to it, and does not
  give way to that instance again until its `now` is 60 s past that; no
  call, trusted or not, ends this cooldown. So one clock flapping
  between two offsets behind that are 60 s to 120 s apart, which ends
  its dispute on every flap, is given way to at most once a minute
  (review 2806 of janiform#53: without the cooldown, 480 charges
  against a bound of 123 over 120 s, and 600,000 against 60,900 over 10
  minutes at the defaults). The cooldown runs on that instance's clock,
  so it is one per minute of real time for a clock that does not jump
  forward while disputed; a clock that does can shorten its own
  cooldown by the jump (one behind by `A` that keeps doing it, about
  `A / 60 s` give-ways more, below), and one stepped back after a
  give-way waits longer, though it is told at most 60 s.
- **A caller far ahead is served on its own clock** (an idle store
  must refill), and moves the store's clock ahead.

What follows, in each direction:

- *One instance far behind.* It is refused on every request and moves
  nothing; the correctly clocked instances are served exactly as before,
  within their bound, however the two interleave, as long as any of
  them calls at least once a minute (a refused call counts). If none does, the store gives
  way to the clock behind after 60 s; the correct instances then return
  to buckets that read full, which at the defaults (`C × T` = 10 s, under
  the minute they were away) they would have been anyway.
- *One instance far ahead.* It is served at the normal rate on its own
  clock, and the others are disputed, 503, while it keeps calling at
  least once a minute: issuance stays within the bound, but the correct
  instances are the ones refused. At least 60 s after its last call, or
  after its clock is fixed (it is then disputed too), the store gives
  way: 60 s into the first dispute a correct instance begins after
  that. The others are served again from empty buckets: no freeze until
  real time catches up, and no restart.
- *Several instances far behind, by different amounts.* Each dispute
  runs on its own instance's clock, so they do not add up: as with one,
  none is given way to while a correct instance calls at least once a
  minute.
- *One instance whose clock flaps* between offsets behind 60 s to 120 s
  apart: it is given way to once a minute, even while correct instances
  call, and each time the correct instances find a full burst `B`.
- *One instance far behind whose clock keeps jumping forward,* by 60 s
  to 120 s on each call while disputed (review 2809 of janiform#53):
  each jump ends its dispute, and each one past its last give-way by
  60 s on its clock ends its cooldown, so it is given way to faster
  than once a minute until its clock has caught up. A clock behind by
  `A` earns up to about `A / 60 s` give-ways more than one a minute
  (about 1,440 for a clock a day behind), each worth up to `B`. Its
  give-ways fall at least 60 s apart on its clock and each more than
  60 s behind the store's, which the correct clocks keep at real time,
  so over a window `W` they number at most about `1 + (W + A) / 60 s`,
  with `A` how far behind it was at the first; stepping back to jump
  forward again earns no more. Requiring the store's clock as well to
  advance 60 s between give-ways to one instance was not done
  (janiform#55): the store's clock goes back at each give-way and
  forward with any caller's. Measured from the clock the store gave way
  from, one reading far ahead (a clock once set a year on) would hold
  that instance's next give-way off until real time reached it, even
  when it is the correct clock taking the store back from another far
  ahead; measured from the clock it went to, it is the instance's own
  `now`, which the cooldown already uses.
- Each time the store changes hands, the side that takes it may find a
  full burst `B` it would not have had, so the joint bound can be
  exceeded by up to `B` per give-way: over a window `W`, at most
  `I × (W + 60 s) + B`, plus `B` for each give-way in `W`. Each
  instance is given way to at most once per 60 s on its own clock (the
  cooldown, above), so `N` instances far off whose clocks do not jump
  forward while disputed can cause up to `N` give-ways a minute (one
  that keeps jumping forward, about `A / 60 s` more, above), and a
  restarted process, a new instance id, starts with no cooldown. A
  change also needs 60 s of one instance's
  dispute with no trusted call, unless that instance's clock jumps
  forward by 60 s to 120 s while disputed (above). Either way the
  effect lasts as long as the drift does, not once.

**What the operator sees.** The instance the store disputes logs at
`warn`, at most once a minute of real time (kept on the monotonic
reading, not the wall clock in dispute), "issuance clock disputed", with
`behind_secs`, the skew; its token requests answer 503 with
`Retry-After` and are audited `issuance_clock`, except a public
client's code redemption, disputed only after its code is taken (D49):
503 with no `Retry-After`, the code spent and its grant revoked,
audited `issuance_clock_code_spent`. When an instance far
ahead is the cause, the warnings come from the *correct* instances, so
compare clocks across instances before fixing the one that warns (the
runbook, "What to watch").

**Follow-up (not built here):** time from the backend, the store's own
`now()` (a database clock), so that every charge is taken on one clock
and no caller's clock is trusted at all. That is the real fix for a
clock far off; the rule above only bounds the damage.

`SigningKeyStore` (new):

| Operation | Atomicity required |
|---|---|
| `load() -> KeyRing` | a consistent snapshot; a store never written returns the empty ring, generation 0. Called before every signing |
| `replace(expected_generation, KeyRing) -> Replaced \| Conflict` | compare-and-set on the generation |

`KeyRing` and its keys have redacted `Debug` impls, as `SessionId` and
`ProviderConfig` do. A host reads a ring through `KeyRing::generation`,
`KeyRing::keys` and `KeyRing::current`, and a key through
`SigningKey::kid`, `SigningKey::algorithm`,
`SigningKey::state` (`KeyState`: Next, Current or Retired) and
`SigningKey::created_at`, for example to confirm what a compromise
rotation dropped, or which algorithm signs now and which key waits
(ADR-0027 D122); none of them shows a seed. `load` should fail rather
than hang: a signing waits for it with no timeout of janiform's, and a
reload gives it up after 15 seconds. While one request's reload
runs, another waits for it only past the own ring's deadline, for at most
5 seconds, and is refused if the copy is still past it (D28). Within the
deadline it verifies against the copy as it is, so a token whose key the
copy lacks is refused. `MemoryGrantStore` and `MemorySigningKeyStore` hold
everything under one `Mutex` each, every critical section a single
operation, recovering from poisoning as `MemorySessionStore` does. A SQL
store can meet the contract with a transaction around a conditional
`UPDATE ... WHERE used = false` and a check of the affected row count.

Pre-registered clients are a value, not a store (ADR-0016, D15). The
pending authorizations, in process under D3, are in the pending store
as built (ADR-0024), shared by every instance (janiform#31).

## Audit

`AuditPoint` and `AuditRecord` (`src/audit.rs`) gain points and fields.
Once janiform drops `#[non_exhaustive]` repo-wide, each addition is a
break, noted in the CHANGELOG. (**Decided
(D27)**): new points `Authorize` (the consent answer), `Token` (every
token request outcome, each grant) and `Revoke`; and new optional record
fields `client_id`, `grant_type`, `scope` and `resource` (built in
increment 2 as `audience`, since `AuditRecord::resource` already holds
a check's resource). A record never
carries a code, a token, a digest, a secret, a client assertion, a key or
a key id. Each new point
is an HTTP route, so `OnAuditFailure` decides on a failed write, as at
login. Write order, so that `Reject` can always prevent what it rejects
(ADR-0006):

- **Consent allow**: validate, write, then create the code. On `Reject`,
  no code and no redirect with one.
- **Consent page**: a stale authentication at `GET {issuer}/consent`
  writes `Rejected` `auth_stale` once per pending authorization (D53),
  and a failed write goes to `OnAuditFailure` as at the answer and is
  written again at the next refresh.
- **Token, authorization code**: take the code, which reserves the grant
  as `Pending` (the code is spent either way, as the callback's pending
  login is), validate, write, then activate the grant and answer. On
  `Reject`, the grant is revoked (D48), so no live grant and no token;
  if signing fails after activation, the grant is revoked too.
- **Token, client credentials**: validate, write, then sign and answer.
  If signing then fails, a second `Error` record follows, tagged by what
  failed (`IssueError::reason`).
- **Token, refresh**: validate, write, then rotate. If the rotation finds
  reuse, a second record follows.
- **Revoke**: revoke, then write, as logout does: a failing sink cannot
  keep a grant alive. `Revoke` records `/revoke` and the handle's
  `revoke_subject` call (D27). The latter is not an HTTP route: its
  write follows the revocation and a failed write is returned to the
  host, never undoing it. When the grant store fails, each writes an
  `Error` record tagged `grant_store`, and `revoke_subject` returns the
  store's error whether or not that record was acknowledged. The handle has no `revoke_grant`: a direct
  `GrantStore::revoke_grant` call writes no audit record and reaches
  this instance's validator only on its next poll (the runbook,
  [Revoke one OAuth grant](runbooks/multi-instance.md#revoke-one-oauth-grant)).
  An audited `revoke_grant` on the handle is ADR-0020's, proposed (D84,
  D85; card P3), and not built.

Refusals are audited with stable reason tags (`invalid_client`,
`invalid_grant`, `invalid_scope`, `invalid_target`, `code_reused`,
`refresh_reused`, `consent_forged`, `pending_expired`, `auth_stale` (D18a), ...), which hosts
will match on (AGENTS.md invariant 12). Key rotation is logged at `info`
with counts and the generation. A lazy rotation is not audited
(ADR-0014); the host's own, `rotate_signing_key`, writes a
`RotateSigningKey` record, `Ok` or `Error` (ADR-0020 D85, D86).

## Security invariants

Each is stated so that a test can fail it, in the manner of ADR-0003.
"Refused" means no token or code is issued and no state changes but
those the flow makes on every outcome: a code taken is spent, a grant
reserved by it is revoked (D48; or, should that revoke fail, left
`Pending` until its code's expiry plus 60 s, D47), and a refresh that the audit rejects
leaves the existing grant as it was, unless the reuse or revocation
rule ends it.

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
   with ADR-0010's or ADR-0017's tag for that check. So is one that lacks
   any of the seven claims RFC 9068 section 2.2 requires, or carries one
   as `null` or with the wrong type (the validator: janiform#32).
4. `aud` is exactly the one resource the request named, verbatim, and
   that resource is configured. A request with none, several or an
   unconfigured one is refused with `invalid_target`.
5. `exp − iat` equals the configured access token lifetime, and `iat` is
   the earlier of two readings of the host clock: the one the `live_until`
   of the grant's or subject's record was counted from, and the one before
   the key ring's successful load. So `exp` + 60 s is never past that
   `live_until` (#245).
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
    redemption revokes the grant the first reserved. If that happens
    before the first redemption activates its grant, the activation fails:
    no live grant remains, and neither redemption returns a token.
    For a certificate-binding client, missing possession proof is refused
    before the take (ADR-0026 D112), so a fresh code is not spent and a
    spent-code replay without proof does not reach or revoke the grant.
    With valid client authentication and any proven leaf, a replay that
    reaches the tombstone still revokes it.
12. A code is redeemed only by its client, with its redirect URI, for its
    resource, with a verifier whose S256 hash is its challenge, before its
    expiry on the host clock. The checks run in the order listed in
    [Request flows](#authorization-code-with-pkce-upstream-login-and-consent-increment-3),
    and each position is tested.
13. Codes, refresh tokens and pending-authorization ids are 256 bits from
    a CSPRNG. Codes and refresh tokens reach the store only as SHA-256
    digests. None of them, nor a client assertion or an access token,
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
    `X-Frame-Options: DENY`), is served `Referrer-Policy: same-origin`,
    so a browser's `POST` of its form carries the issuer's `Origin` and
    no other origin is sent a referrer, and the default page escapes
    every string that came from a client.
19. The principal in a code is the one the upstream login or the live
    session authenticated, never a value from the request.

**Refresh and revocation**

20. A refresh token is used at most once, under any concurrency.
    Presenting a used one revokes its grant, even when that token has
    since expired, until the grant's absolute end; no later refresh of
    that grant succeeds.
21. A revoked or expired grant never yields a token again.
22. `/revoke` answers alike for a token that exists and one that does
    not, and changes only grants of the authenticated client.

**Clients**

23. A confidential client authenticates only by its registered method.
    A SPIFFE client presents a reusable JWT-SVID for its exact registered
    identity and the issuer alone, under current host-supplied trust
    (ADR-0025). Each successful authentication costs one issuance charge.
    The issued access token cannot outlive the SVID. Other confidential
    clients authenticate by a `private_key_jwt`
    assertion signed with one of its own registered keys, with `iss` =
    `sub` = its `client_id`, `aud` exactly the issuer and nothing else,
    `exp` present and within the maximum lifetime, and `jti` present. An
    assertion that differs in exactly one of these, or uses another
    client's key, or another authentication method, is refused with
    `invalid_client`, except over the issuance limit (31), which answers
    503 for an assertion that passed the checks before it. A `jti` is
    accepted at most once per client until its
    assertion's `exp`, under any concurrency and across instances sharing a
    store whose clocks are within 60 s of each other (`use_assertion`). A
    `jti` over 256 bytes is `invalid_client`, and the store is never asked
    about it. A failed client authentication is audited
    with `invalid_client`. Client credentials are issued only to a
    confidential client registered for that grant; its token's `sub` is
    its `client_id` and it carries no `jf_idp`.
24. Every user token carries `jf_idp`, and every client token does not.
    `jf_idp` only ever names a configured upstream issuer, and a token
    whose `jf_idp` names an unconfigured one is refused with `upstream`.
    A token validated in external authorization server mode yields the
    same principal whatever its `jf_idp` says (ADR-0017).

**Time, transport and audit**

25. The host clock is the only source of time for every check and stamp
    above (ADR-0004).
26. Token and revocation responses carry `Cache-Control: no-store`; no
    token or code is ever placed in a URL fragment, and no access or
    refresh token in any URL.
27. The token, revocation, key set and metadata routes never read a
    cookie, and answer alike with and without a valid session cookie.
28. Under `AuditMode::Required` with `Reject`, a rejected consent leaves
    no code, a rejected token request returns no token and leaves no
    grant it would have made live (a code's grant is revoked, D48; a
    refresh leaves the presented token unspent and its grant as it was,
    invariant 44), and a rejected revocation has still revoked.
29. CORS headers appear only on routes that read no cookie (D20). No
    response from the consent routes carries `Access-Control-Allow-Origin`,
    whatever the `Origin` (foreign, `null`, a look-alike or the issuer's
    own) and the method, and a cross-origin `POST` to the consent route is
    refused with 403. No response janiform writes carries
    `Access-Control-Allow-Credentials`.

**Stores**

30. Once a principal holds its cap of live codes at a client (D54), or a
    client its own, larger, cap of live codes, no further code is
    created for it there; once a
    principal or a client holds the cap of live grants, no further grant
    is, a grant being live until it is revoked or past its bound (D47).
    Each holds across every instance sharing the store.
31. Every token request that authenticates as a client is charged once
    to the issuance limit, after its assertion's signature, `aud`, `exp`
    and `nbf` checks and before `use_assertion`, and no request is
    charged before them; a public client's code redemption is charged
    once, to both buckets, only after a fresh take and steps 3 to 7, and
    nothing before (D49). A CIMD client's redemption is charged to the
    share of the principal its code was issued to, not to a share of its
    id (D57). Across every instance sharing the store, no share, a
    pre-registered client's or a principal's, is charged more than it
    holds and no more are charged than the deployment's bucket holds; a request over either is
    refused with 503, takes nothing from either bucket, and records no
    `jti`; the 503 carries `Retry-After`, but for a public client's
    redemption, whose code the take has spent. A caller whose clock is more than 60 s
    behind the store's moves no bucket while correctly clocked callers
    charge (D12a, D35; `tests/token_issuance.rs`,
    `tests/token_issuance_clock.rs`, `tests/grant_store.rs` and the
    `GrantStore` contract's issuance cases; D57:
    `ten_cimd_ids_of_one_principal_hold_one_share` in
    `src/cimd/flow.rs`).

**Client ID Metadata Documents (increment 4)**

Proposed with increment 4, for review with D55 to D73 (D57, D72 and D73
are decided; invariant 43 rests on D57). "The draft" is
draft-ietf-oauth-client-id-metadata-document-03. Tier 1 (ADR-0003) is
marked; each tier-1 invariant records its mutant in its model test's
module doc.

32. (tier 1) A metadata document is fetched only for a `client_id` that
    names no pre-registered client (D71) and passes the syntax check
    (D64), and only from an address outside the refused table (D59).
    This holds for every address a name resolves to (one refused address
    refuses the name), for an IPv4-mapped or NAT64 address, judged by
    the IPv4 address it embeds, and for a host given as an IP literal.
    The connection is made to the address resolved for the check, which
    is resolved once. No redirect is followed, no proxy is used, whatever
    the environment says, and the request carries no `Cookie`,
    `Authorization` or `Referer`, and `Accept: application/json` (the
    draft, sections 6, 10.7 and 11.1).
33. (tier 1) A fetch reads at most the size cap: a document of exactly
    the cap is read, and a longer one is refused, unread when its
    `Content-Length` says so; it finishes within the total time, a slow body included; and
    at most the in-flight cap of fetches run at once per instance, a
    request over it answered 503 with no fetch. After a failed attempt
    (a fetch error or a refused document), no other is made for that
    `client_id` within the attempt interval on the host clock: the
    attempt is stamped before the fetch is awaited, so a fetch whose
    caller went away uses the interval too (as ADR-0008's refetch does),
    and its hold is released when the fetch answers a valid document, so
    a document that may not be reused is not held for the interval
    after each fetch; its fetches still count toward the fetch cap. At most the fetch cap, 50 fetches of one `client_id`'s document,
    revalidations included, start in its window, one attempt interval
    from its first fetch, whatever its headers ask; a request past it is
    answered 503 with no fetch, never with a stored document its headers
    forbid reusing (D72). Concurrent requests for one `client_id`
    share one fetch, and count once. At most the attempt cap, 1,000
    attempts, is remembered per instance, the oldest forgotten first;
    the fetch cap's counts are held in the same attempts (D60, D72).
34. (tier 1) A document is accepted only if all of these hold, and any
    other is refused, with a stable tag, and never cached:
    - status 200 and a JSON content type (`application/json`, or a
      `+json` type); the body a JSON object with no member given twice;
    - `client_id` equal, as a string, to the requested `client_id`,
      which is the URL fetched;
    - `redirect_uris` present and valid (D65), and `client_name` a
      string not blank once cleaned and trimmed for the consent page:
      not empty, nor only marks (General_Category M) and the Braille
      blank U+2800 (D67);
    - no `client_secret` or `client_secret_expires_at`; no key in
      `jwks` with a private member; not both `jwks` and `jwks_uri`;
    - the declared authentication methods (the plural property
      preferred, `none` when neither is present, never RFC 7591's
      `client_secret_basic` default) include `none` and no shared-secret
      method, and filtering `grant_types` and `response_types` against
      `authorization_code` and `code` leaves something (the draft,
      sections 4, 4.1, 5 and 6; D65, D66).
35. A cache entry is a valid document only. It expires on the host clock
    within D61's floor and ceiling. A response marked `no-store` or
    `private` is never kept, since the cache is shared. One marked
    `no-cache` is kept only with a validator, and is never reused
    without a conditional request first. An expired entry is used again
    only when a conditional request for it is answered 304, never when
    the refetch fails or answers anything else, and a 304 to a request
    that sent no validator is a fetch error (D72). A failure never
    enters the cache. The cache holds at most its capacity. A changed
    `redirect_uris` is seen once the entry expires and not before, or,
    for `no-cache`, at the next request.
36. At `/authorize`, a fetch or validation failure answers janiform's
    error page, 400, or 503 for a transient failure or an instance over
    its fetch bounds, never a redirect (invariant 14). The redirect URI
    must be one of the document's, matched as D16 says. Every later refusal
    of the request at `/authorize` is the error page too: the URI is only
    what the owner of the `client_id` URL published, so a redirect there
    waits for a person to have signed in and answered the consent page
    (RFC 9700, section 4.11.2; janiform#289). The answer is the same with
    a live session, so it tells that owner nothing about who is signed in.
    The consent page
    and the consent answer use the client as validated at `/authorize`,
    held with the pending authorization, never a later cache read.
37. (tier 1) A CIMD client sees the consent page at every authorization
    (D13, D50): a consent in the store for its id, covering the request,
    is never read, and an allow writes none.
38. A CIMD client is public only. `/token` makes no outbound request for
    it (D63). An assertion, an `Authorization` header or a
    `client_secret` with a CIMD `client_id` is `invalid_client`;
    `client_credentials` for one is `invalid_client` or
    `unauthorized_client`, never a token; a pre-registered confidential
    client whose id has the shape of a URL is still refused without its
    assertion (`invalid_client`).
39. A CIMD client may have exactly the host's ceiling of scopes and
    resources (D55), never more, whatever its document says; its
    `scope` member is ignored. A scope or resource outside the ceiling
    is `invalid_scope` or `invalid_target`. Each name in the ceiling is
    declared, and each resource configured, or `compose` fails.
40. The default consent page escapes a hostile name and `client_id`,
    shows the name as the client's own claim (D67), the `client_id`'s
    host and the redirect URI's host, and warns when every redirect URI
    of the document is on a loopback host. Invariant 18's headers are
    unchanged. A host renderer's view carries the same facts.
41. The metadata carries `client_id_metadata_document_supported: true`
    exactly when CIMD is enabled (D58). A `client_id` equal to the
    issuer or the upstream issuer, or on the issuer's origin, is refused
    without a fetch (the draft, section 10.1). A trailing dot on the host
    does not make it another origin here.
42. No log line, audit record or error carries a document's body; a
    `client_id` is logged length-capped and escaped. A `client_id` over
    2,048 bytes is refused before any store call or fetch (D64, D69).
43. Once a principal holds its cap of live codes across all clients
    (D57), no further code is created for it at any client, CIMD or
    pre-registered, across every instance sharing the store
    (`tests/grant_store_codes.rs`: the cap at 99, 100 and 101 codes over
    100 clients, another principal and the same subject at another
    issuer not refused, and the model with the cap across clients).

**Refresh and revocation (increment 5)**

Proposed with increment 5, for review with D74 to D76. Invariants 20 to
22, the rest of 28, and 30 are this increment's too; these say what
they leave open. 48 to 50 hold only as D75, D74 and D76 are decided.
Tier 1 (ADR-0003) is marked; each tier-1 invariant records its mutant
in its model test's module doc.

44. (tier 1) A refresh runs its checks in the order of "Refresh with
    rotation": client authentication; the token's digest read (unknown,
    another client's, or of a revoked grant: `invalid_grant`); reuse (a
    used token revokes its grant, `refresh_reused`); the token's own
    expiry; required certificate-binding proof for an opted-in static
    assertion client (`invalid_request` if absent); scope and resource; then the audit write; then
    `rotate_refresh`. Reuse is found before expiry, so a used token
    that has expired still revokes. The write comes before the
    rotation, so a refresh the audit rejects leaves the presented token
    unspent and the grant as it was. Each position is tested. A refresh
    that succeeds answers a new refresh token, and the presented one is
    used from then on (D11). A refresh token expires at the earlier of
    its own lifetime and the grant's absolute end (D6).
45. (tier 1) Revocation is ordered by the subject's generation in the
    store, never by a timestamp (D12). Once `revoke_subject` returns,
    every grant created before it, and every token of such a grant, is
    refused, and no code issued before it is redeemed after it; a
    grant created after it from a code issued after it is not refused.
    This holds for a sign-in
    racing `revoke_subject`, a refresh in flight across it, two grants
    made at the same instant on the host clock, and a host clock set
    back across the revocation. A service account's token carries the
    generation read when it is issued, ordered the same way. `jf_grant`
    and `jf_gen` are read only from janiform's own tokens.
46. (tier 1) An entry is written to the revocation list only while a
    token it could match may still be accepted: a `(iss, jti)` entry
    only for janiform's own issuer and a live token, kept until that
    token's `exp` + 60 s; a grant or subject entry until its record's
    `live_until`, and none once that has passed. A subject has one
    entry, its newest cutoff. Live entries never exceed 3 × (`I` × `T`
    + `B`), with `T` the access token lifetime + 60 s, whatever is
    issued and revoked; a count above it is logged at `error` (D12a).
47. (tier 1) A revocation made through an instance is refused by that
    instance's validator from the next request on, and by another
    instance once its refresher's next poll has succeeded (#71,
    Decision 1). The validator reads no store on a request (D24). Until
    the list's first successful poll, the instance answers 503, never
    `invalid_token`, to every token whose signature and claims verify
    and that the list does not hold, with either choice: falling back
    to `exp` applies only to a list that has been polled. The list's
    age runs from its last successful poll, on the monotonic reading; a
    failed poll keeps the old list and its age. Past the maximum
    trusted age (default 30 s), the instance still refuses every entry
    it holds until that entry expires. A revocation it has not seen is
    then accepted until the token's `exp`, by default; with fail-closed
    chosen, it answers those tokens 503 again, as before its first
    poll, until a poll succeeds.
48. (Conditional on D75.) A confidential client's refresh is charged
    at client authentication, as every request is (D35). A public
    client's refresh is charged nothing until steps 2, 4 and 5 have
    passed, then once, to the deployment's bucket and the client's
    share together, or for a CIMD client its principal's share (D57).
    Over either, or with its clock disputed, it answers 503 with
    `Retry-After`, the presented token unspent and the grant as it
    was. A reuse (step 3) is never charged. A public client's `/revoke`
    with an access token is charged the same way, once the token is
    found to be janiform's, live and this client's; over the limit it
    answers 503 with `Retry-After` and has revoked nothing (D12a).
49. (Conditional on D74.) `/token` makes no outbound request for a
    CIMD client's refresh (D63). A CIMD client gets a refresh token
    only when the document validated at its `/authorize` listed
    `refresh_token` in `grant_types`. When a later `/authorize` fetches
    that id's document and refuses it because its `client_id` is not
    the id fetched, every grant of that id is revoked, through
    `revoke_client`, before the error page is answered, no later
    refresh of any of them succeeds, and no code of that id issued
    before it is redeemed after it.
50. (Conditional on D76.) A refresh checks invariant 6 against the
    configuration of the instance that answers it. A refreshed token's
    scope is the grant's, or the narrower one asked, less every name
    the declaration no longer declares or the client may no longer
    have, with no error for what was dropped. A resource the client may
    no longer have, or the server no longer issues for, is
    `invalid_target`. A client no longer registered is `invalid_client`
    at step 1. A refresh never widens a grant.

**Stores (increment 6)**

Proposed with increment 6, the Postgres store (D30). Through D30 the
increment proves the store halves of 10, 11, 20, 21, 23, 30, 31, 43,
45 and 46 against Postgres, through the same contract the memory store
passes; these are new. 51 and 52 are cases of that contract, so every
backend that runs it is held to them, the memory store included as far
as it can be (52 needs a store that can be reopened, which the memory
store cannot). 53 to 56 are the adapter's own; `tests/postgres_store.rs`
holds them for the Postgres store, as far as a test can. Tier 1 (ADR-0003) is marked; each tier-1
invariant records its mutant in its model test's module doc.

51. (tier 1) A poll of the revocation list never answers a cursor past
    an entry that poll did not return, with writers on separate
    connections committing concurrently: every entry written is
    returned by some poll of a chain of polls that starts from no
    cursor and passes each answer's cursor to the next, unless it is
    no longer live when the poll that would return it runs. A sequence
    alone does not give this: its numbers are handed out in one order
    and committed in another.
52. (tier 1) After every handle of a store is dropped and the store is
    opened again on the same data, every operation answers as a store
    that was never interrupted would: codes and their tombstones,
    grants and their state, refresh tokens and used digests, subject
    generations and `live_until`, the revocation list and its cursor,
    the issuance buckets and each instance's give-way, used assertion
    `jti`s, remembered consents, and the key ring with its generation
    (D30's restart). What the contract lets a store forget (D47; an
    instance's dispute) may be forgotten across a restart too, and
    nothing else.
53. (tier 1) Errors are not answers (ADR-0012). A serialization
    failure, a deadlock, a timeout or a lost connection is retried
    within the call or answered as `GrantStoreError` or
    `KeyStoreError`, never as `Unknown`, `Replayed`, `Conflict`,
    `AtCapacity`, `Exhausted` or any other answer of the contract. A
    call that fails leaves the store as it was before the call or as
    it would be after it, never half-way.
54. No store error and no log line of the adapter carries a key seed, a
    token digest, a `jti` or any other value of a call. An error keeps
    the backend's error code (for Postgres, the SQLSTATE) and the name
    of the operation, never the server's detail text, which can echo
    values. This extends invariants 7 and 13 to the new store.
55. Values round-trip exactly: an instant keeps its nanoseconds, a
    bound the memory store holds as never (one past what a `SystemTime`
    can hold) stays never, and ids at their maximum lengths
    (a 2,048-byte CIMD `client_id`, a 256-byte `jti`) and any UTF-8
    come back unchanged. The adapter answers what `MemoryGrantStore`
    answers for the same calls.
56. No answer depends on a connection's session defaults: its
    isolation level, read-only default, `search_path` or timeouts. The
    maintainer chose a URL, with janiform owning the pool (O2), so the
    defaults come from the server, the role and the database, and from
    `PGOPTIONS` or the URL's `options`, not from the host's code. Each
    call sets what it relies on for its own transaction.

**RFC 8725, JWT best current practices**

One row per practice of RFC 8725 section 3, and the section 2 threats
that bear on it. A row with no test yet is marked open.

| Practice | How janiform meets it | Held by |
|---|---|---|
| §2.6 multiplicity of JSON encodings | header and claims must be JSON objects; a member given twice, however escaped, makes the token malformed (ADR-0010) | `tests/bearer_model.rs` (JSON shape, member twice) |
| §2.8 cross-JWT confusion | see §3.11 and §3.12 | as there |
| §2.9 indirect attacks on the server | see §3.10 | as there |
| §2.3 to §2.5, §3.6 (encryption) | not applicable: janiform neither issues nor reads encrypted JWTs | none needed |
| §3.1 algorithm verification | janiform's own tokens: the key is found by `kid`, which must be there, and `alg` must be one that key accepts: `EdDSA` or `Ed25519` (RFC 9864) for an Ed25519 key, its own name for an ML-DSA one (RFC 9964), `RS256` alone for an RSA one, never `PS256`. An external server's: the header `alg` must be in `ASYMMETRIC_ALGS`, or be `ML-DSA-65` or `ML-DSA-87`, and the key must fit it: an ML-DSA key fits only its own `alg`. An upstream ID token's must be in `ASYMMETRIC_ALGS`, which has no ML-DSA (ADR-0027 D119). `none` and every HMAC algorithm are refused whatever the key set holds (ADR-0010 check 1) | AGENTS.md invariants 11 and 34; `an_own_token_passes_exactly_when_its_kid_and_alg_fit_its_key`, `an_own_token_with_an_alg_no_key_accepts_never_reads_the_key_store` (`src/issuer/round_trip.rs`), `an_alg_of_another_algorithm_than_its_keys_is_refused` (`src/issuer/algorithms.rs`), `only_an_rs256_signature_by_the_named_key_is_accepted` (`src/issuer/rs256.rs`); `a_token_whose_alg_is_not_its_keys_is_refused_in_every_direction`, `an_id_token_signed_with_a_published_ml_dsa_key_is_refused_for_its_algorithm` (`tests/remote_ml_dsa.rs`); `an_hmac_token_is_refused_even_with_a_published_symmetric_key`, `a_symmetric_token_is_refused_even_when_advertised`; invariant 3 (`alg`) |
| §3.2 appropriate algorithms | issuing: Ed25519, ML-DSA-65, ML-DSA-87 or RS256 with a 3,072-bit key (**Decided (D4)**, ADR-0014; ADR-0027 D114); validating: asymmetric only | invariant 1; `cargo deny check` in increment 1 |
| §3.3 validate all cryptographic operations | every signature is verified before a claim is read (the reject-only precheck's result is never used as claims); `cty` is refused, so there is no nested JWT whose inner signature could go unchecked; `crit` is refused (ADR-0010 check 2) | invariant 3 (one signature byte, unpublished key); `tests/bearer_model.rs` (`crit`, `cty`) |
| §3.4 validate cryptographic inputs | EdDSA is verified with ed25519-dalek's `verify_strict`, which refuses small-order public keys and a small-order `R`. openidconnect 4.1.0 calls plain `verify` (`core/crypto.rs:149`), which accepts them; increment 1 switched janiform's own tokens (`src/bearer.rs`), and Ed25519 tokens of an upstream or an external server stay on openidconnect's Core types, which have no built-in strictness switch (D32) | increment 1, own tokens: `a_small_order_public_key_is_refused_though_plain_verify_accepts_it`, `a_small_order_r_is_refused_though_plain_verify_accepts_it` (`src/bearer.rs`); upstream tokens open |
| §3.5 key entropy | signing key seeds come from the OS random number generator (ADR-0014), and RSA keys from aws-lc-rs's key generation (ADR-0027 D124) | open |
| §3.7 UTF-8 | nothing to choose: header and claims are read and written by `serde_json`, which accepts only UTF-8 | none needed |
| §3.8 validate issuer and subject | `iss` is compared with the configured issuer, never read from the token into the principal; `sub` must be non-empty; `jf_idp` picks among configured upstreams only, and is ignored in external mode (**Decided (D1)**, ADR-0017) | invariants 3 and 24; ADR-0010's issuer and subject cases in `tests/bearer_model.rs`; the D1 proptests of increment 1 |
| §3.9 use and validate audience | each token is issued for exactly one resource, compared verbatim (D7, ADR-0013); the validator requires `aud` to contain its resource | invariants 2 and 4; `tests/bearer_model.rs` (audience) |
| §3.10 do not trust received claims | `kid` only selects among keys already fetched from the configured source; nothing from the header (`jku`, `x5u`, `jwk`) is fetched or copied in; a refusal logs a tag, never a value from the token | `tests/bearer_keys_model.rs`; `tests/bearer_trace.rs` |
| §3.11 explicit typing | janiform issues `typ: at+jwt`; the validator refuses any other `typ` or none (ADR-0010 check 2) | invariants 1 and 3 (`typ`); `tests/bearer_model.rs` (`typ`) |
| §3.12 mutually exclusive validation rules | access tokens have one enforcement path in both modes, which differ only in configuration; an ID token cannot pass it, by `typ` and because its `aud` is the client id, not a resource; the login callback's ID token path stays deliberately separate (ADR-0005). All seven RFC 9068 section 2.2 claims are required (janiform#32) | invariant 3; the conformance table run against both modes ([Access tokens](#access-tokens)); an ID-token-as-access-token case is open |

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
  carry `typ: at+jwt`, which ADR-0010 requires (RFC 8725 sections 2.8,
  3.11 and 3.12; see the table in [Security
  invariants](#security-invariants)).
- **Refresh token theft and reuse.** Rotation on every use, reuse
  revoking the family (20), digests in the store (13). The family's
  access tokens are refused through the revocation list (D12); at a
  remote validator, or past a stale list's deadline, they live until
  `exp`.
- **Open redirect.** Exact redirect matching (14); errors before the
  redirect is trusted go to janiform's own page, and for a client
  registered by metadata document so does every refusal at `/authorize`
  (36); the upstream login's continuation is an id janiform holds, never
  a URL (D17); no `return_to`. What stays: a person who signs in and
  denies such a client is sent to its address with `access_denied`, after
  a page that shows where the client is from.
- **Consent bypass.** Login CSRF into consent, a forged consent `POST`,
  clickjacking the allow button, or a `GET` that issues a code: the
  origin check, the cookie-bound form token, single use, the frame
  headers, and no code from a `GET` (17, 18). Remembered consent, if
  adopted, is restricted to pre-registered clients (D13).
- **Client assertion theft and replay.** An assertion seen in transit or
  in a log is used again, or one made for another server is presented
  here. `jti` is single-use until `exp`, across instances, and the
  assertion's lifetime is short; `aud` must be janiform's issuer alone,
  so an assertion for any other audience, or for several, is refused
  (invariant 23). Janiform holds only public keys, so the client registry
  yields nothing that could make an assertion.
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
  sessions (ADR-0004), and rotation sees keys as younger. With several
  instances, D28's bound (`exp − now` ≤ access lifetime + 60 s) turns
  skew into refusals: an issuer whose clock runs Δ ahead of a validator
  mints tokens with `exp − now` = lifetime + Δ there, refused once Δ
  exceeds 60 s. So clocks within 60 s of each other (NTP on every
  instance) are a deployment requirement (janiform#33). A code is
  checked for expiry on the clock of the instance that redeems it, up to
  60 s ahead of the one that issued it; the code lifetime, 120 s
  (D51), covers that skew and leaves a code at least a minute on any
  instance. The host
  keeps its clock right; tests pin every boundary with `ManualClock`.
- **Upstream deprovisioning.** Janiform keeps no upstream refresh token,
  so a grant outlives the person's upstream account. Bounded by the
  grant's absolute lifetime, and by `revoke_subject` for a host that
  learns of a departure.
- **Store compromise.** Read access yields digests, not tokens or codes.
  It does yield private signing keys from the key store, which is why the
  key store is a separate trait (D2) a host can back with a secret
  manager.
- **Store flooding.** Authentication bounds who writes, not how often: a
  registered client, or a signed-in person, could otherwise create live
  codes and grants without end. The store's cap per principal and per
  client refuses them once reached (invariant 30), and holds across
  instances because it is part of the store contract.
- **Key compromise.** `rotate_signing_key(actor, compromised)` stops every
  instance signing with the key, and with the Next key that leaked
  beside it, from its next issuance (invariant 10), and
  stops janiform's validators accepting either, or a Retired key from the
  same ring, once they load the rotated ring; remote validators stop once
  they fetch a key set without the dropped keys.
- **Denial of service, storage.** The pending authorizations are
  bounded, as pending logins are, so a flood at `/authorize` cannot grow
  the pending store past the cap. The cap counts the whole deployment,
  not each instance (ADR-0024 Q1).
- **Denial of service, availability.** The cap bounds the store, not
  availability. A flood at `/authorize`, at any instance, fills the
  deployment's cap, rows are
  never evicted early, and real sign-ins then get 503 until the flood's
  entries reach `LOGIN_TTL`. `/login` behaves the same today (ADR-0005).
  The defence is rate limiting at the host's edge, which hosts facing the
  internet put in front of `/authorize` as they should in front of
  `/login`. With CIMD on, that limit is required, not advised: it must
  limit each sender before its requests reach janiform, because any
  sender can spend a client's fetch cap and keep that client's users on
  the 503 page (D73). A deployment reuses the ingress protection it
  already has for this, and has it in place before the server faces the
  internet.
- **Denial of service, work per request.** The token endpoint's work per
  request is a hash (for a confidential client, also an assertion's
  signature check, a `charge_issuance` write and a `use_assertion`
  write), a grant store read for the grants that have one and, when it
  issues, a key store read. Both writes follow a valid signature only,
  so only a registered client's key can make one, and the charge
  bounds them: a client over its share, or the deployment over its
  bucket, writes no `jti` (D35).
- **Denial of service, issuance.** A client, or a replay of one
  captured assertion, can spend that client's share of the issuance
  limit and no more: other clients keep the rest of the deployment's
  bucket, and the replaying client is refused only until the
  assertion's `exp` plus its share's refill (D35). A sender with no
  registered key spends nothing. Forged unknown-`kid` tokens are
  bounded by ADR-0008's interval. CIMD fetches are bounded in time, size
  and rate (increment 4).
- **Denial of service, junk at `/token`.** A public client only
  identifies itself by its `client_id`, which anyone can name, and its code
  redemption is charged nothing until its code is taken fresh and checks
  3 to 7 pass (D49); a public client's refresh token is likewise read
  from the grant store before anything is charged. So a flood of junk
  codes or tokens needs no key, spends no allowance, and costs a grant
  store call (`take_code` or `refresh`) per request. Janiform does not
  bound it: the defence is rate limiting at the host's edge, in front of
  `/token` as in front of `/authorize`, which a host serving public
  clients to the internet has in place before the server faces it.
- **Server-side request forgery** through CIMD: increment 4 (ADR-0016).
- **Subject collision** between a service account's `client_id` and an
  upstream subject: janiform's validator tells them apart by `jf_idp`
  (ADR-0017, invariant 24). Third-party resource servers are not a reader
  janiform designs for (D1); a host that lets one read its tokens
  anyway chooses service-account ids that cannot collide (ADR-0016).

## Increment plan

Each increment is its own PR. Each starts with its invariants and
red tests, tested as ADR-0003 says: tier-1 invariants record a mutant in
the model test's module doc. Each increment adds `CHANGELOG.md` entries
and amends the ADRs it changes. Every test named below is a permanent
part of the suite, never an ad-hoc check.

**Each increment proves only what it builds** (**Decided (D31)**).
A test lives in the increment whose code it exercises;
cross-increment contracts are added as their pieces land. Increment 1
proves signing, validation, key rotation and the deadline, scope
closure, and issuer configuration.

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
- `cargo deny check` passes with no new ignore;
- **D1's invariants** (24) as proptests, each with a mutant: every user
  token carries `jf_idp`, no client token does, `jf_idp` only ever names
  a configured issuer, and a token naming an unconfigured one is refused;
- **the identity round trip**: issuing and then validating a user
  token reproduces exactly the principal of the cookie session it came
  from, upstream issuer included. Cases: equal `sub` strings from two
  upstream issuers, and a user `sub` equal to a `client_id`. In each the
  identities stay distinct, or the configuration is refused;
- a mutant that honours `jf_idp` in external authorization server mode,
  which the tests must catch;
- **rotation under concurrency** (D5): a signer paused after `load()`
  across one and then two rotations; within the 30 s budget the token
  verifies through its `exp`, past it the signer retries on the new ring
  and never signs with the stale key; an idle validator's
  first new-key token triggers the unknown-`kid` reload and is accepted,
  and a failed reload refuses (janiform's own validator, which reads the
  store; a remote validator refetching `/jwks` from another instance may
  not yet find a key that signs with no publish lead, ADR-0014,
  Consequences);
- `DefaultScopes::None` gives a scope-less token that passes only routes
  requiring no scope, and `DefaultScopes::Some(vec![])` is refused at
  construction (D9);
- EdDSA verification of janiform's own tokens with `verify_strict`: a
  small-order public key and a small-order `R`, each refused, and each
  accepted by plain `verify`, so the test shows the switch matters (RFC
  8725 section 3.4). Upstream tokens stay on openidconnect's plain
  `verify`: its Core types have no built-in strictness switch. Its
  public custom-key hook could carry one; nothing is built on it now,
  and an issue upstream asks for the switch
  (**Decided (D32)**; Dex signs only RS256 or ES256).

Moved out by D31: the access token conformance table to the first
increment after #32 merges, since it needs #32's claim set; the
`compose` cases (D19a) to increment 2, where the first routes arrive,
with increment 3 adding its own; revocation ordering (D12) to
increment 5.

Increment 1's PR gets all four review lenses.

**2. Client credentials.** Pre-registered clients, `/token` for
`client_credentials`, `/jwks`, the metadata route, the `Token` audit
point, `private_key_jwt` client authentication (D21) and `use_assertion`
in `GrantStore` and `MemoryGrantStore`. Tests prove invariants 4, 6, 23,
26, 27 and the token half of 28, with a model test over random token
requests (client, grant type, scopes, resources) and random assertions:
wrong `aud` (another value, or the issuer beside a second audience),
wrong `iss` or `sub`, expired, missing `exp` or `jti`, a replayed `jti`,
a wrong key, another client's key, and a shared-secret or other method
in place of the assertion; and end to end: a token from `/token` opens
`/mcp` through the real layer; a log-capture test that no assertion,
key or token appears in any event. `use_assertion` is among the
`GrantStore` contract tests, with concurrent uses of one `jti` of which
exactly one is `Fresh`, through two handles sharing one store. The
accepted assertion algorithms and the assertion's maximum lifetime are
settled here. Also the `compose` cases of D19a (moved here by D31).

*As built* (janiform#25, increment 2): `Client::private_key_jwt`
with `scopes`, `resources` and `client_credentials` (a client is
allowed nothing until it is given it), `Clients::new`,
`GrantStore::use_assertion` and `MemoryGrantStore`, `compose`, the
token endpoint, `/jwks`, the metadata route, `AuditPoint::Token` with
the four record fields of D27, and the CORS and cookie-blindness cases
of `/token`, `/jwks` and the metadata (D20; invariants 27 and 29 for
these routes). Proposed for review: D33, D34 and D36, and D37 below.
The `/token` bucket followed in janiform#43 (D35, decided):
`GrantStore::charge_issuance`, the charge in `authenticate`, the 503,
and the defaults of `AuthorizationServerConfig`. A client token
carries `jf_gen` 0 until increment 5 makes a subject generation (D12).
`Client::public` waits for increment 3, the first flow that uses it.

**3. Authorization code.** `/authorize`, the pending table, the upstream
continuation (D17) and the shared `Oidc`, the consent page and renderer
trait, the consent `POST`, remembered consent for pre-registered clients
(D13), the host's optional freshness requirement with `auth_time` verified
and recorded in the session (D18a), codes in `GrantStore`, code redemption, RFC
9207 `iss`, the `Authorize` audit point; ADR-0005 amended. Tests prove
invariants 11 to 19: a model test of authorization sequences (valid and
invalid clients, redirects, challenges, resources, scopes; sessions live
or not; consent allowed, denied, forged, replayed, late; codes redeemed
right, twice, concurrently, late, by the wrong client, with the wrong
verifier, redirect or resource); a property that every `Location` from
`/authorize` and `/consent` is a registered redirect URI or janiform's own
login or consent route; positive flows against Dex as the upstream,
negatives from the controlled provider, each beside a control that
succeeds. Also:
- **the replay race**: the winner is paused after `take_code`, a
  replay of the same code completes and revokes the `Pending` grant, and
  the winner resumes; no live grant remains and no token is sent;
- **the CORS boundary** (D20, invariants 27 and 29). A route table in
  which each route declares whether it reads cookies, and CORS can be
  attached only to a cookie-free route, enforced at compile time. A
  cookie-blindness test: the token, revocation (once increment 5 adds
  it), key set and metadata routes answer identically with and without a
  valid session cookie. A property that the cookie routes never carry an
  allow-origin header, across foreign, `null`, look-alike and same
  origins and every method, and that a cross-origin `POST /consent` gets
  403. A global property that no response carries
  `Access-Control-Allow-Credentials`. Mutants: CORS on the consent
  routes, `/token` reading the session cookie, allow-credentials on.
  Each cookie-free route's own CORS and cookie-blindness cases land with
  the increment that adds the route (`/token` in 2, `/revoke` in 4);
  the route table and the consent properties land here;
- the admission caps on live codes and live grants (invariant 30),
  against `MemoryGrantStore`.

*As built* (janiform#25, increment 3): `GET {issuer}/authorize` with the
checks above in order, and one more between check 2 and check 3, a
parameter given twice (`invalid_request`, RFC 6749 section 3.1); the
pending-authorization table (`MAX_PENDING_AUTHORIZATIONS`,
`AUTHORIZE_COOKIE`) in `src/consent.rs`; `GET` and `POST
{issuer}/consent`, the default page and `ConsentRenderer` (given by
`Janiform::with_consent_renderer`), remembered
consent for pre-registered clients (D13), stored with the names
approved before so a narrower consent never shrinks a wider one; the
host's freshness requirement
(`AuthorizationServerConfig::with_max_auth_age`),
checked at `/authorize` before remembered consent and again at the
consent page and its answer, against `SessionRecord::auth_time`, which
the callback now records; the shared `Oidc` (`SharedOidc`, discovered
once per handle) and the continuation (D17: `Pending` gains the
authorization, and the callback binds the pending authorization to who
signed in, or discards it if it was started under another); code
redemption at `/token`; `Client::public` and `Client::redirect_uris`;
`GrantStore`'s code, grant and consent operations and their memory
store, under caps per principal and per client (defaults
`DEFAULT_CODE_CAP`, 1,000 codes per client,
`DEFAULT_PRINCIPAL_CODE_CAP`, 20 codes per principal, and
`DEFAULT_GRANT_CAP`, 100,000 grants per principal and per client); the
`Authorize` audit point; the metadata's authorization endpoint,
`response_types_supported`, the grant and the method `none`. A code
lives 120 s (D6, D51); there is no setting for it yet. A public client's
redemption is charged nothing at its client authentication, and to the
deployment's bucket and its own share together after a fresh take and
steps 3 to 7 (D49, D35's exception). The consent answer's refusal tags are
`cross_origin`, `consent_forged`, `invalid_request` (a decision other
than `allow` or `deny`, which spends nothing), `pending_unknown`,
`pending_expired`, `no_session`, `principal_mismatch`,
`access_denied` and `auth_stale`, and after the `Ok` record a second
one, `code_capacity` (the code cap; the client is sent
`temporarily_unavailable`) or `grant_store` (`server_error`); the code
grant's at `/token` are `invalid_grant`, `code_reused`,
`grant_capacity` (the grant cap at the take, answered `invalid_grant`),
`grant_revoked` (a replay revoked the grant before it activated), and
for a public client `issuance_limit_code_spent` and
`issuance_clock_code_spent` (its charge refused after the take, 503 with
no `Retry-After`, D49).
Where the design was open, these are proposed for review (Tal's
readings on #25; the tests agree with them):

- **Proposed (D38)**: a `Pending` grant counts toward the cap of live
  grants: it is a grant record the principal holds, from the take until
  it is revoked, or until its code's expiry plus 60 s should it never
  be activated or revoked (D47). A redemption refused after the take
  revokes its grant (D48).
- **Proposed (D39)**: `/authorize` with no live session, or one too old,
  redirects straight to the configured upstream provider's
  authorization endpoint through the shared `Oidc`, not to janiform's
  `/login`; the `Location` property of the plan accepts that as a third
  kind, a URL on the configured upstream issuer, never one from the
  request.
- **Proposed (D40)**: freshness: an authentication exactly `max_age`
  old at the request's creation is fresh (`age ≤ max_age`), the age
  counted in whole seconds, since `auth_time` is a NumericDate (the
  request's creation time floored to the second, a fraction of a second
  in the configured maximum ignored), and the
  `max_age` sent upstream is the configured value in whole seconds, not
  a smaller remainder.
- **Proposed (D41)**: the consent answer's audit tags `cross_origin`
  (check 1, as logout's) and `access_denied` (a denial, the RFC 6749
  error the client is sent).
- **Proposed (D42)**: remembered consent never issues a code from a
  `GET`. When the page is skipped, `/authorize` answers 200 with a
  minimal page whose form posts `decision=allow` and the token to the
  consent route, submitted by its one inline script, allowed by its
  SHA-256 in `script-src`, under the consent page's headers
  (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, `no-store`,
  `Referrer-Policy: same-origin`), with a button for a browser that runs no script. The
  `POST` runs the consent answer's checks as any other. Invariant 17
  holds as written.
- **Proposed (D43)**: D37 at `/authorize`: after checks 5 and 6, the
  resource and each requested scope must be allowed to the client
  (`Scopes::satisfies`, as at `/token`), refused with `/token`'s tags,
  `invalid_target` then `invalid_scope`; with no `scope`, the default's
  names the client is allowed.
- **Proposed (D44)**: `GET {issuer}/consent` under a live session whose
  principal is not the one the pending authorization was started under,
  or first shown to, answers 400 and discards the pending
  authorization. With no session it answers 400 and discards nothing.
- **Proposed (D45)**: no `trybuild`, so the CORS route table has no
  compile-fail case. It is enforced by construction: `Routes` in
  `src/token.rs` takes a route only through `cookie_free`, which removes
  the request's `Cookie` headers before the handler runs, or
  `reads_cookies`, which removes every `Access-Control-*` header from
  its answers, and `cors` is private to that module, so the consent
  handlers cannot call it.

Decided since (the maintainer's answers of 2026-11-01): a redemption
refused after the take revokes its grant (D48), and a grant stops
counting at its expiry (D47); a public client's share is charged only
after a fresh take and steps 3 to 7 (D49), and since the answer to
Decision 3 its deployment's bucket with it, nothing before; a code
lives 120 s (D51).
Open after increment 3: whether the code lifetime needs a setting.

**4. Client registration by CIMD.** Straight after 3, as its own PR so 3
stays reviewable (D15): the metadata fetch (SSRF bounds, size cap,
cache), the client's name and logo on the consent page, and the CIMD
client always seeing the page (D13). From here real MCP clients connect
without pre-registration. DCR as its own PR only if a named client
needs it.
Proposed with it: invariants 32 to 43 and D55 to D73, D57, D72 and D73 decided; the logo would
move to its own PR (D56, a question for the maintainer). Tests prove:
the address table at both edges of every block and the embedded IPv4 of
mapped and NAT64 forms, by a property against a bit-pattern oracle
written apart from the code (32); the transport against real loopback
sockets through the `cfg(test)` constructor (D70): a redirect, the size
cap by `Content-Length` and by a chunked body, a slow body and a hung
server, the request's headers, the conditional headers and a 304, a
rebinding resolver, an environment proxy (32, 33, 35); the `client_id`
table, one case per rule beside a valid control (32, 41, 42); one field
off a valid document, each refused with its tag (34); the cache, the
attempt interval and the fetch cap by a model test on `ManualClock`,
with shared, dropped and over-cap fetches, and revalidation by example
tests over the fake (33, 35); and
the whole flow over a fake transport (36 to 42).

**5. Refresh, grants and revocation.** `refresh_token` grant with
rotation, `/revoke`, `revoke_subject`, the `Revoke` audit point, the
`GrantStore` contract tests a host can run. Tests prove invariants 20 to
22 and the rest of 28: a model test of grant families (refresh with the
current or an old token, revoke either token kind, clock steps), and
concurrency tests in which N refreshes of one token race and exactly one
succeeds and the grant is then revoked. The model includes the boundary
case of a used token presented after its own expiry: it revokes the
family (`refresh_reused`), and is not answered as merely expired. The
admission caps (invariant 30) are among the `GrantStore` contract tests.
Also **revocation ordering** (D12, moved here by D31), per store
backend: a sign-in and a `revoke_subject` racing, a refresh in flight
across `revoke_subject`, two grants made in the same millisecond, and a
clock set back across a revocation; each ordered by the subject
generation, never by a timestamp. Also a stale list (keeps refusing
what it holds, falls back to `exp` or fails closed, as configured) and
an overflowing one.
Proposed with it: invariants 44 to 50 and D74 to D76, each of D74 to
D76 a question for the maintainer. Out, as decided: a grace window for
a retried refresh (D11), Postgres (6), mTLS (7), introspection and
DPoP. Tests prove: the refresh steps' order, each position beside a
refresh that succeeds (44); the grant-family model above (20, 21, 44);
the ordering cases above through `revoke_subject` (45); the list's
entries, their expiry and the bound, by charging the most the bucket
allows and revoking each token three ways (46); a stale list on
`ManualClock`, both host choices (47); the refresh charge and its 503
(48); a CIMD client's refresh over the fake transport (49); a refresh
through a second instance with a narrower configuration over the same
stores (50); `Reject` at a refresh and at `/revoke` (28); and the
`GrantStore` contract, run against `MemoryGrantStore` through the
harness a host runs against its own store (20, 30, 45, 46).

**6. A Postgres store** (**Decided (D30)**). A `GrantStore` and
`SigningKeyStore` adapter for Postgres: compare-and-set as conditional
updates in transactions. The revocation notice by `LISTEN/NOTIFY` is
the PR straight after the store, which is poll-only (the maintainer's
O3, 2026-11-08). CI
runs the increment 5 contract tests against it on one small disposable
instance (a pinned image, explicit resource limits, a small pool; the
limits are to be sized from a smoke run on the runner, and are a guess
until then, as `ci.yml` says), with at least two independent
connections in the races and an adapter restart against the same
database to show state survives. Passing it is a release
criterion before production multi-instance support is claimed, not a
gate on increments 1 to 5. `MemoryGrantStore` stays for fast local
checks, and other adapters pass the same contract tests.

**6b. An embedded store** (**Decided (D78, D81, D83)**: there is one and
its engine is SQLite; it is on by default; a second janiform cannot
touch its file; backup is supported. The rest is **Proposed**, ADR-0019,
D77 to D83). An adapter on one local SQLite file, in process, for a
deployment of one instance on one host with no outside service. It keeps
what ADR-0021 D90 puts in every shipped store; whether its first build
ships grants and keys alone or all four stores is open with the
maintainer. It is behind a default cargo feature, so a host that turns
it off does not compile it, and CI builds that way once. Compare-and-set
is a conditional write in one transaction on the store's single
connection; a second janiform on the same file is refused at open. It
passes the increment 5 contract tests with nothing left unrun, the
restart case against the same file included, in CI with no service
container. It makes no claim about many instances: that is increment 6.

**7. mTLS and certificate-bound tokens** (**Decided (D21)**: first binding
slice implemented; certificate authentication and durable public binding
deferred). [ADR-0026](adr/0026-certificate-bound-tokens.md) records the first
slice and the remaining D107–D113 proposals. Static `private_key_jwt`
clients may opt in to certificate-bound access tokens (RFC 8705), and both
resource-server modes enforce them. With TLS passthrough the host
terminates TLS, so janiform needs a seam: the host's acceptor puts the
verified peer certificate into the request, and janiform reads it only
from there, never from a header. Bound tokens also need the check on the
resource side, in janiform's validator. Each client still uses only its
registered method.

## Decisions for review

Each has a recommendation, or, once the maintainer has decided it, the
decision, marked **Decided**. The ADR or section named holds the
reasoning. **Rests on** names the rows of
[`spec-matrix/`](spec-matrix/README.md) the decision rests on, then,
after a semicolon, the decisions it depends on
([spec-validation.md](spec-validation.md)). A blank cell has not been
mapped yet.

| # | Question | Recommendation | Where | Rests on |
|---|---|---|---|---|
| D1 | Which principal does an issued token name? | **Decided:** the same principal as the person's session (upstream subject and issuer, via a signed `jf_idp` claim naming a configured upstream); for service accounts `sub` = `client_id`, no `jf_idp`, no `client:` prefix; `jf_idp` ignored in external mode | ADR-0017 |
| D2 | One store trait or two? | **Decided:** two, `GrantStore` and `SigningKeyStore`, with one compare-and-set vocabulary across both | ADR-0012 |
| D3 | Where does the browser leg's state live? | **Decided:** in process, bounded, cookie-bound, like pending logins; codes and grants in the store, under admission caps. As built since: pending authorizations and pending logins in the pending store every instance shares, under a cap counted across the deployment (ADR-0021 D93, ADR-0024) | ADR-0012; ADR-0024 |
| D4 | Signing algorithm | **Decided:** Ed25519 only, through openidconnect's existing signer. As built since: ML-DSA-65 for the first key of an empty ring, and ML-DSA-65, ML-DSA-87, Ed25519 or RS256 as the host selects for new keys (ADR-0027 D114 to D116, D123) | ADR-0014; ADR-0027 |
| D5 | Who rotates keys? | **Decided:** Janiform, lazily at issuance on the ring read from the store, compare-and-set; plus a host call for immediate rotation, seen by every instance's next issuance | ADR-0014 |
| D6 | Default lifetimes | **Decided:** Access 5 min, code 120 s (D51; was 60 s), refresh 7 d, grant 30 d, rotation 6 h (as Dex's default), publish lead 1 h | Access tokens |
| D7 | Resources per token | **Decided:** Exactly one; none or several refused with `invalid_target` | ADR-0013 |
| D8 | `scope` claim expanded or not | **Decided:** Granted names, unexpanded | ADR-0015 |
| D9 | Request with no scope | **Decided:** the host's default, a required choice: `DefaultScopes::Some(names)`, or `DefaultScopes::None` for an empty scope; at the token endpoint, the default's names that the client's allowed scopes satisfy (`Scopes::satisfies`) | ADR-0015 |
| D10 | Unknown requested scope | **Decided:** refuse with `invalid_scope`; an unknown name is a configuration or protocol mismatch, so the client's intent cannot be known. A declared name the client's allowed scopes do not satisfy (`Scopes::satisfies`) is `invalid_scope` too | ADR-0015 |
| D11 | Refresh rotation and reuse | **Decided:** rotate for every client; strict, no grace window | Request flows | `RFC8414-2-grant-types` |
| D12 | Revoking an access token | **Decided:** a revocation list of `(iss, jti)`, grant and subject-generation entries, held in memory behind `ArcSwap`, fed by store notice or poll; stale falls back to `exp` or fails closed, by host choice; size bounded by D12a | Request flows | `RFC8414-2-revocation-endpoint` |
| D12a | Bounding the revocation list | **Decided:** entries only for revocations with a live JWT (`live_until` on the grant and subject records, written atomically with issuance); grant and subject entries always written; issuance limited by a token bucket on `/token`, shared by the deployment in the grant store, with a per-client share (D35), `/revoke` of an access token 503 over its share; entries ≤ 3 × JWTs issued in lifetime + 60 s | Request flows |
| D13 | Remembered consent | **Decided:** in increment 3, for pre-registered clients only, never for a public client (D50); CIMD clients always see the page | Request flows |
| D14 | Consent theming | **Decided:** plain default page; optional host `ConsentRenderer`; no template engine for now | Request flows |
| D15 | Registration order | **Decided:** pre-registered (increment 2), CIMD straight after the authorization code (increment 4), DCR only if a named client needs it; clients as a value until DCR | ADR-0016 |
| D16 | Loopback redirect ports | **Decided:** any port for a loopback IP literal (RFC 8252 section 7.3); `localhost` exact | ADR-0016 |
| D17 | Upstream login continuation | **Decided:** an id in the pending login; callback redirects to the consent route; ADR-0005 amended by increment 3 | Request flows |
| D18 | Reuse a live session at `/authorize` | **Decided:** yes, the session's person goes straight to consent | Request flows |
| D18a | Freshness for sensitive grants | **Decided:** an optional host maximum authentication age, by OIDC `max_age` with the signed `auth_time` verified (missing or old refused); no `prompt=login` alone; checked before remembered consent; the session records `auth_time`; increment 3 | Request flows |
| D18b | When freshness is measured | **Decided:** against the authorization request's creation time; consent within the request lifetime (`LOGIN_TTL`); not re-evaluated on refresh; bound at initial grant: `max_age` + request lifetime | Request flows |
| D19 | Mounting and URLs | **Decided:** endpoints fixed under the issuer (an issuer with a path advised); metadata at the root; issuer origin equals the redirect URL's; janiform owns its whole issuer prefix, so a colliding app route is shadowed, never served (how: D19a) | Components | `RFC8414-2-issuer`, `RFC8414-2-jwks-uri-https`, `RFC8414-3-wellknown`, `RFC8414-3-https`, `RFC8414-3.1-trailing-slash`, `RFC8414-3.3-issuer-identical` |
| D19a | How janiform keeps its paths | **Decided:** `compose(app)`: janiform's routes first, the app as fallback; the whole issuer prefix is reserved; no startup probe | Components | `RFC8414-3-wellknown`; D19 |
| D19b | A root issuer | **Decided:** `compose(app)` refuses an issuer with no path with a named `ConfigError`, before axum's panic; janiform alone on its own origin is supported | Components |
| D20 | CORS for browser-based clients | **Decided:** token, revocation, key set and metadata answer CORS for any origin without credentials; never the consent routes; `WWW-Authenticate` exposed on janiform's challenges; `/mcp` CORS is the host's. ADR-0011's metadata gets the same CORS in a follow-up after #29 | Request flows, Cross-origin requests |
| D21 | Client authentication | **Decided:** `private_key_jwt` (RFC 7523) only, in increment 2: public keys registered inline with the client, `aud` the issuer alone, `jti` single-use until `exp` through `GrantStore::use_assertion`; no fallback between methods; clients built by constructors, the method enum private, no `#[non_exhaustive]`. Shared secrets not planned unless a named client needs them. mTLS and certificate-bound tokens (RFC 8705) in increment 7 | ADR-0016; Request flows | `RFC8414-2-token-auth-methods`, `RFC8414-2-token-auth-signing-algs` |
| D22 | How a host validates janiform's tokens | **Decided:** `resource_server` switches to the in-process issuer when one is configured; metadata names it; upstream IdP tokens are refused from then on (clients reauthorize); a second issuer per resource not planned | Host-facing surface |
| D23 | `resource` at client credentials | **Decided:** required, exactly one configured resource, as at the code grant; none, several or unknown is `invalid_target`; no default audience | ADR-0013 |
| D24 | Store read per bearer request | **Decided:** none; the revocation list is read by each instance's poll or notice, not per request (D12). (Issuance reads the key store once per token, at `/token`, not per bearer request) | Request flows |
| D25 | OpenID Connect discovery document | **Decided:** not published; janiform is not an OpenID Provider; RFC 8414 metadata only (the MCP specification, 2026-07-28, requires servers to offer at least one and clients to support both) | (this row) | `RFC8414-3-wellknown`, `RFC8414-3-registered-suffix`, `RFC8414-3-multiple-locations`, `OIDCDisc-4-publish`, `OIDCDisc-4-json`, `OIDCDisc-4-cors` |
| D26 | Public mint function | **Decided:** none; every token comes through `/token`; internal jobs use a service account (D21) | Host-facing surface |
| D27 | New audit points and fields | **Decided:** `Authorize`, `Token`, `Revoke` (also `revoke_subject`; a direct `GrantStore::revoke_grant` writes no record, since a store has no audit sink); `client_id`, `grant_type`, `scope`, `resource`; refusal tag `auth_stale` for D18a; each addition a listed break | Audit |
| D28 | A compromised key at another instance's validator | **Decided:** key ages measured on a monotonic reading (own ring: hard deadline 5 min; an external key set refreshed at 5 min with a 15-min hard deadline; all host-configurable, alike for both key sources; never raised by the provider); fail closed past the deadline; `iat` required with the RFC 9068 claim set; `exp − now` ≤ access lifetime + 60 s | Signing keys and rotation; ADR-0014, Consequences |
| D29 | A resource URI whose path ends in `/` | **Decided:** kept exactly, not refused; its metadata is at `/.well-known/oauth-protected-resource` followed by the path, slash included (RFC 9728 section 3.1 removes only a slash straight after the host). Lifts the refusal of `058e453`; tracked on #24 | ADR-0011 |
| D30 | A real store proven before release | **Decided:** Postgres, as increment 6; its contract tests in CI are a release criterion, not a gate on increments 1 to 5 | Increments |
| D31 | What each increment proves | **Decided:** only what it builds; a test lives in the increment whose code it exercises; cross-increment contracts as their pieces land | Increments |
| D32 | `verify_strict` scope | **Decided:** janiform's own tokens in increment 1; upstream stays on openidconnect's plain `verify` until its Core types have a built-in strictness switch (issue upstream) or a custom key type is built | Increments |
| D33 | Client assertion algorithms | Proposed (increment 2): `EdDSA` (Ed25519) only, with `verify_strict`; registered keys are Ed25519 public keys | Request flows | `RFC8414-2-token-auth-signing-algs`, `RFC8414-2-token-auth-signing-rs256` (not met: a SHOULD) |
| D34 | Maximum client assertion lifetime | Proposed (increment 2): `exp − now` ≤ 5 minutes, the boundary accepted; not a host setting | Request flows |
| D35 | Where the `/token` bucket is charged | **Decided** (janiform#43): once per request that authenticates as a client, after the assertion verifies and before `use_assertion`, except a public client's code redemption, charged nothing before `take_code` and to both buckets together after a fresh take and steps 3 to 7 (D49); bounds both issued tokens and `jti` entries (≤ `I × (L + 60 s) + B`). The bucket is in the grant store (`charge_issuance`), one for the deployment; a client's share is one fixed fraction of `B` and `I` for every client; defaults 100 a second, 1,000, a tenth; over it 503 with `Retry-After` | The stores |
| D36 | Client assertion `typ` | Proposed (increment 2): absent, `JWT` or `client-authentication+jwt`; anything else, `at+jwt` included, refused; `crit` refused | Request flows |
| D37 | A client's grants, scopes and resources | Proposed (increment 2): allowed only when the host says so (`client_credentials()`, `scopes`, `resources`); a client given none gets `unauthorized_client`, or only empty-scope tokens, or `invalid_target`; each allowed scope must be declared and each resource configured, or `with_authorization_server` fails | ADR-0016 |
| D38 | Does a `Pending` grant count toward the cap of live grants? | Proposed (increment 3): yes, from the take until it is revoked, or until its code's expiry plus 60 s (D47) | The stores; Increment plan, 3 |
| D39 | Where `/authorize` sends a browser that must sign in | Proposed (increment 3): straight to the upstream provider's authorization endpoint, through the shared `Oidc`; the `Location` property accepts it as a third kind | Increment plan, 3 |
| D40 | Freshness boundary and the `max_age` sent | Proposed (increment 3): age equal to `max_age` is fresh, counted in whole seconds; the configured value is sent | Request flows; Increment plan, 3 |
| D41 | Consent audit tags for check 1 and a denial | Proposed (increment 3): `cross_origin` and `access_denied` | Audit; Increment plan, 3 |
| D42 | Remembered consent without a code from a `GET` | Proposed (increment 3): `/authorize` answers a self-submitting form that posts the consent answer, its one script allowed by hash, under the consent page's headers; the `POST`'s checks run as usual | Request flows; Increment plan, 3 |
| D43 | D37 at `/authorize` | Proposed (increment 3): a resource or scope the client is not allowed is refused, after checks 5 and 6, with `/token`'s tags | ADR-0016; Increment plan, 3 |
| D44 | The consent page under another principal | Proposed (increment 3): 400, and the pending authorization is discarded | Request flows; Increment plan, 3 |
| D45 | The CORS route table without `trybuild` | Proposed (increment 3): enforced by construction in a route table type with two kinds of route, cookie-free (cookies removed) and cookie-reading (CORS headers removed) | Cross-origin requests; Increment plan, 3 |
| D46 | The consent pages' `Referrer-Policy` | **Decided:** `same-origin`, whoever renders the page, so a browser's `POST` of the form carries the issuer's `Origin` (under `no-referrer` it sends `Origin: null`, which check 1 refuses) | Request flows |
| D47 | When a grant stops counting toward the cap | **Decided:** an `Active` grant at its `live_until`, a `Pending` one at its code's expiry plus 60 s, a revoked one at once; the store may forget it then, except an unrevoked `Active` grant, kept until its absolute end for refresh (increment 5; D6, D11); amends D38 | The stores |
| D48 | A redemption refused after the take | **Decided:** revokes the `Pending` grant best-effort on every refusal after `take_code` (a check, a rejected audit record, a signing failure) and keeps its answer; D47's expiry is the backstop | Request flows |
| D49 | A public client's issuance charge | **Decided:** nothing before `take_code`; the deployment's bucket and the client's own share together, as every charge is, only after a fresh take and steps 3 to 7, so junk codes spend no allowance, and limiting their flood falls to the host's rate limit in front of janiform; refused there, 503 with no `Retry-After`, the code spent. Changed from "the deployment's bucket before `take_code`" by the maintainer's answer to Decision 3 (option A); D35's one exception | Request flows; The stores |
| D50 | Remembered consent for a public client | **Decided:** never; a fresh authorization by a public client always shows the page (RFC 8252 section 8.6); refresh tokens unchanged; amends D13 | Request flows |
| D51 | The authorization code's lifetime | **Decided:** 120 s, so the 60 s instance skew leaves a code at least a minute; amends D6 | Access tokens; Threats considered |
| D52 | A provider whose `claims_supported` lacks `auth_time` under `max_age` | **Decided:** start, and warn at discovery that compatibility is unconfirmed (the list may not be exhaustive); no list, an `info` line; every sign-in still refuses a missing or stale `auth_time` | Request flows | `OIDCDisc-3-claims`; D18a |
| D53 | A stale authentication at `GET /consent` | **Decided:** audited `Rejected` `auth_stale`, once per pending authorization; a refresh adds no record once one is written, and writes it again after a failed write | Request flows; Audit |
| D54 | What the per-person code cap counts | **Decided:** a person's live codes per (person, client), not across all clients; a second, larger cap across all clients is D57's | The stores |
| D55 | What a CIMD client may have | Proposed (increment 4), question for the maintainer: under D37 a CIMD client would have no scope and no resource, so D43 would refuse every request. The host states one ceiling for every CIMD client on the policy, `scopes([...])` and `resources([...])`, with no default, so enabling CIMD is a deliberate choice, as D9 made the default scope; the document's `scope` is ignored, and the request's is bounded by the ceiling (invariant 39) | Security invariants; ADR-0016 |
| D56 | The client's logo | Proposed (increment 4), question for the maintainer: the name only in increment 4, narrowing the plan's "name and logo". The draft (section 10.9) now requires a server that shows `logo_uri` to prefetch it, serve it itself and check it is an image. The logo is its own PR: fetched under the same bounds, size-capped, PNG, JPEG, WebP or GIF by signature (SVG refused), embedded as a `data:` URI under `img-src data:`, never hotlinked, which would leak the person's address and the page to the client | Increment plan, 4 |
| D57 | Store flooding with free client ids | **Decided:** charge the principal, not the free id. A second, larger cap of live codes per principal across all clients in `put_code`, pre-registered clients included (100 in `MemoryGrantStore`; invariant 43). A CIMD client's redemption is charged to its principal's issuance share, `IssuanceShare::Principal`, not to a share of its id; a pre-registered client keeps its own. Both change the `GrantStore` contract. A principal is an issuer and subject, so a workload identity fits the same keys later. Trade-off, the deployment's bucket: a share bounds each principal, not principals together, so about 1/share of them (ten at the default one-tenth) redeeming at their full share drain the deployment's bucket, and principals cost only what the IdP's sign-up costs; the control is the host's edge or the IdP's sign-up cost | The stores |
| D58 | Turning CIMD on | Proposed (increment 4): off unless the host calls `Janiform::with_client_metadata_documents(policy)` before `compose`, in either order with `with_authorization_server`, `compose` checking the ceiling against the server it holds; without it nothing is ever fetched and the metadata has no `client_id_metadata_document_supported` | Host-facing surface | `RFC8414-2-additional`, `RFC8414-3.2-other-claims` |
| D59 | Which addresses a fetch may reach | Proposed (increment 4): global unicast only. Refused, IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (multicast), `240.0.0.0/4`, `255.255.255.255/32`. IPv6: everything outside `2000::/3` (so `::`, `::1`, `100::/64`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `5f00::/16`, `64:ff9b:1::/48` and the rest), and inside it `2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20`; `::ffff:0:0/96` and `64:ff9b::/96` are judged by the IPv4 address they embed. Checked against IANA's special-purpose registries (both updated 2025-10-09); the few globally reachable assignments inside `192.0.0.0/24` and `2001::/23` (anycast, AMT, AS112, ORCHIDv2, DETs) are refused with their blocks, as no client document is served from them. Applied to every resolved address and to IP-literal hosts; any port (the draft allows one). No loopback relaxation in the product; the tests use a `cfg(test)` constructor (D70) | Security invariants |
| D60 | Fetch bounds | Proposed (increment 4): 5,120 bytes by default (the draft's number, section 10.11), with a host-settable maximum, a document of exactly the cap read and a longer one refused; connect 3 s and total 5 s, the body included, since a browser waits (ADR-0005's provider timeouts are too slow here); at most 16 fetches in flight per instance, a request over it 503; after a failed attempt (a fetch error or a refused document), none other for that `client_id` within 10 s on the host clock, stamped before the await, so a fetch whose caller went away still counts. When the fetch answers a valid document, the stamp's hold is released, and the stamp stays, with its fetch window and count (D72). So a document that may not be reused (D61) can be fetched again at the next sign-in, rather than a failure-length hold following every fetch. The release does not prevent a lockout: anyone who sends `/authorize` for such an id 50 times in 10 s spends the fetch cap below, and that client's users get 503 until the window ends, which D73 accepts. The in-flight cap and the shared fetch bound how many fetches run at once, and the fetch cap how often: at most 50 fetches of one `client_id`'s document, revalidations included, in a window of 10 s from its first, whatever its headers ask, and past it 503 (D72); at most 1,000 attempts remembered per instance, the fetch cap's counts among them, the oldest forgotten first, with no request's work depending on how many are held (a forgotten id may be fetched again inside its interval, and starts a new count, still under the in-flight cap); concurrent requests for one id share one fetch; no decompression. Trade-off, the 16 slots: about 3 requests a second of distinct ids at hosts that drip their answer for the full 5 s fill them, so every client whose document is not cached gets 503 meanwhile; cached clients and pre-registered ones are unaffected. Trade-off, name lookups: each runs on its own OS thread, which outlives the timeout of the fetch that started it. At most 16 lookup threads are alive at once per `Setup`, shared by every composition built from it, each with an in-flight cap of its own of the same number, and a fetch makes one lookup; a thread holds its place until it ends, not until its fetch is cancelled or its answer is sent, and a fetch that finds all 16 held fails at once as no connection, 503 (invariant 36), whichever composition's fetches hold them. So a nameserver that never answers keeps at most 16 threads alive, and while it does, a fetch whose slot a cancelled fetch freed gets 503 until the system resolver gives up on one of them. A thread holds its permit as long as the system resolver takes to give up, which under glibc's documented defaults (resolv.conf(5): timeout 5 s, attempts 2) is at least about 10 s for each nameserver and each name it tries, and the search list can add names (the id's host as given, and with a suffix); so ids under a domain whose nameserver drops queries, at about 16 per such wait, keep all 16 held | Security invariants |
| D61 | Caching documents | Proposed (increment 4): `no-store` and `private` mean "do not keep", as the cache is shared between people; `no-cache` means "keep, and revalidate before each reuse" (D72); otherwise `s-maxage`, then `max-age`, on the host clock; with neither, 5 minutes; every lifetime held between a floor of 60 s and a ceiling of 1 h (so `max-age=0` is kept 60 s); at most 1,000 entries per instance; errors and invalid documents never cached; an expired entry never used, even when the refetch fails (the draft, section 6.1), except on a 304 to its conditional request (D72). Within the attempt interval of a failed attempt, or past the fetch cap, with nothing reusable, the request is answered 503 without a fetch; a valid document that may not be reused is fetched again at each request, under the fetch cap (D60, D72) | Security invariants |
| D62 | A redirect from the document's URL | Proposed (increment 4): settled by the draft (section 6): any 3xx is an error, and no second request is made | Security invariants |
| D63 | `/token` for a CIMD client | Proposed (increment 4): no fetch at `/token`, an unauthenticated endpoint that should cause no outbound request. A `client_id` that passes D64 with CIMD on, and names no pre-registered client, is taken as method `none`; step 3 (the code was issued to this id) and PKCE do the rest. Revisited in increment 5, where the draft's section 6.1 bears on refresh tokens and a changed document (D74) | Request flows |
| D64 | `client_id` syntax | Proposed (increment 4): the draft's section 3 (`https`, no userinfo, a path other than `/`, no dot segments, no fragment), and further: no query; the string must equal its own parse (`Url::as_str`), so an uppercase host, `:443`, `/a/../b` or a trailing space is refused, without janiform normalizing (the draft: "MUST NOT normalize"); at most 2,048 bytes; not the issuer, not on the issuer's origin, not the upstream issuer (section 10.1); a host given as an IP literal in D59's refused table is refused here, so such an id is never recorded against the attempt interval or fetched (the fetch checks it again). A pre-registered id of that shape stays pre-registered | Security invariants |
| D65 | Document fields | Proposed (increment 4): `client_id`, `redirect_uris` and a `client_name` required (the MCP specification's MUST), the name not empty once D67's cleaning has removed what a consent page would not show. Each redirect URI `https`, or `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`), written as it parses, with no fragment or userinfo; custom schemes refused; 1 to 16 of them, each at most 2,048 bytes (janiform's choice). `grant_types` filtered to `authorization_code` (`refresh_token` waits for increment 5), `response_types` to `code`, each defaulting as RFC 7591 says when absent; nothing left is `invalid_client`. Unknown members ignored; `client_uri`, `policy_uri` and `tos_uri` not shown; `software_statement` not read | Security invariants |
| D66 | `private_key_jwt` for a CIMD client | Proposed (increment 4): not in increment 4 (D15, "public only at first"). A document declaring only methods janiform does not support for CIMD is `invalid_client` (the draft, section 5); keys in a document that also declares `none` are not used. To confirm with the maintainer beside D55 and D56 | ADR-0016 |
| D67 | What the consent page shows of a CIMD client | Proposed (increment 4): the name on a line labelled as the client's own claim, cut to 64 characters with controls (Cc), every character of General_Category Cf or Default_Ignorable_Code_Point (Unicode 16.0.0, written out as ranges in `cimd::invisible`; the bidirectional formatting, zero-width and soft-hyphen characters, the invisible operators, the Hangul fillers, the variation selectors and the tags among them) and the line and paragraph separators (U+2028, U+2029) removed and white space trimmed from its ends, a name left blank, white space alone, marks alone (General_Category M) or the Braille blank U+2800 included, refusing its document; the `client_id`'s host; the redirect URI's host; the localhost warning from the document's redirect URIs | Request flows |
| D68 | `ConsentView` grows | Proposed (increment 4): `registration` becomes a sum type, `ClientRegistration`, `PreRegistered` or `MetadataDocument { name, id_host }`, one sum type so a view cannot hold a name without a host, a listed break in `CHANGELOG.md` as D27's were, and no `#[non_exhaustive]` (AGENTS.md, Public seams); the rustdoc says the name is untrusted and the renderer escapes it | Request flows |
| D69 | Auditing CIMD | Proposed (increment 4): no new audit point. A fetch's outcome is a `tracing` event with a tag, as ADR-0008's refetch is; the `Authorize` record already carries the client id. No body is ever logged, and the id is length-capped and escaped wherever it is | Audit |
| D70 | The test seam for fetches | Proposed (increment 4): a crate-internal transport trait with a fake, and a `cfg(test)` constructor of the real transport that allows loopback, which no release build contains; whole-flow tests in `src/`, as `src/issuer/harness.rs` is. Not a `#[doc(hidden)]` public hook, which would be a way to switch the address policy off | Increment plan, 4 |
| D71 | A CIMD id that is also pre-registered | Proposed (increment 4): the pre-registered client wins and nothing is fetched; `Clients::new` is unchanged | ADR-0016 |
| D72 | A document that may not be reused, and how often it is fetched | **Decided:** three rules. First, `no-store` and `private` are never kept, and the document is fetched at every sign-in: janiform's cache answers every person's sign-in, so it is a shared cache, which must not reuse a `private` response (RFC 9111, sections 3, 5.2.2.5 and 5.2.2.7); either wins over every other directive. Second, `no-cache` is kept with its `ETag` and `Last-Modified`, and before each reuse janiform sends a conditional `GET`, `If-None-Match` and `If-Modified-Since`, both when both are held (section 4.3.1); a 304 reuses the stored document, under the 304's `Cache-Control`, or the stored one's when it gives none; a 200 replaces it, validated as any fetch is; with no validator, nothing is kept and the next fetch is whole. Any expired entry with a validator is revalidated the same way. A 304 to a request that sent no validator is a fetch error, 400, and so is a 304 that says `no-store` or `private`, answered 503 as transient (invariant 36), since the stored document is dropped and the next fetch is whole. A validator is kept only when given once, as visible ASCII, and at most 256 bytes. D61's floor still holds, so `max-age=0` is kept 60 s. Third, at most 50 fetches of one `client_id`'s document, revalidations included, in a window of 10 s from its first, whatever its headers ask (the draft, section 6.2): five a second, more than a handful of people signing in to one client at once, whose requests share a fetch in flight anyway. Past it, 503, never a stored document the headers forbid reusing, and never a queue. The counts live in D60's attempt stamps, under its bound of 1,000; an id forgotten at the bound starts a new count. The cap is per `client_id`, not per host: ids free to mint on one host each have their own. Any sender can spend it, and a client's users then get 503 until the window ends (D73) | Security invariants |
| D73 | Who can spend a client's fetch cap | **Decided:** accepted for this release, as the price of bounding fetches. The fetch cap (D72) is per `client_id`, and any sender can spend it: one sender at about five `/authorize` requests a second for a client whose document may not be reused (`no-store` or `private`, or `no-cache`, whose revalidations count) keeps that client's users on the 503 page while it keeps sending. Without the cap, that sender would make janiform fetch from the client's host as fast as it sends. janiform has no per-sender limit of its own. Before a deployment faces the internet, it must put a per-sender limit on `/authorize` at the host's edge, reusing the ingress protection it already has, so that a sender is stopped before its requests spend the shared fetch budget ("Threats considered", "Denial of service, availability") | Security invariants |
| D74 | A CIMD client's document changes after sign-in | Proposed (increment 5), a question for the maintainer: no fetch at `/token`, for a refresh as for a code (D63 stands). A refresh token only where the document validated at `/authorize` listed `refresh_token` in `grant_types`; D65's filter keeps it beside `authorization_code`, which is still required. A later `/authorize` whose fetch is refused because the document's `client_id` is not the id fetched revokes every grant of that id, through a new store operation, `revoke_client(client, now) -> Vec<Revocation>`, which writes and answers a grant entry for each grant whose `live_until` is ahead (invariant 49). Revisits D63 and D65, both still Proposed. Its spec rows are pending the janiform#60 strategy (question (b) there) | Request flows; ADR-0016 |
| D75 | Charging a public client's refresh | Proposed (increment 5), a question for the maintainer: as D49 does for a code, nothing until steps 2, 4 and 5 pass, then the deployment's bucket and the client's share together, or a CIMD client's principal's share (D57). Over either, 503 with `Retry-After`, the token unspent: unlike D49's spent code, rotation has not run, so the same request can succeed later. A reuse is never charged. A public client's `/revoke` with an access token is charged the same way, once the token is found to be janiform's, live and this client's, and over the limit revokes nothing (D12a). A confidential client is charged at authentication (D35) (invariant 48). Its spec rows are pending the janiform#60 strategy (question (b) there) | Request flows; The stores |
| D76 | A refresh after the host narrows a client's allowance or the declaration | Proposed (increment 5), a question for the maintainer: refresh step 5 also checks invariant 6 against the configuration of the instance that answers. The scope narrows silently to the names still declared and still allowed the client, to nothing if none is left (the refresh is then issued with an empty scope); an asked name outside the grant is still `invalid_scope`. Narrowing is not stored on the grant, which keeps the scope it was granted: an allowance the host restores widens the refreshed scope again at the next refresh, up to the grant's and never past it. A resource the client may no longer have, or no longer configured, is `invalid_target`. A client no longer registered is `invalid_client` at step 1 (invariant 50), and a pre-registered one no longer registered for the refresh grant `unauthorized_client`. Its spec rows are pending the janiform#60 strategy (question (b) there) | Request flows; ADR-0015 |
| D77 | The embedded store's crate | Proposed (increment 6b), a question for the maintainer: `sqlx` with `sqlite`, the driver family increment 6 brings. With `sqlx` in the tree for Postgres it adds 6 packages where `rusqlite` adds 9 and a second `hashlink`; for a host on SQLite alone it is 22 against 9. `sqlx` 0.9.0 cannot take the `libsqlite3-sys` that fixes RUSTSEC-2026-0459 and `rusqlite` 0.41.1 has it: 6b waits for a `sqlx` that can, and if none exists when it is ready the choice returns to her: `rusqlite`, no `sqlite` feature yet, or a reasoned ignore entry | ADR-0019 |
| D78 | Bundled SQLite, and the default | **Decided:** `sqlite` is a default feature. It amends ADR-0012's "none in the default build" (increment 6). Proposed (increment 6b): the feature compiles the bundled source; no feature for the system's library until a host asks; CI builds once with `--no-default-features` | ADR-0019 |
| D79 | How a synchronous engine meets async traits | Proposed (increment 6b): one connection from one `open(path)` that serves every store, held behind an async mutex with no pool, on the thread `sqlx`'s SQLite driver starts for it. A deadline on the wait for it, an error type that keeps SQLite's result code and no message text, a rollback after any error or dropped call, and an awaited `close` | ADR-0019 |
| D80 | Compare-and-set over SQLite | Proposed (increment 6b): `BEGIN IMMEDIATE` (asked for by name through `sqlx`'s `begin_with`), a write whose `WHERE` names the expected state, the changed-row count as the answer, `COMMIT`. The ring's generation is bound as a value; SQL never computes on that column | ADR-0019 |
| D81 | A second janiform on the same file | **Decided:** it cannot touch the file, by construction. Proposed (increment 6b), for how: SQLite's exclusive locking mode, taken at open inside `BEGIN IMMEDIATE` with a busy timeout of zero, so the second janiform fails at its start. The lock also refuses backups and the `sqlite3` shell while janiform runs, and one `close()` on the file inside janiform's own process drops it: nothing there opens the file but the store | ADR-0019 |
| D82 | Durability and the file | Proposed (increment 6b): `locking_mode = EXCLUSIVE`, then `journal_mode = WAL`, and `synchronous = FULL`. The adapter creates the file itself at mode 0600 and refuses, by `stat`, a database or `-wal` readable by group or world; the file holds the signing ring unencrypted | ADR-0019 |
| D83 | Backup of the embedded store | **Decided:** supported, and probably not by direct `sqlite3` access. Its shape is open: a logical export and import at the level of the store traits is the proposed direction, not designed here; designed since in ADR-0023 (proposed, janiform#109) | ADR-0019, ADR-0023 |

D20 and D25 have no ADR yet. For D25: the MCP specification lets an
authorization server provide either discovery mechanism and requires
clients to try both, so RFC 8414 metadata alone is enough for MCP
clients.

## What this page does not cover

- SAML upstream login (not planned; ADR-0017 leaves room for it).
- DPoP, pushed authorization requests, token exchange, introspection.
  (mTLS and certificate-bound tokens are increment 7, D21.)
- Shared client secrets (`client_secret_basic`, `client_secret_post`):
  not planned, unless a named client needs them (D21).
- A `jwks_uri` for a client's keys; increment 2 registers them inline.
- A management API for clients, grants and keys (design.md, "Open
  questions"), beyond `revoke_subject` and `rotate_signing_key`.
- RFC 8414 discovery in `resource_server`, for remote janiform resource
  servers.
- Scopes required per operation by janiform itself. A host asks for them in
  a policy, with the scopes its caller carries (ADR-0015, Amendment).
