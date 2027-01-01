# ADR-0010: Bearer access tokens for a resource server

## Status
Accepted. Adds a second way for the principal layer to authenticate a
request. ADR-0001 stands: the layer still never rejects and is not an audit
point.

Amended for the first slice of [ADR-0026](0026-certificate-bound-tokens.md):
after the signature, claims and applicable revocations, and before scope or
identity mapping, both modes enforce every present `cnf` against the host's
connection-specific `PeerLeaf`. Only the exact DER leaf thumbprint
`x5t#S256` is supported; malformed or unsupported confirmation is refused,
not ignored. Required-binding mode also refuses absent confirmation.
Binding failure gives the ordinary `invalid_token` challenge, never a
principal. The layer still strips `Authorization`, never rejects and never
audits. No request header supplies certificate proof.

Amended by [ADR-0027](0027-signature-algorithms.md) (D118, D119): in
check 1 a token may also name `ML-DSA-65` or `ML-DSA-87`, which are not in
`ASYMMETRIC_ALGS` and which an ID token may not name; in check 3 the key set
also holds the provider's `AKP` keys (RFC 9964), each of which fits only a
token whose `alg` is its own, and only when the key's `use` and `key_ops`,
where given, both allow verifying (RFC 7517, sections 4.2 and 4.3).

Amended for D28 (janiform#292): in check 3 the key set also has an age limit.
It is fetched again from its refresh age, and past its deadline every token
is refused with the tag `stale_keys`, before any key is looked up (ADR-0008,
"The age limit at a resource server"; `tests/bearer_key_age.rs`).

Note (janiform#243): the layer now attaches a `VerifiedPrincipal`, which
holds the `Principal` and which only janiform's authentication makes, and
the extractor is `VerifiedPrincipal`; `Principal` is no longer an
extractor. Where this ADR names the `Principal` extractor or extension,
read `VerifiedPrincipal`. The decision is unchanged.

Amended for janiform#376: `ResourceServer::layer_or_session` takes a token or
a session on the same path. See "Amendment: a layer that takes a token or a
session", below. `layer()` still takes tokens only.

## Context
Janiform's layer authenticates a request by its session cookie, which the
OpenID Connect callback set after a browser signed in (ADR-0005). That
suits a human using a web page. It does not suit an MCP client.

The MCP authorization specification (revision 2025-06-18, and the later
revision 2026-07-28, which keeps its server-side duties) makes the MCP
server an OAuth 2.1 resource server. The client runs the sign-in itself,
in a browser, with the authorization code flow, PKCE and the `resource`
parameter of RFC 8707 naming the MCP server. It then sends
`Authorization: Bearer <access token>` on every request. The server keeps
no session: each request carries its own credential. The server must
check that the token was issued for it (its audience, RFC 8707), must not
accept a token from the query string, and must not accept or pass on any
other token.

A janiform host that serves MCP clients therefore needs the layer to
accept such a token, and to produce from it the same `Principal` the
cookie produces, so that handlers, `check()` and the audit are the same in
both modes.

Two facts shaped the choices below.

- **Some providers cannot tell their two kinds of token apart.** A JWT
  access token and an OpenID Connect ID token are both signed JWTs from the
  same issuer, with the same keys. Some providers issue both with the same
  claims (issuer, subject, audience, expiry) and no `typ` header. A
  validator that checks only signature, issuer, audience and expiry then
  accepts an ID token as an access token. An ID token is meant for the
  client that signed in, and is often handed to other parties (it is how a
  client proves who signed in). Accepting it as an access token lets
  anyone holding one call the resource. RFC 9068 defines the JWT access
  token profile, whose header carries `typ: at+jwt`, precisely so that a
  resource server can tell them apart.
- **Not every caller is a person.** A service calling the resource with
  the client credentials grant gets an access token whose `sub` is its
  client id, with no claim about a person. It has to authenticate through
  the same validator.

## Decision
- **A layer per mode, one `Principal`.** A resource server's layer
  (`Janiform::resource_server(resource)`, then `layer()`, ADR-0011)
  discovers the provider and is a `PrincipalLayer` that reads the
  `Authorization: Bearer` header. `Janiform::layer()` is unchanged and
  reads the session cookie. The host chooses the mode by which one it
  mounts, and may mount both on different subtrees: for example the bearer
  layer on `/mcp` and the cookie layer, with janiform's routes, on a human
  UI. Both are the same type, so `require_principal()` (ADR-0009), the
  `Principal` extractor, `check()` and the audit work the same way under
  either.
- **The resource is named by the host, and compared verbatim.** `resource`
  is this server's canonical URI, the value clients send as RFC 8707's
  `resource` parameter. It must be an absolute URI with no fragment, or
  building fails with `OidcError::InvalidUrl { field: "resource" }`.
  ADR-0011 narrows this to an `https` URL (or `http` on a loopback host)
  with a host and no query or user information, so that its metadata URL
  can be derived.
  It is compared with `aud` as a string, not normalized: a trailing slash,
  a default port or a case difference names another resource, as RFC 8707
  treats them.
- **Only the `Authorization` header is read.** The request must carry
  exactly one `Authorization` header, with the scheme `Bearer` in any case
  (the scheme is case-insensitive) followed by one or more spaces and a
  `b64token`: one or more of `A`-`Z`, `a`-`z`, `0`-`9`, `-`, `.`, `_`,
  `~`, `+` and `/`, then any number of `=` (RFC 6750, section 2.1:
  `"Bearer" 1*SP b64token`). Two headers are ambiguous and yield nothing,
  as two session cookies do (ADR-0001). A token in the query string, a
  form body or a cookie is never read. In bearer mode the session cookie is not read
  either: a request is authenticated by its token or not at all.
- **The token is removed before the inner service runs.** In bearer mode
  the layer removes the `Authorization` header from the request after
  reading it, valid or not. Handlers receive a `Principal`, never a token
  they could pass on to another service, which the MCP specification
  forbids ("token passthrough").
- **The checks, in order.** A token yields a principal only when every
  check passes:
  1. It is a compact JWS (three base64url segments). Its header names an
     algorithm in `ASYMMETRIC_ALGS`, the list the ID-token path uses
     (ADR-0005): `none` and every HMAC algorithm are refused, whatever the
     key set holds, so a published or leaked symmetric key, or a public key
     used as an HMAC secret, proves nothing.
  2. Its header has `typ` `at+jwt` or `application/at+jwt`, compared
     without regard to case (RFC 9068, section 2.1; RFC 7515, section
     4.1.9). A token with `typ` `JWT`, any other value, or no `typ` is
     refused. A header that carries `crit` or `cty` is refused, whatever
     the value, `null` and `[]` included, because janiform processes
     neither.
  3. Exactly one key in the provider's key set fits it: the key with its
     `kid`, or, with no `kid`, the only key of the right type. Its
     signature verifies with that key. When the header names a `kid` the
     cached set lacks, the key set is refetched under ADR-0008's rules:
     only when the token's unverified claims could pass every check below,
     at most once per `ProviderConfig::jwks_refetch_interval` on the host
     clock, one fetch at a time, replacing the set. The cache and this
     refetch are the same code the callback uses.
  4. `iss` equals `ProviderConfig::issuer_url`, as a string.
  5. `aud`, a string or a list, contains `resource`.
  6. `exp` is present and the host clock is before it. The token is dead
     at `exp`, as a session is dead at `expires_at` (ADR-0004).
  7. If `nbf` is present, the host clock is not before it.
  8. `sub` is a non-empty string.
  9. `iat` is present and a valid NumericDate (finite and not negative).
     It is never compared with the host clock: no clock skew is allowed
     (ADR-0004), and issuance time is a fact about the token, not about
     whether the host should accept it now.
  10. `jti` is present and non-empty. It is required, but janiform keeps
      no replay store: a `jti` is never compared with one seen before, so
      a token is never refused as replayed.
  11. `client_id` is present and non-empty.

  Checks 9 through 11 complete the required claim set RFC 9068, section
  2.2, lists for a JWT access token: `iss`, `exp`, `aud`, `sub`,
  `client_id`, `iat` and `jti`.

  The claims are read only after the signature has verified, except for
  the reject-only precheck before a refetch in 3, whose result is never
  used as claims. The header and the claims set must each be a JSON object
  (RFC 7519); a list, even one holding the right values in order, is
  malformed. A member given twice in either, whether janiform reads it or
  not and however its name is escaped, makes the token malformed, because
  a parser that keeps the first copy and one that keeps the last would
  read different tokens.
  `scope` is read for every token, since the caller carries what it grants
  (ADR-0015's amendment), and the caller carries `client_id` too
  (ADR-0017's amendment); other claims (email, name) are not read. No clock skew is
  allowed: the host clock is the one source of time (ADR-0004), and a
  host whose clock drifts from its provider's fixes the clock.
- **The principal.** `subject` is `sub`, verbatim. `issuer` is the
  configured issuer, verbatim, as at the callback. `session` is `None`:
  `Principal.session` becomes `Option<SessionId>`, `Some` for a principal
  from a session and `None` for one from a bearer token. For client
  credentials the subject identifies the client, but an external issuer
  may use a value other than `client_id` (RFC 9068, sections 2.2 and 5).
  Neither equality nor inequality tells a policy the grant type. The
  caller carries the client the token was issued to separately
  (ADR-0017's amendment).
- **Refusals are logged, not audited.** A refused token yields no
  principal, and the request goes on without one: the extractor or
  `require_principal()` answers 401, exactly as for a missing session,
  with the challenge ADR-0011 adds. The
  reason is logged at `debug` as a short tag (`malformed`, `algorithm`,
  `type`, `header`, `no_key`, `signature`, `issuer`, `audience`,
  `expired`, `not_yet_valid`, `subject`, `issued_at`, `token_id`,
  `client_id`), never with the token or a value read from it. The bearer
  layer is not an audit point, for the reasons
  ADR-0001 gives for the cookie layer: it makes no decision and changes no
  state. The audit points stay login, callback, logout and check.

## Alternatives considered
- **No `typ` check: accept any token that passes signature, issuer,
  audience and expiry.** This is what a generic JWT validator does. With a
  provider that issues ID and access tokens with the same claims and no
  `typ`, it accepts an ID token as an access token, and nothing else in
  the token can stop it. Rejected: the check is the only thing that
  separates them.
- **Tell the tokens apart by another claim**, such as `client_id`, `scope`
  or the absence of `nonce`. Providers differ in which of these they set,
  and some set them on both kinds. RFC 9068 defines `typ` for exactly this
  purpose. A provider that cannot set `typ: at+jwt` cannot be used with
  this mode; that is stated rather than worked around.
- **Accept `typ` `JWT` as well, or a missing `typ`.** That is the ID-token
  shape, and accepting it brings back the substitution above.
- **Token introspection (RFC 7662) instead of local verification.** It
  needs a call to the provider on every request, and credentials for
  janiform at the introspection endpoint, and it works with opaque tokens,
  which this mode does not need yet. It may be added beside this.
- **Put the mode in `Config`.** `Config` is not `#[non_exhaustive]`, so a
  new field breaks every host that builds it with a literal, and the
  bearer layer needs the provider's keys, which only async discovery
  supplies, while `Janiform::layer()` is synchronous. A separate async
  constructor keeps the cookie mode as it was.
- **One layer that accepts both a cookie and a bearer token.** A request
  would then be authenticated by whichever credential it carried, and a
  host serving an MCP endpoint could not say "tokens only". The MCP
  specification forbids accepting other tokens. A host that wants both
  mounts both layers, each on its own subtree. (For a host that serves both
  on one path, see the amendment below. It is asked for by name, so "tokens
  only" stays what `layer()` says.)
- **A placeholder session id for a bearer principal**, keeping
  `Principal.session` a `SessionId`. A host could then revoke or log that
  value as if it named a session. `Option` makes the absence explicit, at
  the cost of a break.
- **Leave the `Authorization` header on the request.** A handler or a
  nested service could then forward the token upstream. Janiform's
  boundary is that handlers see a `Principal`, not a token.
- **Allow a few seconds of clock skew.** It moves the expiry boundary away
  from the host clock, which every other time check in janiform reads
  exactly (ADR-0004). It can be added as a setting if a host needs it.

## Consequences
- An MCP host can authenticate MCP clients and service clients with one
  layer, and keep the cookie layer and janiform's routes for a human UI.
  Handlers, `require_principal()`, `check()` and the audit are the same in
  both modes.
- **Break:** `Principal.session` is `Option<SessionId>`. A host that reads
  it, or builds a `Principal` with a literal, wraps or unwraps it.
  `check()` and the audit never read it, so they are unchanged.
- The provider must issue JWT access tokens with `typ: at+jwt`, signed
  with an asymmetric algorithm and keys it publishes in the `jwks_uri` of
  its OpenID Connect discovery document, with the resource URI in `aud`.
  A provider that issues opaque tokens, puts the client id in `aud`, or
  omits `typ` is refused, token by token.
- **Break:** The validator requires every claim RFC 9068, section 2.2,
  requires: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. A
  provider whose access tokens omit `iat`, `jti` or `client_id` is
  refused, token by token.
- Bearer mode uses OpenID Connect discovery
  (`/.well-known/openid-configuration`), as `routes()` does. An
  authorization server that publishes only OAuth 2.0 authorization server
  metadata (RFC 8414) is not supported yet.
- `Janiform::new` still takes a `SessionStore`, which a host that serves
  only bearer requests does not use; it can pass a `MemorySessionStore`.
- A token from the configured issuer for this resource is accepted for any
  scope. Protected resource metadata (RFC 9728), the `WWW-Authenticate`
  header on a 401, a required scope and the `insufficient_scope` answer
  are not part of this decision; ADR-0011 adds them.
- An unknown `kid` with good unverified claims can make janiform fetch the
  key set once per interval, as at the callback (ADR-0008). In bearer mode
  any client can send such a token without signing in, so the interval is
  what bounds the fetches.
- Every request verifies a signature. There is no cache of verified
  tokens, so a token is refused the instant it expires.
- RFC 8725: check 1 meets sections 3.1 and 3.2; check 2 meets 3.11 and
  3.12, and its `crit` and `cty` refusal 3.3; check 3 meets 3.3, and 3.10
  (the `kid` only selects among fetched keys); checks 4 and 8 meet 3.8;
  check 5 meets 3.9; the duplicate-member rule meets section 2.6. The
  design for #25 (`docs/authorization-server.md`, Security invariants)
  holds the full table.
- Tests. Each refusal in `tests/bearer.rs` runs beside an accepted token
  in the same test; `tests/bearer_keys.rs` pins key selection with RSA
  (RS256, PS256), P-256 (ES256) and Ed25519 keys; `tests/bearer_trace.rs`
  checks that no log line carries a token or a key id. Under ADR-0003,
  these properties are tested against models that decide from what a
  case was generated from, never through the code under test:
  - **The header** (`header_property` in `src/bearer.rs`): a request's
    headers yield a token exactly when there is one `Authorization`
    header, made of `Bearer` in any case, one or more spaces and a
    `b64token`, with nothing before or after.
  - **The token** (`tests/bearer_model.rs`): a request carries a
    principal exactly when its one bearer token passes every check above.
    Generated tokens vary the issuer (near misses such as surrounding
    whitespace, a trailing slash, a prefix or a case change), the
    audience (a string or a list, empty, with or without the resource,
    with near misses such as a strict prefix of the resource or the
    resource as a prefix), `exp` and `nbf` to the nanosecond around the
    clock, `typ`, `crit` and `cty` with any value, the signature, the
    subject and the JSON shape (objects, lists, a scalar, a member given
    twice).
  - **The request** (same test): the token is read only from the
    `Authorization: Bearer` header; a refused token never falls back to a
    live session cookie; a principal attached further out never survives;
    and no request reaches the host with an `Authorization` header,
    whether its token was accepted or not.
  - **Key selection and refetching** (`tests/bearer_keys_model.rs`):
    with random key sets (Ed25519, RSA and P-256 keys, with and without
    key ids, ids held twice), changing publications and clock moves, a
    token is accepted exactly when one cached key fits it and that key
    signed it, and the number of key set fetches is the model's: only for
    a `kid` the cache does not hold, for claims that could pass, once per
    interval.

  Each property's test lists the mutants it was seen to catch. The tests
  mint their own tokens with the controlled provider in
  `tests/common/fake_idp.rs`, and need no running server.

## Amendment: a layer that takes a token or a session
An app that serves people in a browser and MCP clients on the same path
cannot give each layer its own subtree. It had to write the rule that picks
the credential, and that rule is security code: written wrong, a refused
token falls back to the browser's cookie.

What was rejected above is one layer that takes either credential by
default. `ResourceServer::layer_or_session` is a separate method with its own
name. `layer()` is unchanged, so a host that mounts it still says "tokens
only".

### The rule
1. **A request with an `Authorization` header is judged on that header
   alone**, exactly as under `layer()`: the same checks, the same principal
   and the same answer, 403 for a missing scope and 503 for a stale
   revocation list included. What counts is that the header is there, not
   what it holds. An empty value, another scheme, two headers, or bytes that
   are not text all mean no principal. The cookie is not read. That also
   holds inside another bearer layer, which has already removed the header:
   it marks the request, and this layer then answers as for a missing token.
2. **A request with no such header is judged on its session cookie**, as
   under `Janiform::layer()`, with the session store, provider and clock of
   the `Janiform` that built the resource server. But when it has an `Origin`
   header that is not the app's own origin, the cookie is not read.
3. **With no `Authorization` header and no live session**, the request gets
   the challenge for a missing token, which has no `error`. That holds for no
   credential at all, for an expired or unknown cookie, and for a foreign
   `Origin`. No token was presented, so none was invalid.

The `Authorization` header is removed before the inner service runs, and a
principal or challenge left by a layer further out is dropped, as under
`layer()`. The layer never rejects and is not an audit point (ADR-0001).

### A required scope is not asked of a session
A scope limits what a person let an app do for them. A person's own login is
not such a grant, so a session is let in where the resource requires a
scope. The caller then has no scopes: `VerifiedPrincipal::scopes` is `None`.
What the person may do is decided by `check()`, as in cookie mode. A host
that must have the scope on every request mounts `layer()`.

### A resource that requires bound tokens has no such layer
A session cookie is bound to no certificate. Letting one in would defeat
`require_certificate_binding()`, so `layer_or_session()` then fails with
`OidcError::CertificateBindingRequired`.

### Cross-site requests
A browser sends the session cookie by itself, and does not do that with a
bearer token. So a page of another site can try to act as the person, which
`layer()` does not have to consider.

The cookie is `SameSite=Lax` (ADR-0005). That leaves two cases open:

- **A sibling domain is the same site.** `SameSite` looks at the registrable
  domain, not the origin, so a request from `https://blog.example.com` to
  `https://app.example.com` carries the cookie, a `POST` included
  ([OWASP, Cross-Site Request Forgery Prevention][owasp-csrf]).
- **A link from any site carries it too.** `Lax` lets the cookie through on
  a top-level navigation with a safe method, such as a `GET`.

[owasp-csrf]: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

The layer closes the first where the browser names the page's origin. The
app's own origin is that of `ProviderConfig::redirect_url`, and the
comparison is the one logout makes (ADR-0005): scheme, host and port, as a
string. `Origin: null` is foreign, since a page can arrange to send it. A
redirect URL with no such origin, such as one with an app's own scheme,
makes `layer_or_session()` fail with `OidcError::InvalidUrl`.

A missing `Origin` still lets the cookie be read, because a browser sends
none on an ordinary `GET` (Fetch, "append a request `Origin` header"). Two
duties are left to the host:

- **A `GET` or `HEAD` changes nothing.** A cross-site link is a `GET` with
  the cookie and usually no `Origin`, so the layer cannot tell it apart.
- **A write authenticated by the cookie names its origin.** The host refuses
  one with no `Origin`. `session` on the principal is `Some` only for a
  caller who came by cookie, so a guard inside the layer can tell. The
  example is on `ResourceServer::layer_or_session`. A write authenticated by
  a token needs no such check.

An app whose pages are on another origin than its redirect URL cannot use
the cookie through this layer from those pages.

### Alternatives considered
- **A documented recipe instead of a method.** Every app with one path for
  both would copy the rule, and a wrong copy fails open.
- **Refuse a missing `Origin` in the layer.** It would sign people out of
  every ordinary page load. The layer could look at the method, but only the
  host knows which of its requests write.
- **Ask a session for the required scope.** No session has one, so the
  method would do nothing on such a resource.

### Tests
`tests/token_or_session.rs` has a test for each rule above and a generated
one: over random lists of `Authorization` headers and session cookies, and
an `Origin` or none, the caller and the answer are the ones the rule names.
Its module doc lists the mutants it was seen to catch.
