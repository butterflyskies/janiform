# ADR-0016: Clients are pre-registered first, then Client ID Metadata Documents; DCR last, if at all

## Status
Proposed (#25). Increment 2 built pre-registered confidential clients
that authenticate by `private_key_jwt`: `Client::private_key_jwt(id,
jwks)` with `scopes`, `resources` and `client_credentials`, and
`Clients::new`, which refuses an empty or repeated id and any key set
that is not Ed25519 public keys (`src/clients.rs`); the token endpoint
checks assertions as the Decision below says (`src/token.rs`). Proposed
there, for review: Ed25519 assertions only (D33), a 5-minute maximum
assertion lifetime (D34), the `typ` values accepted (D36), and a client
allowed no grant, scope or resource until the host gives it (D37).
Increment 3 built `Client::public(id, redirect_uris)`, a public client
that identifies itself at the token endpoint by `client_id`, without
authenticating (`token_endpoint_auth_method` `none`), for the
authorization code grant, plus refresh when enabled, and
`Client::redirect_uris` for a confidential client that
uses that grant, which redeems its codes with its assertion (the name is
provisional: the design names no builder for it). A client uses only its
registered method: a confidential client presenting `client_id` alone
is `invalid_client`. Redirect URIs are matched as strings, but a
loopback IP literal's port (D16). D37 now holds at `/authorize` too:
a resource or scope the client is not allowed is refused there, with
`/token`'s tags, after the design's checks 5 and 6 (D43, proposed).
Amended 2026-11-02 for increment 4: the CIMD draft is now
draft-ietf-oauth-client-id-metadata-document-03, where this ADR cited
-00, so Context and "CIMD, when built" cite -03 and record what it
added; the MCP specification's pages still cite -00, whose section
numbers differ. Increment 4's details are D55 to D71.

## Context

First-slice amendment for [ADR-0026](0026-certificate-bound-tokens.md):
`Client::with_certificate_binding()` is allowed only on an explicit
`private_key_jwt` registration, not public, CIMD or another authentication
method. It adds possession for binding, not another way to authenticate.
Authentication, assertion replay charging and grant ownership keep their
order; missing binding proof refuses issuance with `invalid_request` before
spending a code. Refresh reuse is still detected before expiry and proof.
Revocation asks for current authentication, not the old or a binding-only
leaf. No certificate authentication method is advertised by this slice.

A client needs a `client_id` the authorization server recognizes. The MCP
specification (revision 2026-07-28) names three ways:

- **Pre-registration**: the server's operator configures the client.
- **Client ID Metadata Documents** (CIMD,
  draft-ietf-oauth-client-id-metadata-document-03; the MCP specification
  cites -00): the `client_id` is an HTTPS URL, and the server fetches the
  client's metadata from it. The specification says authorization
  servers and clients SHOULD support it.
- **Dynamic Client Registration** (RFC 7591): the specification calls it
  deprecated, retained for backwards compatibility, and MAY.

Each brings risk of its own. CIMD makes janiform fetch URLs a stranger
chose (server-side request forgery, amplification) and show a name the
stranger wrote. DCR is an unauthenticated write to the host's storage.
Service accounts (client credentials) need a credential, a key pair whose
public half janiform holds, so they are pre-registered whatever else is
supported.

## Decision
- **Order** (**Decided (D15)**):
  1. Pre-registered clients, with increment 2: service accounts
     (confidential, client-credentials grant) and the host's own public
     or confidential clients.
  2. CIMD, with increment 4, straight after the authorization code
     (maintainer: "Go with your lean"; it was increment 5).
  3. DCR only when a named client needs it, as a separate increment.
- **Pre-registered clients are a value, not a store.** The host passes
  them when it wires janiform in, as it passes `ProviderConfig`. A change
  needs a restart. A store trait for clients arrives with DCR, which
  needs one.
- **Client authentication** (**Decided (D21)**, maintainer, janiform
  thread). In increment 2 the only method for a confidential client is
  `private_key_jwt` (RFC 7523 section 3): at `/token` it presents a JWT
  signed with its private key. Its public keys are registered with it, an
  inline JWKS in the client value (`Client::private_key_jwt(id, keys)`);
  a `jwks_uri` is not in increment 2. Janiform checks the signature
  against that client's keys, `iss` = `sub` = `client_id`, `aud` exactly
  its issuer identifier as the sole audience
  (draft-ietf-oauth-rfc7523bis-11), `exp` present and short, and `jti`
  present and at most 256 bytes (`MAX_JTI_BYTES`, so a store can size
  its key). A second use of a `jti` before its `exp` is refused, by a
  compare-and-set `GrantStore` operation in the store contract tests,
  so it holds across instances; RFC 7523 leaves this optional. The
  store keeps each use until its `exp` plus 60 s, the most instances'
  clocks may differ, so a request at an instance whose clock is ahead
  cannot make it forget a use another instance still sees as live
  (janiform#46).
  A client uses only its registered method, with no fallback. Clients are
  built by constructors and the method enum is private, so a further
  method is an addition. Shared secrets (`client_secret_basic`,
  `client_secret_post`) are not planned. mTLS client authentication with
  certificate-bound tokens (RFC 8705) is increment 7: the host's TLS
  acceptor passes the verified peer certificate into the request, never a
  header.
- **Redirect URIs match exactly**, as strings, except that the port of a
  loopback IP literal (`127.0.0.1`, `[::1]`) may differ, as RFC 8252
  section 7.3 requires for native clients (**Decided (D16)**). `localhost` by name matches exactly.
- **CIMD, when built**, follows the MCP specification and the draft:
  `https` with a path, the document's `client_id` equal to the URL, the
  redirect URI among its `redirect_uris`, public clients only
  (`token_endpoint_auth_method` `none`) at first. The fetch refuses
  redirects and non-public addresses (resolved once and pinned for the
  connection), bounds time and size, and is cached within bounds,
  respecting HTTP cache headers. The consent page shows the redirect
  host, marks the name as the client's own claim, and warns for a
  localhost-only client, as the specification asks. Its details are
  increment 4's design. Draft -03 makes several of these requirements of
  the draft itself: the server MUST NOT follow redirects (section 6),
  MUST NOT fetch from a special-use address (RFC 6890; section 10.7),
  SHOULD stop reading at a limit, 5 KB recommended (section 10.11), and
  MUST take the method as `none` when the document names none, never
  RFC 7591's `client_secret_basic` (section 5). It also adds that a
  server showing `logo_uri` MUST fetch the image itself, serve it from
  a server it trusts and check it is an image (section 10.9; D56).

## Alternatives considered
- **CIMD first.** It is what the MCP specification prefers, but it brings
  the fetch and its risks into the first browser flow. Pre-registration
  needs nothing fetched and is what client credentials needs anyway.
- **DCR with CIMD.** Deprecated by the specification, and an open
  registration endpoint is a write path anyone can call.
- **Clients in a store from the start.** No increment before DCR writes
  clients at runtime.
- **Shared client secrets** (`client_secret_basic`,
  `client_secret_post`), as plain values or as digests in the host's
  configuration. Not planned (D21). RFC 9700 section 2.5: "It is
  RECOMMENDED to use asymmetric cryptography for client authentication,
  such as mutual TLS for OAuth 2.0 [RFC8705] or signed JWTs ("Private Key
  JWT")" (Lain opened it). Secrets are not prohibited; with asymmetric
  keys janiform holds nothing that can authenticate as the client.
  Reconsidered only if a named client needs them; adding them is
  contained work, a new constructor and its tests.
- **Exact match for loopback ports too.** Native MCP clients listen on a
  port chosen at run time and could not register it.

## Consequences
- Until increment 4, an MCP client needs a pre-registered `client_id`.
  Clients that support only CIMD or DCR cannot use janiform until then.
- The authorization server metadata advertises
  `client_id_metadata_document_supported` and `registration_endpoint`
  only once each exists.
- A caller carries the client its token was issued to (ADR-0017's
  amendment). For a public client that id is a claim, not proof, since it
  identifies itself by `client_id` and does not authenticate. A
  confidential client authenticated when the token was issued, which does
  not say who presents the token now.
- Client ids are compared verbatim and are the `sub` of a client's own
  token (ADR-0017), so a host should choose service-account ids that
  cannot equal an upstream user's subject.
