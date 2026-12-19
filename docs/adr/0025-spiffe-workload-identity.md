<!-- design-meta: status=proposed; last-updated=2026-12-17; phase=architecture -->
# ADR-0025: Authenticate a registered workload with a JWT-SVID

## Status

Proposed for [#96](https://forgejo.svc.echoes/lacuna/janiform/issues/96).
The maintainer has asked for SPIFFE support but has not yet chosen the
role or credential. Nothing here enables a method or changes the shipped API.

## Context

A workload already gets a short-lived identity document (SVID) from
its local [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md).
Can it obtain an access token without managing a second key? There are
three different jobs janiform could take on:

1. **Authenticate the client** at `POST {issuer}/token` with a JWT-SVID or
   X.509-SVID. The client asks for its own existing grants.
2. **Exchange a subject token** under [RFC 8693 §2](https://www.rfc-editor.org/rfc/rfc8693.html#section-2).
   This needs a grant, token type and policy for whose rights the issued
   token represents. It does not by itself authenticate the client.
3. **Issue SVIDs.** That puts workload attestation, signing authorities
   and bundle publication on our side of the boundary.

Only the first is needed for a registered service acting for itself.
[ADR-0016](0016-client-registration-order.md) and
[the authorization server design](../authorization-server.md) (D21,
D37) already separate authenticating a client from granting it access.

## Decision

**Start with JWT-SVID client authentication for the client credentials
grant only**, opt-in per statically registered client. Leave attestation
and SVID issuance with the workload's trust domain. This avoids a TLS
certificate handoff, at the cost of accepting a replayable bearer
credential. If that cost is unacceptable, choose X.509 first instead.

### Register one identity, not a domain-wide grant

The host registers, for example, `nightly-indexer` with exactly
`spiffe://example.org/jobs/indexer` as its sole authentication method's
identity. Validate the SPIFFE ID at registration. Require a configured
trust domain and reject duplicate bindings in either direction in
`Clients::new` or at server assembly. No prefix matches, path rewriting,
dynamic registration or fallback. Instances sharing that ID share one
client's permissions, limits and audit identity.

### Select the method before validating the credential

Proposed private wire profile: a TLS-protected form POST with
`grant_type=client_credentials`, `client_id=nightly-indexer`, exactly one
`janiform_jwt_svid` field containing the compact JWT-SVID, and the usual
`resource` and optional `scope`. The field selects only this method;
the named client must have registered it. Reject duplicates, other grants,
an Authorization header, a secret or either client assertion parameter
in combination with it. Never retry failed authentication as another
method. Preserve the endpoint's malformed-form errors and give the same
`invalid_client` for unknown clients and failed credentials.

This deliberately departs from [JWT-SVID §5.2](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md#52-http)'s
Bearer header recommendation: [the token endpoint](../../src/token.rs)
rejects that header, and an SVID is not a janiform resource access token.
Redact the form as credential material, including at the TLS terminator.
No raw SVID, decoded claims or key IDs in errors, traces or audit.

This is **not** `private_key_jwt`. That client signs with its own
registered key. Here a domain authority signs, and the workload need
not hold a signing key. [RFC 7523 §3](https://www.rfc-editor.org/rfc/rfc7523.html#section-3)
requires `iss` and, for client authentication, `sub` equal to the OAuth
client ID. SPIFFE does not require `iss` and its `sub` is the SPIFFE ID.
Do not use the JWT bearer assertion type or advertise this as an existing
method. Leave discovery unchanged when disabled; agree a distinct method
name and discovery contract before advertising the extension.

### Trust and rotation

The host supplies a bounded, authenticated snapshot per configured trust
domain, e.g. from a local Workload API `FetchJWTBundles` stream. The host
owns transport, refresh and reconnects; janiform reads a snapshot, never
fetches a URL from a request. For a full [SPIFFE bundle](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md),
retain only `use=jwt-svid` keys with key IDs. Neither the client's JWKS
nor another domain's keys are candidates.

Replace complete snapshots atomically. Honor removals, including a missing
domain in a full update. During rotation accept both keys only while both
are trusted. On a failed refresh, retain the last good snapshot only until
its configured freshness deadline; failure does not renew it. No initial
snapshot, withdrawn trust or deadline reached means no authentication.
A refresh hint schedules work, not an extension of trust.

Select the bundle from the registered ID's domain. Enforce
[JWT-SVID §§2–4, 6](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md):
compact JWS, only `alg`, optional `kid` and optional `typ` (`JWT` or
`JOSE`), an allowed asymmetric algorithm compatible with the key, and
a valid signature. A supplied `kid` must resolve unambiguously; if absent,
try only the bounded compatible keys in that domain. Require the verified
`sub` to match the entire registered ID exactly. Require a single audience
(string or singleton array) equal verbatim to janiform's configured
issuer identifier, not the token endpoint URL or the requested resource.
This local policy keeps one audience for client authentication across
both methods (D21). The endpoint and grant checks above restrict where
the SVID can be used. Following [ADR-0010](0010-bearer-resource-server-mode.md),
use the host clock with no skew allowance: require `now < exp` and,
if `nbf` is present, `nbf <= now`.

### Replay and issuance

[JWT-SVID §7.1](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md#71-replay-protection)
does not promise replay prevention. A [SPIRE agent](https://github.com/spiffe/spire/blob/main/pkg/agent/manager/manager.go)
can return a cached JWT-SVID for the same ID and audience. A second use
can be legitimate. Neither a fresh `jti` nor a new token on every fetch is
guaranteed. Do not consume a token digest or pass it through the
`GrantStore::use_assertion` single-use check for `private_key_jwt`.

Require short lifetimes at the issuing domain and reject remaining validity
above a separately configured SVID limit. Unlike a client minting its own
assertion, the workload cannot choose the lifetime of a cached credential.
Do not silently inherit or relax the five-minute `MAX_ASSERTION_LIFETIME`
for `private_key_jwt`. Require the host to choose an SVID limit compatible
with the domain's issuance policy before enabling this method.
Without `iat` this only bounds remaining time,
not original lifetime. Anyone holding a copy can request tokens as that
client until expiry or loss of trust. TLS, one audience and charging
each authenticated request to the existing issuance limit reduce exposure;
none identifies the original presenter. Propose capping the access token's
expiry at the SVID's expiry too. Withdrawing a key stops new issuance,
not previously issued access tokens.

Return the authenticated registration to `client_credentials` in
[the token endpoint](../../src/token.rs). Keep its explicit grant,
resource and scope checks, audit and service issuance. No privileges from
SVID claims. Under [ADR-0017](0017-principal-of-an-issued-token.md) the
issued token still names `nightly-indexer` under janiform's issuer, with
no `jf_idp` or session. The resource server never needs the SVID.

## Alternatives considered

- Keep `private_key_jwt` alone if workloads can maintain an OAuth signing
  key. It already rejects replayed assertions but does not use their SVID.
- Start with [X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)
  if possession of the workload key matters. [#215](https://forgejo.svc.echoes/lacuna/janiform/issues/215)
  owns verified certificate handoff, [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html)
  methods and certificate-bound access tokens. SPIFFE would additionally
  need domain-specific chain validation and exact URI SAN identity mapping.
  Client authentication alone does not bind a later access token.
- Defer exchange and issuance until a consumer needs delegation or a
  SPIFFE authority, respectively. Neither belongs in a client verifier.

## Consequences

The host must keep trust current. A stale domain stops its clients, not
unrelated methods. A compromised trusted domain can impersonate its mapped
clients. The private form requires client integration, not just a different
key in an existing OAuth library.

Proposed acceptance cases alongside [the endpoint tests](../../tests/token_endpoint.rs):

- A valid mapped workload gets only its registered resource and scopes.
  Change just the client, ID path, audience or grant and issuance fails.
  A second trusted domain with the same key ID cannot sign for the first.
- Replay an unexpired cached SVID concurrently under sufficient quota:
  both uses authenticate and both count. At expiry neither works. The
  existing repeated `private_key_jwt` assertion still fails on second use.
- Rotate old → both → new, then disconnect. Verify old-key rejection
  after removal, new-key rejection at the freshness deadline and recovery
  on a fresh update. Removing the domain stops issuance immediately.
- Accept the issuer alone as a string or singleton array. Reject the
  token endpoint URL, the resource and any second audience. With a fixed
  clock, accept at `nbf` and at the remaining-validity limit, reject
  before `nbf`, at `exp` and above the limit.
  A rejected request leaves no SVID in the response, logs or audit.
  A token issued just before SVID expiry ends no later than the SVID
  under the proposed cap.
- Mixed methods and SVIDs sent as resource tokens fail. With no SPIFFE
  configuration, existing discovery and authentication tests stay green.

**Maintainer choices before implementation:** Is client authentication
the intended role? Is reusable JWT-SVID acceptable, or should #215 come
first? Confirm the private wire and discovery names, exact one-to-one
mapping and host-fed trust model. Set the freshness and lifetime limits
and decide whether to cap issued tokens as proposed. Record those choices
before opening an implementation card.
