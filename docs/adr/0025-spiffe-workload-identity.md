<!-- design-meta: status=proposed; last-updated=2026-12-29; phase=architecture -->
# ADR-0025: Authenticate a registered workload with a JWT-SVID

## Status

Implementation for review under [#96](https://forgejo.svc.echoes/lacuna/janiform/issues/96).
The choices below describe the opt-in implementation, not a requirement
for existing hosts. No Workload API transport is built into janiform.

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

The request follows the IETF draft "OAuth SPIFFE Client Authentication",
[draft-ietf-oauth-spiffe-client-auth-03](https://www.ietf.org/archive/id/draft-ietf-oauth-spiffe-client-auth-03.txt)
of 2 November 2026 (§3.2). It is a TLS-protected form POST with:

- `grant_type=client_credentials`, the usual `resource` and an optional
  `scope`;
- `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`;
- `client_assertion`, one compact JWT-SVID;
- `client_id=nightly-indexer`, which is optional as described below.

This is a working draft, not an RFC. It may change or expire. Janiform
follows version 03 until this record names another.

The assertion type alone selects the method, in whichever order the fields
come. The client must have registered that method. An empty or missing
`client_assertion` with this type is a failed login. Reject a repeated
field, other grants, an Authorization header, and a `client_secret` beside
the SVID, even an empty one. Never retry failed authentication as another
method: an SVID sent with the JWT bearer type, or a private key assertion
sent with this one, is refused and not consumed. Preserve the endpoint's
malformed-form errors and give the same `invalid_client` for unknown
clients and failed credentials.

**`client_id` is optional (§3.1).** When it is absent, the client is the one
whose registered `client_id` equals the SVID's SPIFFE ID exactly. Janiform
reads `sub` from the unverified SVID to find that client, and takes nothing
else from it. It then verifies the SVID against that client's registered
identity, as for a client the request names. A workload registered as
`nightly-indexer` has to send that name, even when it is the only client
bound to its SPIFFE ID. To leave `client_id` out, register the SPIFFE ID as
the client id too. The issued token and the audit record then name the
SPIFFE ID as the client.

An earlier form of this decision used a private form field,
`janiform_jwt_svid`. The draft replaced it before the first release, so that
a client written for the draft works with janiform unchanged. The private
field has no alias: a request that sends its SVID there has sent no
credential.

Janiform has only the JWT-SVID part of the draft. It does not have:

- X509-SVID (§3.3) or WIT-SVID (§3.4) client authentication;
- the authorization code and refresh token grants, or revocation, with an
  SVID;
- wildcards in `spiffe_id` (§5.1): a registered SPIFFE ID is exact;
- SPIFFE clients in a Client ID Metadata Document (§5.1): each is registered
  by the host;
- `spiffe_bundle_endpoint` (§5.1), or any fetch of a bundle. The draft
  recommends the SPIFFE bundle endpoint and not the Workload API or manual
  configuration (§6). Janiform leaves that choice to the host, which supplies
  the keys (see "Trust and rotation").

Like the draft, this departs from [JWT-SVID §5.2](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md#52-http)'s
Bearer header recommendation: [the token endpoint](../../src/token.rs)
rejects that header, and an SVID is not a janiform resource access token.
Redact the form as credential material, including at the TLS terminator.
No raw SVID, decoded claims or key IDs in errors, traces or audit. The one
identifier recorded is the registered client ID, and only once the SVID is
verified. It equals `sub` for a client registered under its SPIFFE ID.

This is **not** `private_key_jwt`. That client signs with its own
registered key. Here a domain authority signs, and the workload need
not hold a signing key. [RFC 7523 §3](https://www.rfc-editor.org/rfc/rfc7523.html#section-3)
requires `iss` and, for client authentication, `sub` equal to the OAuth
client ID. SPIFFE does not require `iss` and its `sub` is the SPIFFE ID.
The two share the names of the form fields, not the assertion type or the
verifier.
Do not use the JWT bearer assertion type or advertise this as an existing
method. Only when a client enables this grant does discovery add
`spiffe_jwt` (§4 of the draft) to `token_endpoint_auth_methods_supported`.
It is not a revocation method or a signing algorithm for client assertions.

### Trust and rotation

The host supplies a bounded, authenticated snapshot per configured trust
domain, e.g. from a local Workload API `FetchJWTBundles` stream. The host
owns transport, refresh and reconnects; janiform reads a snapshot, never
fetches a URL from a request. For a full [SPIFFE bundle](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md),
retain only `use=jwt-svid` keys with key IDs. Neither the client's JWKS
nor another domain's keys are candidates.

There are two distinct inputs. Do not infer the source from a missing
field in a key.

- `SpiffeTrust::replace` takes bare domain names and full SPIFFE bundle
  JSON strings. A key without `use=jwt-svid` cannot verify a credential.
- `SpiffeTrust::replace_jwt_bundles` takes an authenticated
  [FetchJWTBundles](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)
  response: trust-domain IDs like `spiffe://example.org` and JWKS bytes.
  [SPIRE](https://github.com/spiffe/spire/blob/main/pkg/common/bundleutil/marshal.go)
  omits `use` here. Only this JWT-only source permits that omission.

For example, the host chooses two positive durations: how long it trusts
a snapshot, then how much lifetime a presented SVID may have left. Neither
has a default. Account for the domain's issuance policy and clock accuracy.

```rust
use janiform::{Client, SpiffeError, SpiffeTrust};
use std::time::{Duration, SystemTime};

fn register(
    max_age: Duration,
    max_remaining: Duration,
    bundles: Vec<(String, Vec<u8>)>,
    received_at: SystemTime,
) -> Result<(Client, SpiffeTrust), SpiffeError> {
    let trust = SpiffeTrust::new(["example.org".to_owned()], max_age, max_remaining)?;
    trust.replace_jwt_bundles(bundles, received_at)?;
    let client = Client::jwt_svid(
        "nightly-indexer", "spiffe://example.org/jobs/indexer", trust.clone(),
    ).client_credentials().resources(["https://api.example.org/"]).scopes(["notes:read"]);
    Ok((client, trust))
}
```

Register the client with the server. Keep the returned trust handle for
updates. One host task supplies complete updates in order, filtering out
unconfigured domains. Re-fetch before the deadline if the stream is quiet;
never advance the timestamp just because the cached keys still exist.
One invalid update leaves all domains on their old deadline. Use separate
handles if unrelated domains must refresh independently. Each handle allows
up to 256 domains, each with at most 256 KiB of JSON and 16 usable keys
including rotation overlap. This bounds verification work without a key ID.
The compact credential is limited to 8 KiB. Only ES256 (P-256) and RS256
(RSA, at least 2048 bits) are supported.

Replace complete snapshots atomically. Honor removals, including a missing
domain in a full update. During rotation accept both keys only while both
are trusted. If [FetchJWTBundles §6.2.2](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md#622-fetchjwtbundles)
returns `PermissionDenied`, the host should call
`trust.replace_jwt_bundles([], now)?` immediately. The server has withdrawn
all bundles; do not wait for the freshness deadline or a reconnect.

On a transient refresh failure, retain the last good snapshot only until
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
none identifies the original presenter. Cap the access token's expiry at the SVID's expiry. Withdrawing a key stops new issuance,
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
clients. A client library that supports the draft's JWT-SVID method needs no
code written for janiform. One that supports only `private_key_jwt` needs a
different assertion type, and the SVID in place of an assertion it signs. If
the draft changes, janiform and its clients have to move together.

Acceptance cases in [the endpoint tests](../../tests/spiffe.rs) and
[the verifier tests](../../src/spiffe/tests.rs):

- A valid mapped workload gets only its registered resource and scopes.
  Change just the client, ID path, audience or grant and issuance fails.
  A second trusted domain with the same key ID cannot sign for the first.
- The two assertion fields work in either order. With no `client_id`, a
  client registered under its SPIFFE ID gets a token, and one registered
  under another name does not. A valid credential sent with the other
  method's type is refused, and a private key assertion is still unused.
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
  under the cap.
- Mixed methods and SVIDs sent as resource tokens fail. With no SPIFFE
  configuration, existing discovery and authentication tests stay green.
