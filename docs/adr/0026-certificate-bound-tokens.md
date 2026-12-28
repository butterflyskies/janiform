<!-- design-meta: status=implementation-slice; last-updated=2026-12-28; phase=architecture -->
# ADR-0026: Mutual TLS and certificate-bound access tokens

## Status

Proposed for [#215](https://forgejo.svc.echoes/lacuna/janiform/issues/215),
increment 7 of [#25](../authorization-server.md). D21 fixes the source of
the certificate and forbids falling back between methods. D107–D113 are
recommendations for the complete increment. The first implementation slice
below does not settle or implement the deferred parts.

Incorporating reviews by Janus and Syne: upgrade validators first,
bind existing assertion clients, then add durable binding for static
public clients in a separate store change. Certificate authentication
comes after binding.

### First implementation slice

The first slice is certificate binding, not certificate client authentication:

- The terminating host attests to possession with `PeerLeaf::from_possession`.
  Its outermost layer calls `PeerLeaf::install` on every request, replacing or
  clearing any earlier proof. The [`PeerLeaf` host example](../../src/peer.rs)
  checks a real rustls handshake; a header, ticket or cached certificate is
  never sufficient. Chain-name authentication and its second proof kind are
  deferred with D111.
- Both resource-server modes enforce every present `cnf` before scope and
  identity mapping. `ProtectedResource::require_certificate_binding()` also
  refuses unbound tokens. Ordinary unbound tokens remain usable without it.
- Only static `private_key_jwt` registrations may opt in with
  `Client::with_certificate_binding()`. Their assertion still authenticates
  them. Code redemption, client credentials and confidential refresh require
  this request's proof and issue a token bound to its exact leaf. An
  incidental certificate does not opt another client in.
- Confidential refresh stores no original leaf. A newly authorized leaf can
  obtain a fresh token; it cannot present a token bound to the previous leaf,
  even if the keys are equal. Revocation still requires client authentication
  and ownership, not binding-only proof or the old leaf.
- Public-client binding is refused at registration. D110's grant-store,
  schema, export and version-floor changes, D111's certificate authentication,
  SPIFFE identity mapping, pinned authentication and endpoint aliases are
  separate work. No persisted format or session policy changes here.

Upgrade every resource validator and every issuing instance before opting a
client in (D108). A configured issuer advertises bound-token support only
while a client has opted in; it advertises no new authentication method.
Before rolling an issuer back, stop affected issuance or explicitly retire
the requirement and expect unbound tokens again. Before rolling a validator
back, stop bound issuance and retire all outstanding bound tokens. Do not
roll back a resource while it must enforce binding.

The code-redemption ordering and its replay tradeoff are in D112 below:
missing proof leaves a fresh code unspent, but also prevents a spent-code
replay from reaching its tombstone. With valid client authentication and any
proven leaf, normal replay revocation still applies. This does not relax
refresh reuse detection or permit unbound fallback.

The confidential client's opt-in is host registration, not persisted grant
state. Rebuild the same registration on every instance and restart. Explicitly
removing that opt-in allows future confidential issuance to be unbound; it
does not unbind an access token already issued. A resource requiring binding
continues to refuse those new unbound tokens. A confidential-to-public ID
change still needs the quiesce-and-retire procedure in D110; registration
alone cannot prove old authorizations are gone. D110's stronger stored public
binding across opt-out is deferred, and public binding remains refused.

## Context

Two print workers use the same OAuth client and different certificates
from the same CA. Either can obtain a token. May the second use the first
worker's token?

[Mutual TLS (RFC 8705)](https://www.rfc-editor.org/rfc/rfc8705.html)
answers two different questions. Client authentication (§2) tells the
issuer which client is asking. Certificate binding (§3) tells the
resource which certificate must accompany **this token**. Authentication
alone lets either worker use the other's token. Binding does not.

## Decision

### Decision for review (D107): the host vouches for one connection

Keep TLS in the host. A proxy may pass TLS through, not terminate it.
Neither janiform nor a host adapter may turn a header into evidence,
even a sanitized `Client-Cert` (ADR-0016). Proposed signatures:

```rust
impl PeerLeaf {
    pub fn from_possession(der: &[u8]) -> Result<Self, PeerError>;
    pub fn from_validated_chain(der: &[u8]) -> Result<Self, PeerError>;
}
```

Both constructors mean the host verified the client's handshake signature
with this leaf's key. The second also means it validated the chain,
validity period and client usage against issuers authorized for those
client names. A general set of web roots is not such a policy (§7.4).
Reject malformed, trailing or oversized DER. Keep the exact leaf and
proof kind private and immutable. Use a private enum with two variants,
not a flag the caller can change. No unverified variant. Parsing cannot
prove a handshake took place: HTTP callers cannot set a Rust extension,
but janiform must trust the host that constructs one.

For example, the print host's acceptor saves the proof on the connection.
Its outermost layer does this for **each** request, before the token and
revocation routes and before `rs.layer()` on the print service:

```rust
request.extensions_mut().remove::<PeerLeaf>();
if let Some(peer) = connection_peer {
    request.extensions_mut().insert(peer.clone());
}
```

Streams on one connection share its proof. A new connection needs its own.
Require a completed full handshake with a verified X.509 client
certificate and handshake signature. This is our profile for both
authentication (§2) and binding. No early data, raw public key or
ticket supplies proof. Failed TLS has no OAuth response.

For example, rustls [`peer_certificates()`](https://docs.rs/rustls/0.23.35/rustls/struct.CommonState.html#method.peer_certificates)
can return a cached chain on resumption or a raw public key. Check
[`handshake_kind()`](https://docs.rs/rustls/0.23.35/rustls/enum.HandshakeKind.html)
too: accept only `Full` or `FullWithHelloRetryRequest`, never
`Resumed` or unknown. Disable resumption if the host cannot tell.
With no proof, set no extension. Chain dates are checked at handshake,
not per request: the host stops admitting requests for chain proof
by the earliest expiry in the validated path.

### Decision for review (D108): upgrade resource servers first

An old validator ignores `cnf`. Upgrade every consumer of an audience
before issuing bound tokens for it. This includes consumers outside the
issuing process. Before opting in a client, upgrade **every** issuer
instance, drain requests using its old configuration and switch that
client consistently across the fleet. Otherwise a stale issuer can
still issue ordinary tokens, accepted without proof.

Keep an old issuer out of service while binding is required. A rollback
must either stop affected issuance or explicitly retire the requirement
and expect unbound tokens again. Never put an old reader on a migrated
store below its version floor (D110).

To roll back a validator, first stop bound issuance
for that audience and wait until every outstanding bound token has
expired or the old validator can reliably refuse it. Do not roll back
a resource that still requires binding.

Pass the extension alongside the bearer header and clock to the same
validator for discovered and self-issued tokens (D22). Check confirmation
after signature, claims and applicable revocations, before scope and
identity mapping. Do not use the unknown-key precheck as proof. Keep
the existing stale-revocation response. Neither a cookie nor a prior
principal can supply missing proof.

- Absent `cnf`: accept as today unless the host sets the proposed
  `ProtectedResource::require_certificate_binding(self) -> Self`.
- Present `cnf`: require an object with exactly one member, `x5t#S256`,
  a canonical unpadded base64url string decoding to 32 bytes. Reject
  null, duplicates (including escaped names), other methods and extra
  members. This is a janiform application requirement under
  [RFC 7800 §3.1](https://www.rfc-editor.org/rfc/rfc7800.html#section-3.1),
  not the default rule, which ignores unknown members. Do not deserialize
  null as absence or collapse duplicate keys.
- With either kind of proof, compare the decoded value with SHA-256 of
  the presented DER **leaf**, not the chain, name or public key (§3.1).
  No proof or no match means no `VerifiedPrincipal`.

The layer strips `Authorization`, attaches no principal on failure and
never rejects or audits. Both the handler extractor and
`require_principal()` around a nested service return the ADR-0011 Bearer
challenge: 401 `invalid_token` for failed binding, 403
`insufficient_scope` only after binding passes. A missing token keeps
its bare challenge. Transport stays `Authorization: Bearer`.

### Decision for review (D109): bind existing assertion clients first

Start with a static `private_key_jwt` client (§4). Its assertion still
authenticates it. The certificate proves possession for binding, not a
second client authentication method. Either proof kind suffices. For
example, with a registered public key set and declared print resource:

```rust
let clients = Clients::new([
    Client::private_key_jwt("workers", jwks)
        .client_credentials()
        .resources(["https://print.example/print"])
        .scopes(["print"])
        .with_certificate_binding(),
])?;
```

Proposed `Client::with_certificate_binding(self) -> Self` means
`tls_client_certificate_bound_access_tokens: true` (§3.4). Default off
for assertion clients; an incidental certificate changes nothing. The
two certificate methods below always bind in this profile. Keep the
method enum private, with one method per client. Validate registrations
in `Clients::new`, and scopes and resources as today when installing the
authorization server.

### Decision for review (D110): static public clients next, with durable grants

Until the store change lands, `Clients::new` refuses public binding.
Then allow the same opt-in for `Client::public` (§4). The client still
uses PKCE and no authentication method. At code redemption require
possession before spending the code. Bind the access token and, at
activation, store its leaf thumbprint with the grant if it can refresh.

After identifying the grant and checking its owner, keep reuse detection
before expiry (invariant 20). Until the grant ends, replay of a spent
public refresh revokes its family even with a different leaf or none. The
binding check cannot turn that replay into a harmless mismatch.
For a live, unused bound refresh require the original leaf after expiry
checks and before scope, public charging or rotation (invariants 44
and 48). Missing or different proof neither spends nor revokes.

Both refusals return the same 400 `{"error":"invalid_grant"}`, with
identical application headers and no diagnostic detail. No timing
guarantee. Audit distinguishes `invalid_grant` from `refresh_reused`.
Commit revocation before returning the reuse refusal. Store failures
and audit overrides keep their existing responses.

Keep the thumbprint through atomic rotation, including races. A renewed
leaf needs a new public authorization. Public revocation keeps its
ownership checks without requiring the lost leaf.

A public client opting in must authorize anew: refuse a previously
unbound refresh with `invalid_grant`. Never adopt a leaf on refresh.
A stored binding wins even after opt-out or a change of method under
the same id. Require both current client authentication and the original
proof, and keep issuing bound tokens. If the new method cannot satisfy
both, require a new authorization. Other unbound public clients retain
today's rotation. Client ID Metadata Document (CIMD) binding is out of
scope: refuse a formerly static bound grant on that path.

Conversely, a confidential grant has no original leaf or authentication
method on record. The host must not turn that id into a public client,
including by letting a URL id fall through to CIMD, while old codes or
grants can be used. Use a fresh id and keep the old one reserved.
To reuse an id, quiesce all instances, drain in-flight work and let
any pending authorizations expire. Then call `GrantStore::revoke_client`
to retire codes and grants before switching. If retirement is uncertain,
keep the id reserved. This is a deployment precondition, not a check
that current registration alone can enforce.

This step changes `GrantStore`, including activation, refresh views and
rotation, on every backend. Stop older instances before migrating both
SQL schemas; raise the floor so an older reader cannot ignore the
binding (ADR-0021 D91). Carry it through a versioned export and import
(ADR-0023 D103). Existing rows are unbound. Do not enable the option
until every instance and restore path preserves it.

### Decision for review (D111): authenticate by name, defer pins

```rust
impl Client {
    pub fn tls_client_auth(id: impl Into<String>, san_uri: impl Into<String>) -> Self;
    // Deferred:
    pub fn self_signed_tls_client_auth(id: impl Into<String>, jwks: impl Into<String>) -> Self;
}
```

- **PKI (§2.1).** Register one absolute `tls_client_auth_san_uri`.
  Require chain proof. Compare exactly with an individual URI SAN in
  the leaf, without normalization, wildcard, prefix or subject fallback.
  Reject malformed names and unsupported selectors. The host must
  restrict which issuers may assert each accepted name, not just trust
  any chain that reaches any configured root.
- **Pinned (§2.2), later.** Register public keys in an inline `jwks`
  only. Require a nonempty set, no private material and a valid `x5c`
  per key. Verify the first certificate's key matches the JWK. Require
  handshake possession and an exact match of the leaf DER with a
  registered first certificate. Allow overlapping pins during renewal.
  A matching key alone is insufficient. No remote lookup. Do not accept
  or advertise this method until separately implemented and enabled.
  Keep pins in registration only: the listener proves possession, not
  membership in a second copy of the pin set.

Reject `spiffe:` selectors regardless of scheme case.
[ADR-0025](0025-spiffe-workload-identity.md) (#96) proposes JWT-SVID
authentication. X.509-SVID authentication would need trust-domain-specific
bundle validation and explicit SPIFFE ID mapping. Neither follows from
accepting an ordinary URI SAN here.

### Decision for review (D112): dispatch once, then check the grant

At `/token` and `/revoke`, an absent assertion does not identify a public
client. Use the registered method for the given `client_id`; require
that parameter for certificate authentication (§2). Keep assertion
clients' existing option to identify themselves by signed `sub` alone.
A supplied id must agree. A static id still wins over CIMD. Never try
another method on failure.

1. Reject mixed authentication inputs. Verify the registered method.
   For an assertion, keep its signature, audience, time and replay
   checks. Charge once after verification and before `use_assertion`,
   even on replay. For a certificate method charge once after the
   registered name or pin matches, with no assertion or replay id.
   Both charge the deployment and client share together (D35); over
   limit, 503 with `Retry-After`. Public charges do not move.
2. At issuance, require proof for a binding client before `take_code`,
   service issuance or refresh rotation (D110 for public refresh).
   No unbound fallback. Missing proof after successful assertion
   authentication costs that assertion; retry with a fresh one. Keep
   code ownership, PKCE, resource and scope checks and the existing
   audit and commit order.
3. For code redemption, client credentials and refresh, sign exactly
   `"cnf":{"x5t#S256":"…"}` as the extra claim for bound tokens, using
   this request's leaf (§3.1). Keep the subject and issuer (ADR-0017).
   There is no public mint operation.

#### What a code replay costs

For an opted-in public or assertion client, no binding proof means
400 `invalid_request` **before** looking up the code. A fresh code
survives a setup mistake. The cost: a spent code replayed without
proof also stops here, so it revokes nothing. Unlike refresh, the
lookup itself spends a fresh code. With any proven leaf and otherwise
valid client authentication, a replay reaching `take_code` while the
tombstone remains still revokes the grant and returns `invalid_grant`.
Both paths deny a second redemption
([RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2)).
This narrows replay detection under invariant 11; amend the code
redemption order between steps 1 and 2 when implementing.

#### Renewal and revocation

Confidential refresh authenticates the same client again (§7.1).
For a grant issued to a confidential client, no original leaf is stored.
A replacement leaf authorized now can obtain a new token bound to
itself, but cannot present the old access token. D110 still applies
to grants carrying a stored binding. Keep refresh ownership, reuse
detection, rotation and grant limits.

Revocation also requires the registered authentication and existing
ownership checks. It is not resource access: do not compare with the
old leaf or demand binding-only proof from an assertion client. Losing
a certificate does not excuse certificate authentication. Removing a
pin at the issuer does not invalidate a token at the resource; use
revocation or expiry.

### Decision for review (D113): discovery and failures

Publish `tls_client_certificate_bound_access_tokens: true` only with
enabled issuance (§3.3); omit otherwise. Keep support enabled while
stored bindings can still issue tokens, even after opt-out.
Add enabled certificate methods
to both `token_endpoint_auth_methods_supported` and
`revocation_endpoint_auth_methods_supported`. Leave signing algorithms,
issuer, assertion audience and protected resource metadata alone.
No `mtls_endpoint_aliases` yet (§5). A shared listener must allow
anonymous TLS for ordinary clients and may prompt browsers for a
certificate before it knows the path. D19 puts the issuer and login
callback on one origin. If those prompts are unacceptable, leave mTLS
off at the issuer until aliases are available.

| After TLS succeeds | Proposed response at the issuer |
|---|---|
| Missing required certificate client id, or competing methods (including an assertion for a certificate registration) | 400 `invalid_request` |
| Missing, wrong or insufficiently validated certificate for the registered method | 400 `invalid_client` |
| Missing binding-only proof at code redemption, or missing proof on assertion-client issuance without a stored binding | 400 `invalid_request` |

Use [RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2).
Today's `invalid_client` path uses 401. For certificate failures use
400 instead: 401 needs an applicable HTTP challenge
([RFC 9110 §15.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2)).
Do not invent a TLS challenge. Give no diagnostic detail. Keep existing
audit points and log only reason tags, never leaves, names or thumbprints.

## Alternatives considered

- Authentication alone leaves copied tokens usable. Binding alone is a
  useful first step but does not give operators CA-managed client login.
- A terminating proxy adapter adds a second trust boundary and departs
  from D21. A public-key comparison survives renewal but violates §3.1.
- Pins avoid a CA but add registration work on every renewal. Start
  with a name that survives renewal instead.

## Consequences

Request certificates on each issuing listener and every resource
listener that accepts its bound tokens. One resource that never asks
will refuse every such token even if issuance succeeds. Each new
connection used for proof costs a full handshake.

Previously issued unbound tokens last until expiry or revocation
unless a resource requires binding. Do not
enable that switch until its callers can present bound tokens. Refusing
unsupported external confirmation is a compatibility break even in
ordinary mode. Record that and any new exhaustive error variants under
Breaks when implementing. Amend ADR-0010, ADR-0013 and ADR-0016 then.
Extend authorization-server invariants 23, 31 and 38: only assertions
use assertion keys and replay ids. A static confidential id shaped like
a URL still requires its registered method, not necessarily an assertion.
The public step also breaks host-written grant stores. No change to
sessions or policy.

## Acceptance cases

**First test (implemented for static assertion clients):** issue a token to client A with certificate A.
Accept it with A, including on a new connection. Refuse it with a
different, equally trusted B. Accept B's own token with B. For the confidential assertion client,
renew A with the same key as A′: refuse the old token with A′ and
accept a fresh one issued over A′.

`tests/mtls_binding.rs` covers the first slice through both validator modes,
strict confirmation parsing, registration, code and refresh ordering,
renewal, opt-out and revocation. `tests/peer_tls.rs` exercises a synthetic
full TLS handshake and the host adapter, including refusal of resumed or
stale proof and a passing control. These are offline tests, not a live
deployment. Public-binding, durable migration, PKI and pinned-authentication
rows below remain open; no complete-increment verdict is implied.

Pair each refusal with a passing control. Run the
durable refresh and restart rows together twice, each from a separate
restore of the same export. In the second run omit the leaf instead of
presenting B, for both the fresh mismatch and the replay.

| Invariant | Proposed test |
|---|---|
| §2, D107: proof belongs to the connection | Interleave two connections and streams. A stale extension, a trusted proxy header and a cached chain on resumption supply no proof. |
| §3, D108: enforce every binding | Run the first test with both issuers and both guards. Test missing proof, null, duplicate, extra and malformed confirmation, wrong scope plus wrong leaf (401), scope alone (403), and unbound tokens with the switch off and on. No refused request reaches the protected service. |
| §§2, 4, D109–D112: one method and one charge | Test each error row. Possession alone binds but fails PKI. Check exact SAN and issuer, mixed credentials, replay and limit. Retry the unspent code with proof and a new assertion. Reject `spiffe:` names. Test same-key replacement against pins when enabled. |
| §§3–4, D110: copied public token | Without opt-in, a token obtained over A works over A and B on an ordinary resource. Required mode refuses both. After public opt-in, A works and B gets 401 in either mode. |
| §4, D110: durable public refresh | Rotate over A. Stop traffic, export, then restore into an empty store with the same configuration (ADR-0023 D106). Present the replacement refresh token retained by the client over B: 400 `invalid_grant`, unspent. Retry over A: success. Replay the spent original over B. Compare status, application headers and body with the fresh mismatch and check distinct audit tags. |
| §4, D110: restart after replay | After the reuse refusal, restart on that same persistent store and await `revocations_ready()`. Even A cannot refresh or use the last still-unexpired access token. An unrelated live token still works. |
| §2, D112: registration downgrade | Start with no pending authorizations. Retire an unspent code and a separate refresh grant while both are live. Before expiry, both fail after the id becomes public or eligible for CIMD. A fresh public authorization works. |
| §2, D112: URL-shaped static id | Accept the registered PKI proof and reject missing proof. Neither takes the CIMD path. |
| D112: spent code | With valid client authentication where required, replay before tombstone expiry, first without binding proof (grant survives), then with a different proven leaf (grant revoked). |
| §4, D110: registration changes | Reject an old unbound refresh after public opt-in. After opt-out and again on re-registration as confidential, with current credentials, B fails unspent, A succeeds and the resulting access token still fails over B. |
| §3.1, D112: each grant uses today's leaf | Check the signed claim on all three grants, confidential refresh over A′, replay revoking the family, authenticated revocation without the old leaf and unchanged public rotation. |
| §§2–3, D113: metadata matches enabled methods | Compare disabled, binding-only and PKI configurations. No deferred method or alias. |

Authentication and binding are tier 1 (ADR-0003): they decide who gets a
token and which requests reach the service. Model request sequences
against an independent table of client methods, leaves and token ids.
Run the store contract on each backend, including concurrent rotation
of the same refresh: one rotation at most, reuse revokes the grant.
Record a failing mutant per invariant, including skipping comparison,
comparing only the key, trusting a header and losing a stored binding and spending a code too early.
