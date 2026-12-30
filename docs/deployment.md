# Running Janiform for real

- **Use an existing issuer or issue tokens yourself.** The optional
  [authorization server](authorization-server.md) supports service
  accounts using `private_key_jwt` or a [SPIFFE JWT-SVID](adr/0025-spiffe-workload-identity.md),
  authorization codes with PKCE and
  user consent, refresh token rotation and revocation.
- **Know which algorithms it relies on.** Janiform signs its own access
  tokens with ML-DSA-65, a post-quantum signature, on a new key store. Such
  a token puts at least about 4.8 KB in the `Authorization` header of every
  request, more with its scopes, which every proxy on the path must accept,
  and every server that checks it must support ML-DSA. Where one can't,
  select Ed25519 with `AuthorizationServerConfig::with_signing_algorithm`.
  An Ed25519-only store goes on with Ed25519 until the host selects ML-DSA
  ([ADR-0027](adr/0027-signature-algorithms.md)). By default a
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
  [outbound TLS](runbooks/outbound-tls.md) for setup and build implications.
- **Choose where state lives.** Use memory for tests,
  [SQLite for one instance](runbooks/one-instance.md) (default
  feature), or [Postgres for several](runbooks/multi-instance.md)
  (`postgres` feature). Sharing the pending store lets a different
  instance finish a login. You can also implement the store traits.
- **Check policy changes before they take effect.** Janiform validates
  policies against your schema. Add [probes](adr/0022-policy-store-write-side.md)
  to a store handle to test proposed replacements. If a probe fails,
  that handle leaves the current policies in place. Policy evaluation errors deny access.
- **Choose how to audit.** Route `janiform::audit` events through your
  `tracing` subscriber, or also require delivery to your own
  [`AuditSink`](adr/0006-required-audit-delivery.md). The sink
  sets its own timeouts.

## Certificate-bound access tokens

For static assertion clients, `Client::with_certificate_binding()` keeps
`private_key_jwt` authentication and also requires proof of the TLS client
certificate at issuance. A copied token works only with the exact same leaf,
not another trusted certificate or a same-key renewal. A confidential refresh
may obtain a fresh token bound to the newly presented leaf.

The terminating host supplies `PeerLeaf::from_possession` only after a
completed full handshake and calls `PeerLeaf::install` on every request before
Janiform's routes and layers. See the host example in
[`src/peer.rs`](../src/peer.rs). Neither a header nor a resumed session supplies
proof. Upgrade every resource validator and issuer before opting a client in.

Both resource modes enforce every token's `cnf` independently of the client's
current registration. `ProtectedResource::require_certificate_binding()` also
refuses ordinary unbound tokens. Without that switch, ordinary tokens keep
working. Public-client binding, certificate client authentication and SPIFFE
X.509 identity mapping are not included. The [ADR and rollout
notes](adr/0026-certificate-bound-tokens.md#first-implementation-slice)
describe the boundaries, revocation and rollback.
