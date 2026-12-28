<!-- design-meta: status=proposed; last-updated=2026-12-28; phase=architecture -->
# ADR-0028: Local TLS providers and selectable hybrid exchange for outbound HTTP

## Status

Proposed implementation for #255, part 1 of #239. This does not settle
the signing-algorithm decisions in ADR-0014 or ADR-0027.

## Context

Janiform opens HTTP connections for OIDC discovery, token exchange and
JWKS fetches, including external resource-server discovery and refreshes,
and separately for CIMD documents. SQLx opens optional PostgreSQL
connections. The host owns incoming TLS and custom adapter transports.
The library must not install a process-wide TLS provider to configure
its own clients.

## Decision

Each internal HTTP builder receives an explicit rustls AWS-LC client
configuration. `TlsPolicy::PreferHybrid` is the default: offer
X25519MLKEM768 first, retain classical groups and TLS 1.2, and let the
server select the group. This is compatibility, not proof of hybrid use.
Classical fallback provides no hybrid protection for recorded traffic.

`ProviderConfig::with_tls_policy` selects policy for all provider traffic.
`ClientMetadataDocuments::with_tls_policy` selects it independently for
CIMD. Both expose `require_hybrid()` as a convenience for
`TlsPolicy::RequireHybrid`: TLS 1.3, X25519MLKEM768 only, no resumption,
and no plain HTTP, including loopback. No fallback client is tried after
failure. Strict mode can refuse previously usable providers and CIMD hosts.

Native trust and hostname verification remain enabled. Native-root load
behavior matches reqwest: keep valid roots despite partial load or parse
failures; refuse an entirely invalid loaded set. An empty set with load
errors retains reqwest's empty-root behavior, failing certificate verification
on connection. Redirect policy, proxy behavior, timeouts and hardened CIMD
address/size/concurrency bounds are unchanged. Strict origin TLS also
applies inside a provider proxy tunnel.

The PostgreSQL feature selects SQLx's AWS-LC native-roots backend.
SQLx does not expose a client configuration seam for strict versions,
groups or resumption. The HTTP knob therefore does not cover PostgreSQL.
TCP URLs without an explicit `sslmode` retain the default `verify-full`.
Unix sockets inherit `PGSSLMODE`, or `prefer` when it is absent. Effective `verify-ca`
requires the host to have installed a rustls provider before connecting;
otherwise return `PostgresError::VerifyCaProviderMissing` before network
I/O, for TCP and Unix sockets alike. SQLx's chain-only verifier uses an
ambient-provider builder, which otherwise installs a provider or panics
when both providers are compiled. The presence check reads but never
installs the host's choice. It applies conservatively even if the final
host enables native TLS. No mode is silently replaced. Hosts can select
`verify-full`, whose verifier uses the explicit provider, or explicitly
install their chosen provider for intentional chain-only verification.

Cargo feature unification can override AWS-LC: SQLx native TLS takes
precedence over rustls, and rustls ring takes precedence over AWS-LC.

HTTP clients neither read nor install a process-wide provider; the
PostgreSQL `verify-ca` guard reads presence only. Cargo features are still
shared with the host: adding AWS-LC alongside ring can make automatic
provider selection ambiguous, and `prefer-post-quantum` changes AWS-LC
defaults elsewhere in the graph. Hosts explicitly choose providers for
their own TLS. Certificates, access-token signatures, client assertions,
SPIFFE bundles, persisted keys and stores are unchanged.

The [operator guide](../runbooks/outbound-tls.md) contains a host example,
tradeoffs and rollback. There is no public arbitrary TLS-config injection
or certificate-verification escape hatch.

### Acceptance cases

An independent TLS server observes negotiated version, group and handshake
kind; inspecting a client's offered configuration is insufficient.

| Connection / policy | Peer | Required result |
|---|---|---|
| Provider and CIMD, default | Hybrid-preferring | TLS 1.3 X25519MLKEM768 |
| Provider and CIMD, default | Classical-only, including TLS 1.2 | Connects |
| Provider and CIMD, strict | Hybrid | TLS 1.3 X25519MLKEM768, full handshake |
| Provider and CIMD, strict | Classical-only, TLS 1.2 or plain HTTP | Refused |
| Provider and CIMD, either | Untrusted certificate or wrong hostname | Refused |
| Provider and CIMD, strict | Peer offers resumption on new connections | Full handshake each time |
| PostgreSQL, default | Hybrid-preferring / classical-only | Actual migrated-store connection selects hybrid / classical |

Existing tier-1 identity, token verification, replay, audit and store
invariants are unchanged. Network examples directly test negotiation and
refusal; provider substitution mutants show that the group oracle can
reject the old path. Trust-loader cases cover empty, partial and invalid
native sets. Tests are permanent, offline loopback fixtures, not deployment
or live-account evidence.

## Alternatives considered

- A global provider installation is simpler but changes the host process's
  runtime policy. Explicit per-client configuration contains the choice.
- Hybrid-required by default removes classical compatibility. The default
  retains compatibility, with an explicit strict policy for operators who
  accept the availability cost.
- Keeping classical-only transport avoids native dependency growth but
  leaves hybrid-capable connections unused. AWS-LC earns that build cost
  through the wire-level acceptance cases.
- Strict PostgreSQL through a replacement driver or proxy expands the
  driver or trust boundary. It is deferred rather than represented by
  an option the current connector cannot honor.

## Consequences

AWS-LC adds native build requirements and artifact cost; measure the local
build and run the feature matrix. No FIPS or untested target claim is made.
No persistent state migrates. HTTP strict policy can be reverted per
configuration by recreating handles with `PreferHybrid`, restoring
compatibility and removing strict enforcement. Native-root behavior is
maintained alongside reqwest. Stronger token signatures remain separate
work; this increment is not a complete post-quantum posture.
