# Outbound TLS

Janiform prefers X25519MLKEM768 hybrid key exchange for the TLS connections
it opens. The default preserves classical-only servers and TLS 1.2.
The server selects the group: preference is not evidence that a particular
connection used hybrid exchange. A classical connection has no hybrid
protection, including for traffic recorded for later decryption.

## Require hybrid for HTTP

Set the policies independently for provider traffic and client metadata:

```rust
use janiform::{ClientMetadataDocuments, ProviderConfig, TlsPolicy};

let provider = ProviderConfig::new(
    "https://identity.example.com",
    "example-client",
    "https://app.example.com/callback",
).require_hybrid();

let documents = ClientMetadataDocuments::new()
    .resources(["https://app.example.com/mcp"])
    .scopes(["notes:read"])
    .require_hybrid();

// An explicit compatibility exception for this provider only:
let compatible = provider.with_tls_policy(TlsPolicy::PreferHybrid);
```

Mount the resulting configuration as usual. The provider policy covers
OIDC discovery, signing-key fetches and refetches, and token exchange,
including an external resource server's discovery and key refresh.
The CIMD policy covers metadata-document fetches and revalidations.
Janiform does not fetch SPIFFE bundles: the host supplies them.

**Before upgrading**, check that your OIDC and CIMD endpoints accept
HTTP/1.1. Both TLS policies now offer only `http/1.1` via ALPN. Previously,
if your host or a dependency enabled reqwest's `http2` feature, these
clients could also negotiate `h2`. HTTP/2-only endpoints will no longer work.

`RequireHybrid` permits only TLS 1.3 with X25519MLKEM768, disables session
resumption, and refuses plain HTTP even on loopback. Classical-only or
TLS-1.2-only providers fail, so establish compatibility before enabling
it. A new connection must perform a full handshake. Connection pooling
can still reuse an established connection. Certificates must still pass
native-root and hostname verification. This setting does not bypass
discovery, signature or token checks.

Provider clients retain their proxy behavior, with HTTPS traffic inside
the proxy tunnel; the tunnel's origin TLS uses the same policy. CONNECT
control metadata itself need not be encrypted. CIMD continues to bypass
proxies and enforce its address policy, redirects, byte caps and deadlines.
Neither client follows redirects. There is no host-supplied HTTP client
that can replace these internal configurations.

## PostgreSQL and host-owned connections

The `postgres` feature selects SQLx's AWS-LC native-roots TLS backend,
with hybrid preference. **The HTTP policy does not require hybrid for
PostgreSQL.** SQLx does not expose the per-connection TLS configuration
needed to restrict versions, groups and resumption. Configure the server's
TLS requirements separately; Janiform does not attest to that policy.
Explicit `disable` can still disable database TLS. A TCP URL without
`sslmode` still uses `verify-full`. SQLx also applies an explicitly selected
TLS mode to Unix sockets; do not assume a socket bypasses these rules.

Effective `sslmode=verify-ca` requires a rustls provider that the host
already installed. Without one, store construction and `migrate()` return
`PostgresError::VerifyCaProviderMissing` before connecting. This applies
to URL and environment settings, TCP and Unix sockets, even if another
dependency enables native TLS. SQLx's rustls chain-only verifier otherwise
installs an implicit provider or panics with both provider features.
Janiform checks only whether the host made a choice; it never installs
one. Use `verify-full` to retain hostname verification without a global
provider, or explicitly configure the host's provider before store setup
if chain-only verification is intentional. No mode is silently converted.

Cargo features are additive: SQLx's native TLS backend takes precedence
over rustls; within rustls, ring takes precedence over AWS-LC. Check that
neither override is enabled in the resolved graph with
`cargo tree -e features -i sqlx-core` when using PostgreSQL. A Janiform
dependency alone does not guarantee the final host's database TLS group.

The host owns inbound TLS, including any reverse proxy and the connection
proof used for certificate-bound tokens. Custom store and audit adapters
own their own transport. These settings do not configure those connections.
Certificates and JWT signatures retain their existing algorithms: hybrid
key exchange is not an end-to-end post-quantum claim.

## Build and rollout

AWS-LC compiles native code; provide a supported C toolchain for the target.
See [AWS-LC build requirements](https://aws.github.io/aws-lc-rs/requirements/).
Cross-compilation may need additional target tooling. This is not a FIPS
configuration. The existing ring dependency remains for JWT-SVID verification.

Janiform's HTTP clients neither read nor install a process-wide rustls
provider. The PostgreSQL `verify-ca` guard reads presence only; Janiform
never installs one. Cargo unifies dependency features. Enabling both AWS-LC and ring
can make rustls's automatic provider choice ambiguous. Hosts should use
`ClientConfig::builder_with_provider` or `ServerConfig::builder_with_provider`
for their own TLS, choosing their provider explicitly. The
`prefer-post-quantum` feature can also affect other AWS-LC default configs
in the same build. Test the final application's graph, not only this crate.

No durable data changes. To roll back strict policy, set `PreferHybrid`
independently on each affected configuration and recreate its Janiform
handle. This restores classical compatibility and gives up strict hybrid
enforcement. Returning to an older release removes the hybrid preference.
Do not infer a deployed group's value from Cargo features: observe the
actual TLS connection on the peer when verifying a rollout.

**After a provider or CIMD host gains hybrid support**, a running Janiform
under `PreferHybrid` may still open with the classical group. Each client
remembers, by server name, the group a TLS 1.3 server last chose; after a
classical one it still lists hybrid as supported but sends only a classical
key share. The memory has no time-based expiry, though a full cache can
evict it. If the server selects hybrid from the supported groups, it asks
for the hybrid share, at the cost of one round trip, and the client then
remembers hybrid. If it accepts the classical share instead, new connections
stay classical for as long as the client remembers that group. Restarting
Janiform clears the memory, so its clients offer a hybrid share again; it
does not change which group the server prefers. After such an upgrade,
restart Janiform if connections stay classical, and check the group at the
peer either way. `RequireHybrid` is not affected: it has no classical group
to remember.
