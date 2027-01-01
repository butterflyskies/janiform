# What is built

Early: this source is version `0.2.0`, what is published is on
[crates.io](https://crates.io/crates/janiform), and the API may still change
before `1.0.0`. Each part
below is either built, meaning it is on `main` with its tests, or
planned, meaning it is designed or tracked and does not exist on `main`.

| Part | Status | Where |
|---|---|---|
| OpenID Connect sign-in, callback and logout routes | built | ADR-0005 |
| Sessions: the principal layer, the extractor, `require_principal()` | built | ADR-0001, ADR-0009 |
| Bearer access tokens for a resource server, with protected resource metadata | built | ADR-0010, ADR-0011 |
| More than one required scope for a resource | planned | ADR-0015 |
| The scopes a caller's token grants, for a policy to decide on (`VerifiedPrincipal::scopes`) | built | ADR-0015 |
| The client a caller's token was issued to, for a policy to tell a person from an app acting for them (`VerifiedPrincipal::client`) | built | ADR-0017 |
| Cedar policy checks, with probes on a policy replacement | built | ADR-0007 |
| Audit: diagnostic and required delivery | built | ADR-0006 |
| Audit: retrying and buffering in the sink | planned | [design.md](design.md), open questions |
| Authorization server, increments 1 to 5: signing keys, client credentials, authorization code with consent, Client ID Metadata Documents, refresh and revocation | built | #25, [authorization-server.md](authorization-server.md) |
| Authorization server, increment 6: the backend-neutral store contract | built | #73 |
| Postgres grant and signing-key stores, behind `postgres` | built | #88 |
| Embedded SQLite grant and signing-key stores, behind `sqlite`, on by default | built | #72, ADR-0019 |
| Durable (SQLite and Postgres) stores for sessions and policies: sessions keyed by the cookie's digest, and the policy store's write side | built | #108, ADR-0021, ADR-0022 |
| A lookup of a person's sessions by issuer and subject, answering digests a host revokes one by one (card P2) | built | #122, ADR-0021 D90 |
| An audited act on the handle that ends every session of a person (`end_sessions`), separate from `revoke_subject` | built | #126, ADR-0020, ADR-0021 D90 |
| Pending logins and pending authorizations in the stores: one pending store every instance shares, so no route needs sticky routing | built | #147, ADR-0021 D93, ADR-0024 |
| Backup: export and import over the store traits (`export`, `import` on the handle), which also moves an instance between backends | built | #109, #128, ADR-0023 |
| An owner task that refreshes each key set | planned | #50, ADR-0018 |
| A registered workload authenticating with a SPIFFE JWT-SVID, for client credentials only | built | #96, ADR-0025 |
| Authorization server, increment 7: certificate-bound tokens | first static-assertion binding slice; certificate authentication and durable public binding deferred | [ADR-0026](adr/0026-certificate-bound-tokens.md) |
| Signing janiform's own tokens with ML-DSA-65, by default for a new key store, or ML-DSA-87 | built | #256, #266, ADR-0027 |
| Accepting another issuer's ML-DSA-65 and ML-DSA-87 access tokens at a resource server | built | #257, ADR-0027 |
| Signing and accepting janiform's own tokens with RS256, which RFC 9068 section 2.1 requires support for | built | #258, ADR-0027 |
| Hybrid post-quantum key exchange for janiform's outbound HTTPS, preferred by default and required where the host selects it | built | #255, ADR-0028, [outbound TLS](runbooks/outbound-tls.md) |
| A management API and admin router | planned | #90, ADR-0020 |
| Every administrative act on the handle names its actor (`Actor`), asserted by the host | built | #143, ADR-0020 D86 |

All five stores (sessions, policies, grants, signing keys, and pending
logins and authorizations) sit behind traits, and janiform ships each in
memory, in an embedded SQLite file behind `sqlite`, and on Postgres
behind `postgres` (ADR-0021 D90, ADR-0024).

**Platforms:** janiform is built and tested on Linux. Native Windows is
not supported yet (#238): the `sqlite` feature, on by default, uses Unix
file permissions. On Windows, use WSL; it has not been tested there.

The repository is public at
[github.com/butterflyskies/janiform](https://github.com/butterflyskies/janiform).
