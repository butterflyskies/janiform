# Janiform's documentation

New here? Start with the [README](../README.md).

- [How a request is decided](how-a-request-is-decided.md): what happens on
  each click, what to mount, and the check in code.
- [Set up a sign-in service on your own computer](sign-in-on-your-computer.md):
  Dex, with two people already in it, for building and testing.
- [Choosing your settings](choosing-settings.md): what to decide in your
  code before other people use your app, and why you'd go either way.
- [Settings and defaults](settings.md): tables of the stores, algorithms,
  outbound TLS, policy, audit and certificate-binding settings.
- [Warnings and errors in the log](log-messages.md): for whoever runs the
  app: what each line means, whether to act, and where to look next.
- [What is built](status.md): each part, built or planned.
- [`docs/design.md`](design.md): what janiform is for, how the work
  divides between janiform and its host, and where it is headed.
- [Sharing with an audience](sharing-with-an-audience.md): a Cedar
  check for both the sender's right to share and every recipient's right
  to read the same report.
- [`docs/authorization-server.md`](authorization-server.md): the
  design for janiform issuing its own access tokens (#25), with its
  increment plan.
- [`docs/runbooks/`](runbooks/): one runbook per deployment shape,
  starting with
  [several instances on a shared store](runbooks/multi-instance.md).
- [`docs/spec-matrix/`](spec-matrix/): the normative sentences of
  five specs janiform rests on, one row each. Three of the five are
  covered only in part so far, and other specs have no table yet.
  [`docs/spec-validation.md`](spec-validation.md) is the proposal for
  checking decisions against them.
- [`docs/adr/`](adr/): the design decisions, each with its status:
  accepted, or proposed with what of it is built so far.
  Where the design page and an ADR disagree, the ADR is right.
  - [0001](adr/0001-non-rejecting-principal-layer.md): the principal
    layer never rejects and is not an audit point.
  - [0002](adr/0002-pkce-s256-only.md): PKCE uses S256 only.
  - [0003](adr/0003-invariant-led-testing.md): property and
    model-based tests over stated invariants, led by risk.
  - [0004](adr/0004-host-supplied-clock.md): session expiry is judged
    against a host-supplied clock.
  - [0005](adr/0005-oidc-routes-and-login-state.md): OIDC routes,
    login state and cookies.
  - [0006](adr/0006-required-audit-delivery.md): required audit
    delivery at login, callback and logout.
  - [0007](adr/0007-check-and-cedar.md): policy checks with Cedar,
    denying by default and on error.
  - [0008](adr/0008-jwks-refresh-on-unknown-kid.md): refetch the
    signing keys for an unknown key id.
  - [0009](adr/0009-require-principal-for-a-subtree.md): a layer
    that requires a principal for a whole subtree.
  - [0010](adr/0010-bearer-resource-server-mode.md): bearer access
    tokens for a resource server.
  - [0011](adr/0011-resource-metadata-and-bearer-challenge.md):
    protected resource metadata and the bearer challenge.
  - [0012](adr/0012-host-supplied-authorization-server-stores.md):
    authorization-server state lives behind host-supplied stores.
  - [0013](adr/0013-access-token-format-and-audience.md): issued
    access tokens are RFC 9068 JWTs for exactly one resource.
  - [0014](adr/0014-signing-key-rotation.md): signing keys rotated
    through the key store with overlap. ADR-0027 replaces its choice of
    Ed25519 only.
  - [0015](adr/0015-host-declared-scopes.md): the host declares its
    scopes; janiform ships none.
  - [0016](adr/0016-client-registration-order.md): pre-registered
    clients first, then Client ID Metadata Documents.
  - [0017](adr/0017-principal-of-an-issued-token.md): an issued
    token names the same principal its session would.
  - [0018](adr/0018-key-set-owner-tasks.md): an owner task refreshes
    each key set.
  - [0019](adr/0019-embedded-sqlite-store.md): an embedded SQLite
    store, for one instance.
  - [0020](adr/0020-management-surface.md): every administrative act
    goes through the handle, names its actor, and is audited.
  - [0021](adr/0021-what-a-shipped-store-keeps.md): what a shipped
    store keeps, and what it loses on purpose.
  - [0022](adr/0022-policy-store-write-side.md): the policy
    store's write side: a replaced set is read at the next check, an
    unreadable store decides nothing, and probes gate the replacements
    made where they are held.
  - [0023](adr/0023-backup-export.md): backup export and import
    over the store traits, the same on every backend, with private keys
    and sessions left out unless asked.
  - [0024](adr/0024-pending-state-in-the-store.md): pending logins
    and pending authorizations in one pending store, with a cap counted
    across the deployment, a lifetime the store enforces, and no start
    on a failed write.
  - [0025](adr/0025-spiffe-workload-identity.md): a registered
    workload authenticates with a SPIFFE JWT-SVID, for client credentials
    only.
  - [0026](adr/0026-certificate-bound-tokens.md): mutual TLS and
    certificate-bound access tokens. Its first slice, binding for static
    clients that use `private_key_jwt`, is built.
  - [0027](adr/0027-signature-algorithms.md): more than one
    signature algorithm for janiform's own tokens, with ML-DSA-65 as the
    default for the first key of an empty store, and RS256 for servers that
    can check nothing else.
  - [0028](adr/0028-outbound-hybrid-tls.md): hybrid key exchange
    for the TLS connections janiform opens, preferred by default, with a
    strict mode for HTTPS.
  - [0029](adr/0029-service-acting-for-a-user.md): a service acts
    for a user by token exchange, with the user as `sub` and the service
    as `act`. Proposed, not built.
  - [0030](adr/0030-workspaces.md): workspaces, members and
    invitations, kept by janiform for a host that wants them, with access by
    name or by attribute. Proposed, not built.
  - [0031](adr/0031-sign-in-settings.md): an app's sign-in settings
    are checked together before it starts, and a setting that would be
    ignored is an error.
- [`docs/operator-stories.md`](operator-stories.md): operator tasks,
  failure and recovery outcomes, and the decisions still needed before
  those outcomes can be promised.
- [`CHANGELOG.md`](../CHANGELOG.md): what changed, release by release.
