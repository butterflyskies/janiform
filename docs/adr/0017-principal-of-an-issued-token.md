# ADR-0017: A token janiform issues names the same principal its session would

## Status
Proposed (#25). The whole of this ADR is D1, **Decided (D1)** by the
maintainer in the #30 design thread as proposed. Increment 1 built it
for janiform's own tokens: a user's token carries `jf_idp`, a client's
none (`src/issuer.rs`), and the own validator maps the principal by it
after every other check, refusing an unconfigured value with `upstream`
(`src/bearer.rs`); external mode never reads the claim. It amends
AGENTS.md invariant 3, now updated, and ADR-0010's "issuer is the
configured issuer". What a caller carries beside its principal is in the
Amendment, below.

## Context
`Principal { subject, issuer, session }` (`src/principal.rs`) names a
caller. A cookie session's principal is the upstream ID token's `sub` and
`ProviderConfig::issuer_url` (`src/oidc.rs`, `callback`). A bearer
principal today is the access token's `sub` and the same configured
issuer (`src/bearer.rs`, `Bearer::principal`). `IssuerId` is documented as
"The identity provider that asserted the subject". Cedar's principal
entity id is built from both (ADR-0007), and host facts such as a
resource's owner name a principal through `Facts::entity_of`.

When janiform issues the token, its `iss` is janiform's own authorization
server, not the upstream provider. If the bearer principal took that
issuer, one person would be two principals: the one who created a note
through the web UI (cookie, upstream issuer) would not be its owner
through the MCP endpoint (bearer, janiform's issuer), and every host
policy keyed on ownership would deny.

Service accounts have no upstream identity. Their token's `sub` is their
`client_id` (ADR-0010), and the authorization server is what vouches for
them.

## Decision
- **A user's token** carries `sub` equal to the upstream subject,
  verbatim, and a private claim (provisionally `jf_idp`) whose value is
  the upstream issuer the subject came from. Janiform's validator, for a
  token it issued, requires that claim to equal a configured upstream
  issuer exactly (today, the one `ProviderConfig::issuer_url`), and the
  principal is `{ subject: sub, issuer: that configured issuer, session:
  None }`: the same principal as the user's session, apart from
  `session`.
- **A client's token** carries `sub` equal to its `client_id` and no
  `jf_idp` claim. The principal is `{ subject: client_id, issuer: the
  authorization server's issuer }`.
- **No `client:` prefix** on a service account's `sub`. Janiform is
  compiled into the app, and its tokens are read only by the janiform in
  that same app, which tells a user from a client by `jf_idp` and gives
  each its own issuer. A prefix would protect only readers janiform does
  not design for.
- **The validator holds two issuer fields.** The expected `iss`, which a
  token must carry: for a token janiform issued itself, janiform's own
  issuer. And the principal's issuer: for a user's token, the configured
  upstream chosen by `jf_idp`; for a client's token, the authorization
  server's issuer. Neither is a value copied from the token.
- **In external authorization server mode `jf_idp` is ignored
  outright.** When the resource server validates tokens another
  authorization server issued, the principal's issuer is the configured
  issuer, as ADR-0010 has it, whatever `jf_idp` the token carries.
  Otherwise an outside issuer could name any configured upstream in the
  claim and claim that upstream's users. The identity mapping runs only
  after the token has passed RFC 9068 validation against the trusted
  configuration (design, Access tokens).
- **The issuer is always a configured value.** The claim chooses among
  issuers the host configured; it is never copied into the principal. A
  token whose claim names no configured upstream is refused (a new
  refusal tag, `upstream`).
- **Janiform holds the invariant on both sides:** every user token it
  signs carries the claim, every client token does not, and a client
  token's `sub` equals its `client_id`. Increment 1 tests both (see
  Consequences).

## Alternatives considered
- **The authorization server as every principal's issuer.** No claim and
  no change to invariant 3's wording, but users would have one principal
  in cookie mode and another in bearer mode, which breaks ownership facts
  and policies across the two.
- **An opaque janiform subject** (a pairwise id mapped to the upstream
  identity in the store). It hides upstream subjects from resource
  servers, but every validation would need the mapping, and the cookie
  principal would still differ.
- **Telling users from clients by `sub == client_id`.** An upstream
  subject can equal a client id, and then a user could be read as a
  service, or the reverse.
- **A `client:` prefix on a service account's `sub`.** It keeps the two
  kinds apart for a reader that sees only `sub`. No such reader exists:
  janiform's tokens are read by the janiform in the same app, which has
  `jf_idp`.
- **Encoding the upstream issuer into `sub`** (for example length-prefixed
  as in ADR-0007). Third-party resource servers would see an unfamiliar
  `sub`, and janiform would have to parse its own claims to undo it.

## Consequences
- Handlers, `check()` and host facts see one principal per person across
  the cookie UI and the MCP endpoint.
- AGENTS.md invariant 3 changes from "the configured
  `ProviderConfig::issuer_url`, verbatim, not a value read from the
  token" to "a configured issuer, chosen by a claim janiform signed
  itself, never a value copied from the token".
- The mapping lives in janiform's validator for its own tokens.
- Third-party resource servers are not a reader janiform designs for
  (D1). One that reads janiform's tokens anyway sees `sub` unique only
  together with `jf_idp`. With one upstream and service-account ids chosen not to
  collide with upstream subjects (ADR-0016), `sub` alone is unambiguous.
- A later SAML upstream maps in the same way: its configured issuer
  becomes another value the claim may name.
- Increment 1 tests:
  - D1's invariants as proptests, each with a mutant: every user token
    carries `jf_idp`, no client token does, `jf_idp` only ever names a
    configured issuer, and one naming an unconfigured issuer is refused.
  - The identity round trip: issuing and validating a user token
    reproduces exactly the cookie session's principal, its upstream
    issuer included. Cases: equal `sub` strings from two upstream
    issuers, and a user `sub` equal to a `client_id`; the identities
    stay distinct, or the configuration is refused.
  - A mutant that honours `jf_idp` in external authorization server
    mode.
  - Increment 1's PR gets all four review lenses.

## Amendment: the caller carries the client its token was issued to
**Built.** A user's token gives the same subject and issuer as the user's
session, which is this ADR's point. So a policy could not tell a person from an app
acting for that person: the validator checked that `client_id` was there
and then dropped it.

- **`VerifiedPrincipal::client()` answers `Option<&TokenClient>`.** `None`
  is a session's caller, which has no token. A `TokenClient` has an
  `issuer()` and an `id()`, both read-only, and no public constructor, for
  the reason `VerifiedPrincipal` has none.
- **The issuer is the token's, not the principal's.** It is the expected
  `iss`, the first of the validator's two issuer fields. For a user's token
  that janiform issued, the principal's issuer is the upstream. People of
  two upstreams who use one app share one client, and a policy names it
  once.
- **The pair is the name.** Two trusted issuers can each have a client
  called `slack-agent`. A policy that compares the bare id lets both in.
- **A client acting for itself names itself** in a token janiform issues:
  its id is also the subject, and the token's issuer also the principal's.
  Another issuer may choose a different subject (RFC 9068 section 2.2).
- **What the id proves.** Who the token was issued to, not who presents it
  now: whoever holds an ordinary bearer token can use it (RFC 6750 section
  1.2). A public client identifies itself by its `client_id` and does not
  authenticate (ADR-0016; RFC 6749 section 2.2), so anyone can present
  that id: it is a claim, not proof. A confidential client authenticated
  at the token endpoint when the token was issued. In external mode the id
  is what the configured issuer vouches for. The type does not say which:
  the host knows its clients and its issuer.
- **It is not on the principal.** It belongs to the request, as the scopes
  do (ADR-0015's amendment), so `into_principal` drops it, and it is no
  attribute of `Janiform::Principal`.
- **The host passes it to a check, as context facts**, the issuer and the
  id. Janiform does not add them itself, since a request whose context
  holds a field the host's schema does not declare fails validation.
- **A forgotten fact.** With both fields required in the schema, a check
  without them fails as `InvalidRequest` before any policy runs. A session
  then passes an empty id, which no token has. With optional fields, a
  check that forgot them looks like a session's, and the app gets what the
  person gets. The method's documentation says to require them.
- **Session-only actions** take a `forbid … unless` the id is empty, not a
  condition on a permit, which any broader permit bypasses. An empty id
  says a session made the request, not that a person is present.

Which tokens are accepted, every refusal and the order of the checks are
unchanged.

**Alternatives.** The bare client id: it confuses two issuers' clients. The
principal's issuer beside the id: it splits one app into one client per
upstream, and names a pair that no issuer vouched for. A name such as
`VerifiedClient`: a public client's id is not verified, only read from a
verified token.

Token exchange and the `act` claim (RFC 8693), for one API that calls
another for a user, are not part of this.

Tests: `src/issuer/verified_clients.rs` has janiform's own tokens,
`tests/verified_clients.rs` sessions and another issuer's tokens, and
`tests/verified_client_policy.rs` a policy that tells a person from an
agent acting for them, through the code flow.
