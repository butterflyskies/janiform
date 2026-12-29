# Validating design decisions against the specs they rest on

**Status:** Proposed (janiform#60). The matrix has begun, in
[`spec-matrix/`](spec-matrix/README.md). The four
decisions at the end are the maintainer's.

## Why

A decision can rest on a clause that nobody re-read when the decision was
made. D52 was first proposed as a startup refusal that assumed
`claims_supported` lists every claim an issuer can supply; OIDC Discovery §3
says the list might not be exhaustive, and the decision changed once the
clause was read. That reading happened by chance, during review. Nothing in
the process made it happen, and nothing kept a record of which clauses each
decision depends on, so the full picture lived only in whoever was reading at
the time.

The aim: every decision names the clauses it rests on. Each clause is quoted
from a source someone opened, and checked by someone else. A changed decision
shows what else needs a second look.

## What the maintainer sees

- On every decision put to her, a line naming the clauses it rests on, each
  with its quote, or "rests on no clause" and why.
- One page per source (a spec, a cheat sheet, a control standard): every
  normative line in it, and for each one, whether janiform meets it, where
  and how that is tested, or why it does not apply.
- When a decision is revised, the list of other decisions that rest on it,
  marked for recheck.

## The matrix

One row per normative requirement, kept in the repo as data under
`docs/spec-matrix/`, one file per source. Fields:

| Field | Holds |
|---|---|
| `id` | Stable row id, e.g. `RFC8252-7.3-ports` |
| `source` | The document, its URL, and the SHA-256 of the copy that was read |
| `clause` | Section number |
| `text` | The sentence, quoted exactly from that copy |
| `requirement` | One line saying what must hold, in the matrix's own words |
| `level` | The level the source gives the requirement this row states: MUST, SHOULD, MAY, RECOMMENDED, or the source's own word |
| `applies` | yes, or no with the reason (e.g. "janiform is not an OpenID Provider", D25) |
| `decisions` | The decision rows that rest on it (D16, D52, ...) |
| `code` | Where it is met (path and function) |
| `test` | The test that would fail if it stopped being met |
| `status` | met / not met / partly / open |
| `read_by`, `checked_by` | Who extracted the row, and who checked the quote and the verdict against the source |

Two rows, quoted from the copies opened while writing this page:

| id | source (SHA-256 of the copy) | clause | text | requirement | level | decisions |
|---|---|---|---|---|---|---|
| `RFC8252-7.3-ports` | `https://www.rfc-editor.org/rfc/rfc8252.txt` (`4233c0650ec7e7918c20e0fde2dc565f85e2aa2d4c18123e3cd834295c2f68d0`) | §7.3 | "The authorization server MUST allow any port to be specified at the time of the request for loopback IP redirect URIs, to accommodate clients that obtain an available ephemeral port from the operating system at the time of the request." | A loopback IP redirect URI matches whatever port the request names | MUST | D16 |
| `OIDCDisc-3-claims` | `https://openid.net/specs/openid-connect-discovery-1_0.html` (`0401a07b35de50e914e195aa2c3c64cc4f6542464381c885d24a2623fbf75ec2`) | §3, `claims_supported` | "JSON array containing a list of the Claim Names of the Claims that the OpenID Provider MAY be able to supply values for. Note that for privacy or other reasons, this might not be an exhaustive list." | A consumer of an issuer's metadata may not treat `claims_supported` as complete | MAY (what the list holds; publishing it is RECOMMENDED) | D52 |

The decision log in `authorization-server.md` gains a **Rests on** column
naming row ids. A decision that may change what another decision assumed
also names it, as a decision-dependency link (D52 on D18a, for example).
Those links are what turn a revision into a recheck list.

## Sources

Three families, from the maintainer's asks:

1. **Protocol specs:** RFC 6749, 6750, 7523, 7636, 8252, 8414, 8707, 9068,
   9470, 9728; OIDC Core and Discovery; the MCP authorization spec (its dated
   revision).
2. **Audit and compliance controls:** weighed for intent, not only letter.
   Every decision touching audit (D27, D53, ADR-0006, a host's audit
   storage) gets rows here. Which standards is decision 2 below.
3. **OWASP guidance:** the cheat sheets the design touches. First rows: D55
   against IDOR Prevention, Logging, and Error Handling.

## How the rows get made and kept

```mermaid
flowchart LR
  S[Source, opened and hashed] --> E[Extract: one agent per source]
  E --> C[Check: a different seat re-reads the source]
  C --> M[(Matrix in the repo)]
  M --> I[Integration pass: works only from the matrix]
  I --> F[Findings: gaps, conflicts, unmet MUSTs]
  D[New or revised decision] --> M
  M --> R[Recheck list: decisions that rest on it]
```

1. **Extract.** One agent per source, working from a copy it fetched and
   hashed, writes every normative sentence as a row. A row's text is copied,
   never paraphrased. Fan-out keeps each pass short enough to survive a short
   window.
2. **Check.** A seat that did not extract the row opens the same copy and
   confirms the quote, the level and the `applies` verdict. Two agents on one
   model agreeing is weak evidence, so the checker runs on a different seat
   where one is free, and the maintainer settles disputes.
3. **Integrate.** A last pass reads only the matrix and the decision log, not
   the specs, and reports unmet MUSTs, decisions with no rows, and rows that
   two decisions read differently. Every pass works from one shared,
   versioned model; only the integration pass sees it whole.
4. **New decisions.** Before a decision goes to the maintainer, its rows
   exist and are checked, and the decision names them. Before a decision is
   revised, its recheck list is posted with it.
5. **Spec updates.** A row records which copy it was read from. When a
   source publishes a new revision (the MCP spec is dated), its rows are
   re-extracted and the differences checked.

## Decisions for the maintainer

1. **Where the matrix lives.** A: files in this repo (reviewable in PRs,
   versioned with the code). B: facts in a knowledge base (
   `implementsClause`, `dependsOnDecision`), queryable for the recheck list.
   C: repo files as the source, exported to the knowledge base. Recommendation: C.
2. **Which compliance standards.** For example: NIST SP 800-53's AU (audit)
   family, SOC 2's CC7 criteria, ISO/IEC 27001:2022 Annex A 8.15 (logging).
   No recommendation: this depends on who will deploy janiform.
3. **First pass scope.** A: every Decided row of the log, against the
   protocol specs. B: new decisions only, from now on.
   Recommendation: A for the protocol specs, then B as the standing rule.
4. **A CI check.** A small test that fails when a Decided row names no row id
   (and gives no reason), or names one that does not exist. It checks that
   the links are there, not that they are right. Recommendation: yes.
