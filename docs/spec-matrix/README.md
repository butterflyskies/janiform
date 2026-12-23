# The spec matrix

One file per source that janiform's decisions rest on, with one row for
every normative sentence in it: each sentence that carries a BCP 14 key
word (MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, RECOMMENDED,
NOT RECOMMENDED, MAY, OPTIONAL). A sentence that does not apply to
janiform gets a row too, saying why. The process and the fields are in
[spec-validation.md](../spec-validation.md) (janiform#60); this page
describes the files.

| File | Source |
|---|---|
| [`rfc8414.toml`](rfc8414.toml) | RFC 8414, OAuth 2.0 Authorization Server Metadata |
| [`oidc-discovery.toml`](oidc-discovery.toml) | OpenID Connect Discovery 1.0 |
| [`rfc6749.toml`](rfc6749.toml) | RFC 6749, The OAuth 2.0 Authorization Framework (sections 2.3 to 2.3.2, 3.2, 4.1.3, 5.1, 5.2 and 6 so far) |
| [`rfc7617.toml`](rfc7617.toml) | RFC 7617, The 'Basic' HTTP Authentication Scheme (section 2 so far) |
| [`rfc9110.toml`](rfc9110.toml) | RFC 9110, HTTP Semantics (section 11.6.1 so far) |

## Shape

```toml
[source]
title = "RFC 8414: OAuth 2.0 Authorization Server Metadata"
url = "https://www.rfc-editor.org/rfc/rfc8414.txt"
sha256 = "16c816e4…"   # of the copy the rows were read from
fetched = 2026-11-15

[[row]]
id = "RFC8414-3.2-zero-elements"   # source, clause, a short name
clause = "§3.2"
text = "Claims with zero elements MUST be omitted from the response."
requirement = "An empty array is left out of the metadata, not sent as []"
level = "MUST"
applies = "yes"            # or "no: <reason>"
decisions = []             # decision ids that rest on the row: "D19", "ADR-0002"
code = ["src/issuer.rs::AuthorizationServer::metadata"]
test = []                  # "path::test_function"
status = "not met"         # met, not met, partly, open; "" when applies is no
read_by = "…"              # who extracted the row
checked_by = ""            # who checked the quote and verdict against the source
```

- `text` is copied from the fetched copy. The only change allowed is
  whitespace: runs of spaces and line breaks become one space, which
  undoes an RFC's line wrapping. For an HTML source, the text is what the
  page shows: tags are dropped, and so is the hidden tooltip that follows
  each reference label (the page's CSS hides it), so a quote reads
  `[OpenID.Core]`, not the full reference.
- Where a metadata parameter's level word stands as a sentence of its own
  (`OPTIONAL.`), its row quotes it together with the sentence after it,
  so the row says what is optional.
- `code` names `path::function` (or `path::Type::method`), and `test`
  `path::test_function` (a bare name can be ambiguous: two test files
  each hold an `a_token_from_another_issuer_is_refused`), only where the
  extractor opened them. Empty means not
  found or not looked for, not "none exists".
- `decisions` and the **Rests on** column of the decision log in
  [authorization-server.md](../authorization-server.md#decisions-for-review)
  name the same links from either end, for a `D` id. An `ADR-` id has
  one end only: the decision log has no ADR rows, so no **Rests on** cell
  names it back.

## The source copies are not committed

Whether copies of the specifications may be kept in this repo is an open
licence question. Each file records the URL and the SHA-256 of the copy
its rows were read from instead. A checker fetches the URL, compares the
hash, and reads the same text; if the hash differs, the source has
changed and its rows are re-extracted (spec-validation.md, step 5).
