# ADR-0007: Policy checks with Cedar, denying by default and on error, audited at check

## Status
Accepted. Amended: "Required delivery withholds an unacknowledged Allow"
replaces the first entry, which reported the failed write and left
enforcement to the host.

Note (janiform#243): `check` takes its caller as a `&VerifiedPrincipal`,
which holds the `Principal` and which only janiform's authentication
makes: a handler receives it from the extractor. A `Principal` the host
builds still names a principal, through `Facts::entity_of`, and cannot be
a check's caller. Where this ADR speaks of the verified issuer and
subject, they are the `VerifiedPrincipal`'s.

## Context
A protected handler receives a verified `Principal` (ADR-0001). It still has
to decide whether that caller may perform an operation on a resource, and
the host wants that decision made by policies it can read and change, not by
code scattered over its handlers. Janiform offers `Janiform::check`, which
evaluates the host's policies and returns `Allow` or `Deny`. The host
enforces the answer.

Several questions follow:

- **Which policy language.** It has to run in-process with no daemon, be
  deny-by-default, let a forbid override a permit, and be checkable against a
  schema before a policy goes live.
- **How a caller is named in a policy.** A subject means something only
  together with its issuer, and nothing stops an issuer from containing any
  character, including whatever a separator would be.
- **What a policy sees.** The principal comes from janiform. The resource's
  owner, tenant and other attributes are the host's knowledge, not
  janiform's.
- **How policies change.** A permission change must reach the next request
  without a new login, and a broken policy set must not go live.
- **What happens when a policy fails at evaluation time.** Cedar skips a
  policy whose evaluation raises an error. An erroring `forbid` is then
  ignored, and a matching `permit` lets the request through.
- **How a check is audited.** Required audit (ADR-0006) records decisions
  and acknowledged delivery. At login, callback and logout a failed write
  goes to the host's `OnAuditFailure`, whose `Reject(status)` replaces
  janiform's HTTP response. A check has no response of janiform's own to
  change: it returns a value to the host's handler.

## Decision
- **Cedar.** Policies are Cedar (`cedar-policy` 4.x), evaluated in-line with
  no blocking-thread handoff. Cedar types stay inside janiform: the public
  API for checks is `Action`, `Resource`, `Facts`, `FactValue`,
  `EntityRef`, `Decision`, `Checked` and `CheckError`; for policies it is
  `Policies`, `PolicyError`, `PolicyStore`, `PolicyStoreError`,
  `MemoryPolicyStore`, `Probe` and `ReplaceError`.
- **Schema required, validated at construction.**
  `Policies::parse(policy_src, schema_src)` parses the policies and the
  schema and validates the policies against the schema in strict mode. It
  is the only constructor, so an invalid set never reaches a store. There is
  no schema-less mode.
- **Only tests a check can answer.** A check gives Cedar the caller, the
  resource and their attributes: no parents, no tags, and no attributes of
  another entity a fact names. Cedar answers `in`, `has` and `hasTag`
  `false`, without an error, when what they ask about is missing, so a
  `forbid` that rests on one would be accepted and never apply, and a
  `permit … unless` would allow the people it means to leave out.
  `Policies::parse` refuses a policy with such a test, `forbid` or
  `permit`: `resource in Folder::"private"`, `principal in Group::"staff"`,
  `resource.folder has secret` for a `folder` that is an entity, and any
  tag test. It also refuses a policy template, since janiform links none.
  The schema's types decide, never one request's facts, so
  `principal in context.readers` stands; so do action groups, which the
  schema supplies, and a comparison of entities. A schema may still declare
  parents and tags, for other tools that share it. What it declares decides
  a policy over several resource types: `resource in Folder::"private"`
  stands as a rule for the folder itself, unless the schema puts anything
  in a `Folder`, another folder included, which the policy would then
  miss. `resource == Folder::"private"` always means that one folder. Any other read of a
  missing attribute is an evaluation error, and an error denies. A later
  version could let `Facts` supply parents and other entities, and then
  accept these. Refusing them only later would not work: a store keeps the
  sources and parses them again, so a set accepted once must stay
  acceptable.
- **Principal mapping.** A principal is the Cedar entity
  `Janiform::Principal` with `String` attributes `issuer` and `subject`.
  Janiform adds this type to the host's schema, in its own `Janiform`
  namespace; the host schema refers to it and does not declare it. That
  namespace, with every namespace nested under it, is reserved for
  janiform: `Policies::parse` refuses a host schema that declares anything
  there, so a type janiform adds later cannot collide with a host's. It
  also refuses a schema with an action whose principal types leave out
  `Janiform::Principal`, or with no action that applies to it, since every
  check's principal is one. The entity's id is the issuer's length in
  bytes, `:`, the issuer, then the subject. The length prefix makes the
  mapping injective whatever the issuer and subject contain. The session
  id is not part of it and never enters a Cedar request or an audit
  event. `Facts::entity_of(&principal)` gives the same reference, so the
  host never encodes it by hand.
- **Actions and resources.** `Action::new("read")` is the Cedar action
  `Action::"read"`, with no namespace: hosts declare their actions outside
  any namespace. A `Resource` is a Cedar entity type from the host's schema,
  which may be namespaced (for example `Notes::Note`), and an id.
- **Facts are the host's trusted state.** `Facts` carries the resource's
  attributes and the request context: strings, longs, booleans, entity
  references and sets. They are parsed against the schema, so a missing
  attribute or a value of the wrong type fails the check with
  `InvalidRequest` before evaluation. Facts are the host's own records, such
  as who owns a resource, never unverified request fields: a policy that
  decides on a fact trusts whoever supplied it.
- **Principal entities are janiform's.** Every `Janiform::Principal`
  entity in a check is built by janiform: the caller's from the verified
  issuer and subject, and a resource of that type from the issuer and
  subject its uid encodes, since the length-prefixed id decodes to exactly
  one pair. A fact can name a principal but cannot set its attributes.
  Resource facts given for a `Janiform::Principal` resource fail the check
  with `InvalidRequest`, and so does a resource of that type whose id is not
  a principal uid. When the resource is the caller's own entity, the check
  holds that one entity, and policies see the verified issuer and subject
  through both `principal` and `resource`.
- **One snapshot per check.** `PolicyStore::current()` returns an
  `Arc<Policies>`, the policy set and its schema together, and is read once
  per check. A failing store reports `PolicyStoreError`.
  `MemoryPolicyStore` keeps the live set in an `ArcSwap`: `current()` is one
  load, and `replace` affects the next check, never one already reading.
- **Probe gate.** The host may register probes, each a request with an
  optional required decision (a fixed expectation, not a comparison with
  the set in force). `replace` evaluates the candidate on every probe and
  refuses it when a probe's request does not fit the candidate's schema, a
  probe raises an evaluation error, or a required decision is not met; the
  live set is then unchanged. `with_probes` runs the same gate on the
  policies the store already holds, so a store with probes never starts
  from a set that would not have been let in. The gate reads Cedar's raw
  errors before the decision is normalized, so a candidate that reaches
  Deny only by erroring does not pass a probe that expects Deny.
- **Deny on error.** At check time any evaluation error makes the decision
  `Deny`, and the check's audit event carries reason `policy_error`. The
  ids of the erroring policies, not Cedar's messages (which can quote fact
  values), are logged at `warn`. They are the ids Cedar assigns from each
  policy's position in the source (`policy0`, `policy1`, ...), the same ids
  `PolicyError::Invalid` names; an `@id` annotation does not change them.
- **Errors are not decisions.** No store attached (`NotConfigured`), a store
  failure (`PolicyStore`) and a request that does not fit the schema
  (`InvalidRequest`) return `Err`, never `Allow` or `Deny`.
  `InvalidRequest` carries Cedar's description of the mismatch with its
  whole cause chain, so it names the attribute and the reason; like a
  probe's `ProbeErrored` message, it can quote fact values, which the audit
  event never does.
- **A check is an audit point.** Each check emits one `janiform::audit`
  `tracing` event with `point = "check"`, the outcome, the decision, the
  caller and the action and resource ids, never a fact value.
- **The record.** `AuditPoint::Check` records carry `subject`, `issuer`,
  `action` and `resource` (type and id), and for a decided check
  `decision`. A decided check, Allow or Deny, has outcome `Ok`; a Deny
  forced by an evaluation error also has reason `policy_error`. Records
  never carry a fact value or the session id. `at` is read from the clock
  janiform was given (ADR-0004).
- **Required delivery withholds an unacknowledged Allow.** With
  `AuditMode::Required`, a check writes its record after evaluation and
  awaits the sink, with no timeout (ADR-0006), before it returns. When the
  policies allow the request and the sink does not acknowledge the record,
  `check` returns `Err(CheckError::AuditUnacknowledged { decision, error })`
  instead of a decision; `decision` (always `Allow`) and the sink's
  `AuditError` are there for diagnostics, not for enforcement. A `Deny` is
  returned as a decision whatever the sink answered, with the write's
  result in `Checked.audit`, since a refusal is already the safe answer. So
  an `Allow` comes back only with `Checked.audit` `Some(Ok(()))`.
  `OnAuditFailure` is not consulted at a check, and every failed write is
  logged at `warn`; the check's `tracing` event still names the policies'
  decision. There is no opt-in to receive the unaudited `Allow`. With
  `DiagnosticOnly`, nothing is written to a sink, the decision is returned
  as before, and `Checked.audit` is `None`. A host that wraps `check` in
  its own timeout and gives up gets no decision, while the check's record,
  even one with decision `Allow`, may already be in the sink.
- **A check that fails writes an `Error` record.** `NotConfigured`,
  `PolicyStore` and `InvalidRequest` each write one record with outcome
  `Error` and reason `not_configured`, `policy_store` or
  `invalid_request`. A failed write of that record is logged at `warn`
  only, because the caller already gets the error.
- **Permitted is not completed.** `Allow` says the caller may perform the
  operation. Neither the decision nor its acknowledged record says that the
  operation was performed or committed.
- **No feature gate.** `cedar-policy` is a normal dependency.

## Alternatives considered
- **Open Policy Agent (Rego).** Rego can run in-process, through a Rust
  interpreter such as `regorus`, so the daemon is not the obstacle. But a
  forbid that overrides a permit is a convention each policy author writes
  into the rules that combine decisions, not a rule of the language: a set
  that combines them differently lets a permit through a matching deny.
  Cedar evaluates every policy and lets any matching `forbid` win, so that
  precedence holds whoever wrote the set.
- **Oso (Polar) or Casbin.** Neither validates policies against a schema of
  the host's types before they go live, which is what keeps evaluation
  errors rare here.
- **Policies as Rust code.** Changing a permission would need a rebuild and
  a redeploy, and the rules would sit inside handlers where they are hard to
  review as one set.
- **Separator-joined principal ids (`issuer#subject`).** An issuer or
  subject containing the separator would let two identities share one id.
- **Cedar's default on errors (skip the policy).** An erroring `forbid` would
  let a `permit` through.
- **Optional schema.** Without one, type and attribute mistakes surface only
  as evaluation errors at check time, each of them a `Deny`.
- **A silent deny-all without a store.** A forgotten `with_policies` would
  look like a stream of denials instead of a setup fault.
- **Accepting policy text in the store.** A store that parses text could
  hold, or be handed, a set nobody validated. Taking only `Policies` makes
  the validation boundary a type.
- **Taking a principal resource's attributes from the facts.** The host
  would be asked for values the uid already determines, and a fact that
  disagreed with the uid would go unnoticed: another principal's entity
  could carry the caller's issuer and subject and be decided as the caller.
- **Ignoring facts given for a principal resource.** The caller's own
  entity, or another principal's, would silently drop what the host sent,
  so a malformed request would be decided as if it were well formed.
  Refusing the facts reports the mistake and holds the same for every
  principal.
- **`OnAuditFailure` at check.** Its `Reject(status)` is an HTTP answer, and
  a check has no response of its own. Its `Proceed` would also be the
  opt-in to an unaudited `Allow` rejected below.
- **Report an unacknowledged `Allow` and leave enforcement to the host**
  (this ADR's first decision). Every host would have to remember to read
  `Checked.audit`; one that read only `decision` would fail open, so the
  unsafe path was the default.
- **An opt-in to receive the unaudited `Allow`.** A host that wanted it
  could proceed anyway. It would bring back the unsafe path behind a
  flag; a host that needs a degraded mode can supply a sink that
  acknowledges into its own fallback.
- **No record for a check that fails.** A log of decisions would then not
  show that the host asked and got no answer, for example while its policy
  store was down.
- **Namespaced actions.** `Action` could carry a namespace. Unnamespaced
  actions keep the mapping to one rule; a namespace can be added later
  without changing the meaning of existing names.

## Consequences
- Hosts write a Cedar schema that refers to `Janiform::Principal`,
  declares nothing in the `Janiform` namespace, and declares its actions
  without a namespace.
- A host gives a folder's or a group's answer as a fact: an attribute such
  as `resource.sealed`, or a set it tests with `contains`. A policy that
  reads the caller through a reference, `resource.owner has subject`,
  compares first and reads the caller:
  `resource.owner == principal && principal has subject`.
- A permission change reaches the next check without a new login.
- Strict validation catches type, attribute and unknown-action errors before
  a set goes live. Probes show only that the registered scenarios evaluate
  without error and keep their decisions, not that every future fact set
  will; deny on error remains the runtime backstop.
- A host treats every `CheckError` as a refusal. Under required delivery
  that makes audit at check fail closed with no further code: an `Allow`
  the sink did not acknowledge arrives as `AuditUnacknowledged`. A sink
  outage therefore refuses every check the policies would allow, while
  denials still return as decisions.
- Required audit adds the sink's latency to every check.
- `Facts::entity_of` takes a whole `Principal`, so a host that stores an
  owner as an issuer and a subject builds a `Principal` to name it. The
  session it carries is ignored.
- Every host build compiles `cedar-policy`. A feature gate can be added if
  that cost matters.
