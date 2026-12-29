# Sharing with an audience

Alice asks an app to post a report in a channel. Two things must hold:
Alice may share this report, and **everyone who could see the post** may
read it. Being a reader doesn't make Alice a sender. Being a sender
doesn't let her add an unauthorized reader.

## One check, two rules

Use this when the host has authoritative lists of who may share and who
may read this exact report. The audience here is the set of readers of
the destination, not the audience of an access token. The host supplies
all three sets from its own trusted records, never from message text.
Set `audienceComplete` to true only if every potential reader is accounted
for. Don't silently drop an unknown identity or a failed page of results.
Janiform supplies the verified caller.

To try it in a checkout of this repository, save this schema as
`tests/share.cedarschema`. Janiform already defines `Janiform::Principal`.

```cedarschema
entity Report = {
    allowedSharers: Set<Janiform::Principal>,
    allowedReaders: Set<Janiform::Principal>
};
action share appliesTo {
    principal: [Janiform::Principal],
    resource: [Report],
    context: { audience: Set<Janiform::Principal>, audienceComplete: Bool }
};
```

Save these policies as `tests/share.cedar`:

```cedar
permit(principal, action == Action::"share", resource is Report);

forbid(principal, action == Action::"share", resource is Report)
unless {
    resource.allowedSharers.contains(principal) &&
    context.audienceComplete &&
    !context.audience.isEmpty() &&
    resource.allowedReaders.containsAll(context.audience)
};
```

The permit is deliberately broad. **Put both limits in the forbid.**
A condition on one permit cannot constrain another permit. A forbid
that checks only the audience would let the broad permit admit Bob,
a reader who may not share. Passing the guard only lifts the veto:
remove the permit and nobody can share.

## Try it

Save this as `tests/share_report.rs` and run
`cargo test --locked --test share_report` from the repository root.
The [test helpers](../tests/common/policy.rs) sign in the caller through
the session layer. They use plain `Principal` values to name people in
the facts, not to authenticate them. `Facts::entity_of` keeps issuer and
subject together.

```rust
mod common;

use std::sync::Arc;

use common::policy::{caller, janiform, person};
use janiform::{
    Action, CheckError, Decision, FactValue, Facts, MemoryPolicyStore, Policies, Resource,
};

fn people(names: &[&str]) -> FactValue {
    FactValue::Set(
        names
            .iter()
            .map(|name| Facts::entity_of(&person(name)).into())
            .collect(),
    )
}

#[tokio::test]
async fn share_report() {
    let policies = Policies::parse(
        include_str!("share.cedar"),
        include_str!("share.cedarschema"),
    )
    .expect("valid example policies");
    let app = janiform(Arc::new(MemoryPolicyStore::new(policies)));
    let action = Action::new("share");
    let report = Resource::new("Report", "quarterly");
    let facts = Facts::new()
        .attr("allowedSharers", people(&["alice"]))
        .attr("allowedReaders", people(&["alice", "bob"]));
    let audience = |names: &[&str], complete| {
        facts
            .clone()
            .context("audience", people(names))
            .context("audienceComplete", complete)
    };
    let alice = caller("alice").await;
    let bob = caller("bob").await;
    for (sender, request, expected) in [
        (&alice, audience(&["alice", "bob"], true), Decision::Allow),
        (&bob, audience(&["alice", "bob"], true), Decision::Deny),
        (&alice, audience(&["bob"], true), Decision::Allow),
        (&alice, audience(&["bob", "eve"], true), Decision::Deny),
        (&alice, audience(&[], true), Decision::Deny),
        (&alice, audience(&["bob"], false), Decision::Deny),
    ] {
        let result = app.check(sender, &action, &report, &request).await.unwrap();
        assert_eq!(result.decision, expected);
    }
    let missing = facts.context("audienceComplete", true);
    assert!(matches!(
        app.check(&alice, &action, &report, &missing).await,
        Err(CheckError::InvalidRequest(_))
    ));
}
```

Try these changes in `tests/share.cedar`, restoring the original after
each experiment:

1. Remove just the permit. The first case gets `Deny` instead of `Allow`.
2. Remove just the `allowedSharers` line. Bob can now share the report.
3. Remove the broad permit and change `forbid … unless` to `permit … when`.
   All seven cases still pass. Now add the broad permit back alongside
   the conditional permit. **All four denials become allows.** The test
   stops at Bob's first unexpected allow. To see the rest, temporarily
   replace the loop's `assert_eq!` line with
   `println!("expected {expected:?}, got {:?}", result.decision);` and run
   `cargo test --locked --test share_report -- --nocapture`. The missing
   audience still gives `InvalidRequest` before policy evaluation.

Restore the assertion and the original permit and forbid. All seven
cases pass again.

## Before sending

Send only on `Ok(checked)` with `checked.decision == Decision::Allow`.
An empty or incomplete audience gets a denial. A missing required field
is a request error. Neither is permission to post.

Use one consistent view of the report, permissions and destination.
Janiform reads [one policy snapshot per check](adr/0007-check-and-cedar.md).
Separate checks could approve Bob under yesterday's policy and Eve
under today's, even though neither policy allows both. This example
compares sets; it doesn't run a read policy for each member.

Recheck at delivery if work was queued or any input changed. If the
host cannot account for every reader, including guests and future
members who can read history, don't post the data. Consider a link
that checks each viewer on opening, with no sensitive details in the
URL, label or preview.
