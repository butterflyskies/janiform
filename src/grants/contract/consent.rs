//! The contract's cases for remembered consent (D13): `consent`,
//! `put_consent` and `revoke_consent` (increment 6). `put_consent` is
//! handed the names the store is to hold, so the store replaces what it
//! held and never merges; the cases hold it to that. Janiform itself
//! remembers a consent with `add_consent_scopes` (#74), which is to merge
//! in one step: the cases check that an add makes the union, and that an
//! add raced against a revocation does not bring back what the
//! revocation forgot, which catches an add that reads, awaits and writes
//! but cannot prove one is a single step.

use std::sync::Arc;

use super::{join_all, ok, Outcome};
use crate::grants::{GrantStore, GrantStoreError};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// One consent's key: issuer, subject, client and resource.
type Key<'k> = (&'k str, &'k str, &'k str, &'k str);

async fn read(store: &dyn GrantStore, k: Key<'_>) -> Result<Option<Vec<String>>, String> {
    ok(
        "consent",
        store
            .consent(
                &IssuerId::new(k.0),
                &SubjectId::new(k.1),
                &ClientId::new(k.2),
                k.3,
            )
            .await,
    )
}

async fn put(store: &dyn GrantStore, k: Key<'_>, scope: &[&str]) -> Outcome {
    let scope: Vec<String> = scope.iter().map(|s| s.to_string()).collect();
    ok(
        "put_consent",
        store
            .put_consent(
                &IssuerId::new(k.0),
                &SubjectId::new(k.1),
                &ClientId::new(k.2),
                k.3,
                &scope,
            )
            .await,
    )
}

async fn add(store: &dyn GrantStore, k: Key<'_>, scope: &[&str]) -> Outcome {
    let scope: Vec<String> = scope.iter().map(|s| s.to_string()).collect();
    ok(
        "add_consent_scopes",
        store
            .add_consent_scopes(
                &IssuerId::new(k.0),
                &SubjectId::new(k.1),
                &ClientId::new(k.2),
                k.3,
                &scope,
            )
            .await,
    )
}

async fn revoke(store: &dyn GrantStore, k: Key<'_>) -> Outcome {
    ok(
        "revoke_consent",
        store
            .revoke_consent(
                &IssuerId::new(k.0),
                &SubjectId::new(k.1),
                &ClientId::new(k.2),
                k.3,
            )
            .await,
    )
}

fn names(scope: &[&str]) -> Option<Vec<String>> {
    Some(scope.iter().map(|s| s.to_string()).collect())
}

/// A consent's names sorted, for the cases where their order is the
/// store's: a name held twice still shows twice.
fn sorted(got: Option<Vec<String>>) -> Option<Vec<String>> {
    got.map(|mut names| {
        names.sort();
        names
    })
}

const ISSUER: &str = "https://idp.contract.test";
const RESOURCE: &str = "https://app.contract.test/mcp";

/// A consent put through one handle is read through the other, its names
/// in the order given; none is read before it. The key's parts come back
/// whatever their length and characters: a client id of 2,048 bytes, the
/// longest janiform accepts (D64), and a subject outside ASCII.
pub(super) async fn consent_remembered_across_handles([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let long = format!(
        "https://meta.contract.test/{}",
        "c".repeat(2048 - "https://meta.contract.test/".len())
    );
    for (k, what) in [
        (
            (ISSUER, "alice", "contract-client", RESOURCE),
            "a plain key",
        ),
        (
            (ISSUER, "ålice ☃ 名前", "contract-client", RESOURCE),
            "a subject outside ASCII",
        ),
        (
            (ISSUER, "alice", long.as_str(), RESOURCE),
            "a 2,048-byte client id",
        ),
    ] {
        ensure_eq!(read(&*b, k).await?, None, "{what}, before any put");
        let scope = ["notes:write", "notes:read", "offline_access"];
        put(&*a, k, &scope).await?;
        ensure_eq!(
            read(&*b, k).await?,
            names(&scope),
            "{what}, read through the other handle"
        );
    }
    Ok(())
}

/// A consent is keyed by all four of issuer, subject, client and
/// resource, as four values, not one string made of them: changing any
/// one reads nothing, and pairs that a joined string would confuse, for
/// the common separators, are distinct keys.
pub(super) async fn consent_keyed_by_all_four([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let held = (ISSUER, "alice", "contract-client", RESOURCE);
    put(&*a, held, &["notes:read"]).await?;
    for (k, what) in [
        (
            (
                "https://other.contract.test",
                "alice",
                "contract-client",
                RESOURCE,
            ),
            "another issuer",
        ),
        (
            (ISSUER, "bob", "contract-client", RESOURCE),
            "another subject",
        ),
        (
            (ISSUER, "alice", "contract-other", RESOURCE),
            "another client",
        ),
        (
            (
                ISSUER,
                "alice",
                "contract-client",
                "https://app.contract.test/other",
            ),
            "another resource",
        ),
    ] {
        ensure_eq!(read(&*b, k).await?, None, "{what}");
    }
    ensure_eq!(
        read(&*b, held).await?,
        names(&["notes:read"]),
        "the key put, beside the others"
    );
    // Each pair is two keys: one put, the other read as nothing.
    for (first, second) in [
        (("a", "bc", "c", "r"), ("ab", "c", "c", "r")),
        (("a", "b:c", "c", "r"), ("a:b", "c", "c", "r")),
        (("i", "s", "a", "bc"), ("i", "s", "ab", "c")),
        (("i", "s", "a|b", "c"), ("i", "s", "a", "b|c")),
        (("i", "s/c", "x", "r"), ("i", "s", "c/x", "r")),
        (("i\0s", "c", "x", "r"), ("i", "s\0c", "x", "r")),
        (("i", "s\0c", "x", "r"), ("i", "s", "c\0x", "r")),
        (("i", "s", "a\0b", "c"), ("i", "s", "a", "b\0c")),
        (("i", "s c", "x", "r"), ("i", "s", "c x", "r")),
    ] {
        put(&*a, first, &["one"]).await?;
        ensure_eq!(
            read(&*b, second).await?,
            None,
            "{second:?}, beside {first:?}"
        );
        put(&*a, second, &["two"]).await?;
        ensure_eq!(
            read(&*b, first).await?,
            names(&["one"]),
            "{first:?}, after {second:?} was put"
        );
    }
    Ok(())
}

/// A put replaces what was remembered, a narrower set included: the store
/// merges nothing, since janiform hands it the names to hold.
pub(super) async fn consent_put_replaces([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let k = (ISSUER, "alice", "contract-client", RESOURCE);
    put(&*a, k, &["notes:read", "notes:write"]).await?;
    put(&*b, k, &["notes:read"]).await?;
    ensure_eq!(
        read(&*a, k).await?,
        names(&["notes:read"]),
        "a narrower put after a wider one"
    );
    put(&*a, k, &["notes:admin", "notes:read"]).await?;
    ensure_eq!(
        read(&*b, k).await?,
        names(&["notes:admin", "notes:read"]),
        "a wider put after a narrower one"
    );
    Ok(())
}

/// A handle that has read a consent reads it again after the other
/// handle writes: a revocation through one instance is seen by the
/// other, which had read the consent before it, and so is a narrower put
/// (D13). A store whose handles each kept what they first read would let
/// an instance keep skipping the consent page for a person who had
/// withdrawn it on another.
pub(super) async fn consent_read_again_after_another_handle_writes(
    [a, b]: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let k = (ISSUER, "alice", "contract-client", RESOURCE);
    put(&*a, k, &["notes:read", "notes:write"]).await?;
    ensure_eq!(
        read(&*b, k).await?,
        names(&["notes:read", "notes:write"]),
        "the consent, read through the second handle"
    );
    revoke(&*a, k).await?;
    ensure_eq!(
        read(&*b, k).await?,
        None,
        "read again through the second handle, after the first revoked it"
    );
    put(&*b, k, &["notes:read", "notes:write"]).await?;
    ensure_eq!(
        read(&*a, k).await?,
        names(&["notes:read", "notes:write"]),
        "put again, read through the first handle"
    );
    put(&*b, k, &["notes:read"]).await?;
    ensure_eq!(
        read(&*a, k).await?,
        names(&["notes:read"]),
        "read again through the first handle, after the second narrowed it"
    );
    Ok(())
}

/// `revoke_consent` forgets that one consent, and no other of the same
/// principal, client or resource; revoking one never remembered, or
/// revoking twice, is not an error; a put after it is remembered again.
pub(super) async fn consent_revoke_forgets_only_that_one(
    [a, b]: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let gone = (ISSUER, "alice", "contract-client", RESOURCE);
    let kept = [
        (
            ISSUER,
            "alice",
            "contract-client",
            "https://app.contract.test/other",
        ),
        (ISSUER, "alice", "contract-other", RESOURCE),
        (ISSUER, "bob", "contract-client", RESOURCE),
    ];
    put(&*a, gone, &["notes:read"]).await?;
    for k in kept {
        put(&*a, k, &["notes:read"]).await?;
    }
    revoke(&*b, gone).await?;
    ensure_eq!(read(&*a, gone).await?, None, "the consent revoked");
    for k in kept {
        ensure_eq!(
            read(&*a, k).await?,
            names(&["notes:read"]),
            "{k:?}, beside the one revoked"
        );
    }
    revoke(&*b, gone).await?;
    revoke(&*a, (ISSUER, "carol", "contract-client", RESOURCE)).await?;
    put(&*a, gone, &["notes:write"]).await?;
    ensure_eq!(
        read(&*b, gone).await?,
        names(&["notes:write"]),
        "a put after the revocation"
    );
    Ok(())
}

/// `add_consent_scopes` makes the union of what was remembered and the
/// names added, each name once, in an order the store chooses (#74): an
/// add where none was remembered holds its names, none included; an add
/// of names already held changes nothing; an add after a revocation
/// holds the names added alone, none of those revoked; an add to one
/// consent leaves the others as they were. Each read is through the
/// handle that wrote last, so a handle that keeps what it read is not
/// what this case catches.
pub(super) async fn consent_add_unites([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let k = (ISSUER, "alice", "contract-client", RESOURCE);
    let other = (
        ISSUER,
        "alice",
        "contract-client",
        "https://app.contract.test/other",
    );
    add(&*a, k, &["notes:read", "notes:read"]).await?;
    ensure_eq!(
        sorted(read(&*a, k).await?),
        names(&["notes:read"]),
        "an add where none was remembered, a name given twice"
    );
    add(&*b, k, &["notes:write", "notes:read"]).await?;
    ensure_eq!(
        sorted(read(&*b, k).await?),
        names(&["notes:read", "notes:write"]),
        "an add to a remembered consent: the union, each name once"
    );
    add(&*a, k, &["notes:write"]).await?;
    add(&*a, k, &[]).await?;
    ensure_eq!(
        sorted(read(&*a, k).await?),
        names(&["notes:read", "notes:write"]),
        "an add of a name already held, then of none"
    );
    revoke(&*b, k).await?;
    add(&*a, k, &["notes:admin"]).await?;
    ensure_eq!(
        sorted(read(&*a, k).await?),
        names(&["notes:admin"]),
        "an add after a revocation: the names added, none of those revoked"
    );
    add(&*b, other, &[]).await?;
    ensure_eq!(
        read(&*b, other).await?,
        names(&[]),
        "an add of no name where none was remembered"
    );
    ensure_eq!(
        sorted(read(&*a, k).await?),
        names(&["notes:admin"]),
        "the consent beside one added to"
    );
    Ok(())
}

/// How many times each order of [`consent_add_racing_revoke`]'s two
/// calls is raced.
const ADD_RACE_ROUNDS: usize = 3;

/// An add raced against a revocation of the same consent, through the
/// other handle, is to be ordered wholly before it or wholly after it
/// (#74): the consent is then forgotten, or holds the names added alone,
/// and never the names the revocation forgot. Each order of the two
/// calls is raced, on a consent of its own each round.
///
/// What a pass shows: the revocation did not land between the add's read
/// and its write in these rounds. The two calls overlap only at their
/// await points, so this fails a store whose add reads, awaits and then
/// writes the union while the revocation is answered in one poll (the
/// `StaleUnion` store, and the memory store's `consent-add-split`
/// mutant). It cannot prove an add is one step: a store whose add makes
/// two statements with no await between them, or whose revocation awaits
/// longer than the add, passes it and can still lose a revocation on a
/// networked backend. Nor does it race an add against another add or a
/// put. The trait's doc names the shapes that are one step.
pub(super) async fn consent_add_racing_revoke([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    for round in 0..2 * ADD_RACE_ROUNDS {
        let subject = format!("racer-{round}");
        let k = (ISSUER, subject.as_str(), "contract-client", RESOURCE);
        put(&*a, k, &["notes:read", "notes:write"]).await?;
        let adding: BoxFut<'static, Result<(), GrantStoreError>> = {
            let (s, subject) = (a.clone(), subject.clone());
            Box::pin(async move {
                let (i, sub, c) = (
                    IssuerId::new(ISSUER),
                    SubjectId::new(subject),
                    ClientId::new("contract-client"),
                );
                let scope = ["notes:admin".to_string()];
                s.add_consent_scopes(&i, &sub, &c, RESOURCE, &scope).await
            })
        };
        let revoking: BoxFut<'static, Result<(), GrantStoreError>> = {
            let (s, subject) = (b.clone(), subject.clone());
            Box::pin(async move {
                let (i, sub, c) = (
                    IssuerId::new(ISSUER),
                    SubjectId::new(subject),
                    ClientId::new("contract-client"),
                );
                s.revoke_consent(&i, &sub, &c, RESOURCE).await
            })
        };
        let add_first = round % 2 == 0;
        let order = if add_first {
            "the add sent first"
        } else {
            "the revocation sent first"
        };
        let answers = if add_first {
            join_all(vec![adding, revoking]).await
        } else {
            join_all(vec![revoking, adding]).await
        };
        let mut answers = answers.into_iter();
        let (first, second) = (answers.next(), answers.next());
        let (added, revoked) = if add_first {
            (first, second)
        } else {
            (second, first)
        };
        ok("add_consent_scopes", added.expect("two answers"))?;
        ok("revoke_consent", revoked.expect("two answers"))?;
        let got = sorted(read(&*a, k).await?);
        ensure!(
            got.is_none() || got == names(&["notes:admin"]),
            "an add racing a revocation, {order}: the consent holds {got:?}, \
             the contract says none, or the names added alone, never the names revoked"
        );
    }
    Ok(())
}
