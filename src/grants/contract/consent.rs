//! The contract's cases for remembered consent (D13): `consent`,
//! `put_consent` and `revoke_consent` (increment 6). Janiform calls
//! `put_consent` with the names it means the store to hold, the union of
//! what was remembered and what was just approved, so the store replaces
//! what it held and never merges; the cases hold it to that.

use std::sync::Arc;

use super::{ok, Outcome};
use crate::grants::GrantStore;
use crate::principal::{ClientId, IssuerId, SubjectId};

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
        (("i", "s\0c", "x", "r"), ("i", "s", "c\0x", "r")),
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
