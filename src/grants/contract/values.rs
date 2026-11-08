//! The contract's round trip of values (invariant 55; increment 6, review
//! 2969): what a store is given comes back unchanged at the lengths and
//! in the characters janiform passes it. An id at its longest (a
//! 2,048-byte CIMD `client_id`, D64; a 256-byte `jti`), a subject outside
//! ASCII, and instants with nanoseconds, through `use_assertion`,
//! `revoke_token`, the code and grant calls and `revoke_client`; and a
//! bound the memory store holds as never, a code expiring so late that
//! its expiry plus the 60 s allowance is past the last instant a
//! `SystemTime` can hold, stays never: its tombstone is still held at
//! that last instant. A store that keeps an instant in a column with a
//! smaller range must keep that bound as never, not as the column's
//! largest value.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{at, code, ok, Outcome, DAY, OWN, T0};
use crate::grants::{
    AssertionUse, CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, GrantStore,
    RefreshIssue, Revocation, TokenDigest,
};
use crate::principal::{ClientId, IssuerId, SubjectId};

/// `prefix` filled out with `fill`, then ASCII, to exactly `len` bytes.
fn of_len(prefix: &str, fill: char, len: usize) -> String {
    let mut s = prefix.to_string();
    while s.len() + fill.len_utf8() <= len {
        s.push(fill);
    }
    while s.len() < len {
        s.push('x');
    }
    s
}

/// The last instant a `SystemTime` can hold on this platform.
fn last_instant() -> SystemTime {
    let mut t = SystemTime::UNIX_EPOCH;
    for shift in (0..64).rev() {
        if let Some(later) = t.checked_add(Duration::from_secs(1 << shift)) {
            t = later;
        }
    }
    for shift in (0..30).rev() {
        if let Some(later) = t.checked_add(Duration::from_nanos(1 << shift)) {
            t = later;
        }
    }
    t
}

/// `T0 + secs`, and `nanos` more.
fn at_ns(secs: u64, nanos: u64) -> SystemTime {
    at(secs) + Duration::from_nanos(nanos)
}

/// Values come back unchanged (invariant 55).
pub(super) async fn values_round_trip([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let client = ClientId::new(of_len("https://meta.contract.test/", 'c', 2048));
    // Two 256-byte `jti`s outside ASCII that differ only in the last byte.
    let stem = of_len("contract-jti-", '☃', 255);
    let (jti, other) = (format!("{stem}a"), format!("{stem}b"));
    ensure!(
        client.as_str().len() == 2048 && jti.len() == 256,
        "the contract's own ids: {} and {} bytes",
        client.as_str().len(),
        jti.len()
    );

    // A used assertion: live until its `exp`, to the nanosecond.
    let exp = at_ns(T0 + 60, 123_456_789);
    ensure_eq!(
        ok(
            "use_assertion",
            a.use_assertion(&client, &jti, exp, at(T0)).await
        )?,
        AssertionUse::Fresh,
        "a first use of a 256-byte jti at a 2,048-byte client"
    );
    ensure_eq!(
        ok(
            "use_assertion",
            b.use_assertion(&client, &other, exp, at(T0)).await
        )?,
        AssertionUse::Fresh,
        "another 256-byte jti, differing from the first in its last byte"
    );
    ensure_eq!(
        ok(
            "use_assertion",
            b.use_assertion(&client, &jti, exp, exp - Duration::from_nanos(1))
                .await
        )?,
        AssertionUse::Replayed,
        "the first jti again, a nanosecond before its exp"
    );

    // A token's entry: its `jti` and its `until`, to the nanosecond.
    let own = IssuerId::new(OWN);
    let until = at_ns(T0 + 300, 987_654_321);
    ok(
        "revoke_token",
        a.revoke_token(&own, &jti, until, at(T0)).await,
    )?;
    let page = ok("revocations_since", b.revocations_since(None, at(T0)).await)?;
    let entry = Revocation::Token {
        issuer: own,
        jti: jti.clone(),
        until,
    };
    ensure!(
        page.entries.contains(&entry),
        "the token entry of a 256-byte jti, read through the other handle: {:?}",
        page.entries
    );

    // A code and its grant: every field as put, the instants to the
    // nanosecond.
    let subject = SubjectId::new("ålice ☃ 名前");
    let c = CodeRecord {
        client_id: client.clone(),
        subject: subject.clone(),
        scope: vec!["notes:read".into(), "ノート:読む".into()],
        expires_at: at_ns(T0 + 120, 5),
        ..code("values", "unused", "unused")
    };
    let (want, digest) = (c.clone(), c.digest);
    ensure_eq!(
        ok("put_code", a.put_code(c, at(T0)).await)?,
        CodePut::Stored,
        "a code of a 2,048-byte client"
    );
    let grant = GrantId::new("contract-grant-values");
    ensure_eq!(
        ok("take_code", b.take_code(&digest, &grant, at(T0 + 1)).await)?,
        CodeTake::Fresh {
            code: want,
            generation: 0
        },
        "the code taken through the other handle"
    );
    let refresh = TokenDigest::of("contract-values-r0");
    let live_until = at_ns(T0 + 400, 13);
    ensure_eq!(
        ok(
            "activate_grant",
            a.activate_grant(
                &grant,
                Some(RefreshIssue {
                    digest: refresh,
                    expires_at: at_ns(T0 + 7 * DAY, 7),
                    grant_ends_at: at_ns(T0 + 30 * DAY, 11),
                }),
                live_until,
            )
            .await
        )?,
        GrantActivation::Activated,
        "the grant's activation"
    );
    let view = ok("refresh", b.refresh(&refresh).await)?.ok_or("the refresh token is not held")?;
    ensure_eq!(
        (
            &view.client_id,
            &view.subject,
            view.expires_at,
            view.grant_ends_at
        ),
        (
            &client,
            &subject,
            at_ns(T0 + 7 * DAY, 7),
            at_ns(T0 + 30 * DAY, 11)
        ),
        "the refresh view's client, subject and instants"
    );
    ensure_eq!(
        ok("revoke_client", b.revoke_client(&client, at(T0 + 2)).await)?,
        vec![Revocation::Grant {
            grant,
            until: live_until
        }],
        "revoke_client of the 2,048-byte client: its grant's entry, until the live_until given"
    );

    // Never: a tombstone whose code's expiry plus 60 s is past the last
    // instant is still held at that instant.
    let last = last_instant();
    let late = last
        .checked_sub(Duration::from_secs(30))
        .ok_or("no instant 30 s before the last")?;
    let c = CodeRecord {
        expires_at: late,
        ..code("never", "contract-client", "alice")
    };
    let digest = c.digest;
    ensure_eq!(
        ok("put_code", a.put_code(c, at(T0)).await)?,
        CodePut::Stored,
        "a code expiring 30 s before the last instant"
    );
    let first = GrantId::new("contract-grant-never");
    let took = ok("take_code", a.take_code(&digest, &first, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "the take of a code expiring 30 s before the last instant: {took:?}"
    );
    ensure_eq!(
        ok(
            "take_code",
            b.take_code(&digest, &GrantId::new("contract-grant-never-again"), last)
                .await
        )?,
        CodeTake::Redeemed { grant: first },
        "the code taken again at the last instant: its tombstone is kept until never"
    );
    Ok(())
}
