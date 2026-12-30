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
//! largest value. Ids holding a NUL come back unchanged through the same
//! calls (`ids_holding_a_nul_round_trip`).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{at, code, ok, Outcome, DAY, OWN, T0};
use crate::grants::{
    AssertionUse, CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, GrantStore,
    RefreshIssue, RefreshRotation, Revocation, TokenDigest,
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

/// Ids holding a NUL come back unchanged (invariant 55: a NUL is UTF-8,
/// and a `String` holds it), through every call that keeps an id: a used
/// assertion's client and `jti`; a token entry's issuer and `jti`; a
/// code's client, issuer, subject and resource, read back by its take,
/// and the grant id its take is given, read back by a second take, by
/// `refresh`, by `rotate_refresh`, by `revoke_grant`, whose second call
/// may instead answer `None` (D47), and by `revoke_client`; a subject's
/// issuer and subject through `issue_service` and `revoke_subject`; and
/// each entry read through the other handle. Each id is kept apart from
/// the id it is cut to at its NUL, so a store that cuts there is caught by
/// what it then answers. A consent's four ids are
/// `consent_keyed_by_all_four`'s.
pub(super) async fn ids_holding_a_nul_round_trip([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let issuer = IssuerId::new("https://idp.contract.test/\0tenant");
    let client = ClientId::new("contract\0client");
    let subject = SubjectId::new("al\0ice");
    let resource = "https://app.contract.test/mcp\0r";
    let jti = "contract\0jti";

    // A used assertion, and the `jti` cut at its NUL, another.
    let exp = at(T0 + 60);
    ensure_eq!(
        ok(
            "use_assertion",
            a.use_assertion(&client, jti, exp, at(T0)).await
        )?,
        AssertionUse::Fresh,
        "a first use of a jti holding a NUL, at a client holding one"
    );
    ensure_eq!(
        ok(
            "use_assertion",
            b.use_assertion(&client, jti, exp, at(T0)).await
        )?,
        AssertionUse::Replayed,
        "that jti again, through the other handle"
    );
    ensure_eq!(
        ok(
            "use_assertion",
            b.use_assertion(&client, "contract", exp, at(T0)).await
        )?,
        AssertionUse::Fresh,
        "the jti cut at its NUL"
    );

    // A token's entry.
    let token = Revocation::Token {
        issuer: issuer.clone(),
        jti: jti.to_string(),
        until: at(T0 + 300),
    };
    ok(
        "revoke_token",
        a.revoke_token(&issuer, jti, at(T0 + 300), at(T0)).await,
    )?;

    // A code and its grant: every id as put.
    let c = CodeRecord {
        client_id: client.clone(),
        issuer: issuer.clone(),
        subject: subject.clone(),
        resource: resource.to_string(),
        ..code("nul", "unused", "unused")
    };
    let (want, digest) = (c.clone(), c.digest);
    ensure_eq!(
        ok("put_code", a.put_code(c, at(T0)).await)?,
        CodePut::Stored,
        "a code whose client, issuer, subject and resource hold a NUL"
    );
    let grant = GrantId::new("contract\0grant");
    ensure_eq!(
        ok("take_code", b.take_code(&digest, &grant, at(T0 + 1)).await)?,
        CodeTake::Fresh {
            code: want,
            generation: 0
        },
        "the code taken through the other handle"
    );
    ensure_eq!(
        ok(
            "take_code",
            a.take_code(&digest, &GrantId::new("contract-grant-again"), at(T0 + 1))
                .await
        )?,
        CodeTake::Redeemed {
            grant: grant.clone()
        },
        "the code taken again: its tombstone names the grant holding a NUL"
    );
    let live_until = at(T0 + 400);
    let (r0, r1) = (
        TokenDigest::of("contract-nul-r0"),
        TokenDigest::of("contract-nul-r1"),
    );
    let refresh = |digest| RefreshIssue {
        digest,
        expires_at: at(T0 + 7 * DAY),
        grant_ends_at: at(T0 + 30 * DAY),
    };
    ensure_eq!(
        ok(
            "activate_grant",
            a.activate_grant(&grant, Some(refresh(r0)), live_until)
                .await
        )?,
        GrantActivation::Activated,
        "the grant's activation"
    );
    let view = ok("refresh", b.refresh(&r0).await)?.ok_or("the refresh token is not held")?;
    ensure_eq!(
        (
            &view.grant,
            &view.client_id,
            &view.issuer,
            &view.subject,
            view.resource.as_str()
        ),
        (&grant, &client, &issuer, &subject, resource),
        "the refresh view's ids"
    );
    ensure_eq!(
        ok(
            "rotate_refresh",
            b.rotate_refresh(&r0, refresh(r1), at(T0 + 2), live_until)
                .await
        )?,
        RefreshRotation::Rotated(grant.clone()),
        "the rotation names the grant holding a NUL"
    );
    let first_entry = Revocation::Grant {
        grant: grant.clone(),
        until: live_until,
    };
    ensure_eq!(
        ok("revoke_grant", b.revoke_grant(&grant, at(T0 + 3)).await)?,
        Some(first_entry.clone()),
        "revoke_grant of the grant holding a NUL"
    );
    // `None` from a store that has forgotten the revoked grant (D47).
    let again = ok("revoke_grant", a.revoke_grant(&grant, at(T0 + 3)).await)?;
    ensure!(
        again.as_ref().is_none_or(|entry| *entry == first_entry),
        "revoke_grant again, through the other handle, answered neither the live entry the \
         list holds nor None: {again:?}"
    );
    ensure_eq!(
        ok(
            "revoke_grant",
            a.revoke_grant(&GrantId::new("contract"), at(T0 + 3)).await
        )?,
        None,
        "revoke_grant of the grant id cut at its NUL, never held"
    );

    // A second grant at the client, reached by `revoke_client`.
    let c = CodeRecord {
        client_id: client.clone(),
        issuer: issuer.clone(),
        subject: subject.clone(),
        resource: resource.to_string(),
        ..code("nul-2", "unused", "unused")
    };
    let digest = c.digest;
    ensure_eq!(
        ok("put_code", a.put_code(c, at(T0 + 4)).await)?,
        CodePut::Stored,
        "a second code of the client holding a NUL"
    );
    let second = GrantId::new("contract\0grant\0two");
    let took = ok("take_code", b.take_code(&digest, &second, at(T0 + 5)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "the second code's take: {took:?}"
    );
    ensure_eq!(
        ok(
            "activate_grant",
            a.activate_grant(&second, None, live_until).await
        )?,
        GrantActivation::Activated,
        "the second grant's activation"
    );
    let second_entry = Revocation::Grant {
        grant: second,
        until: live_until,
    };
    ensure_eq!(
        ok("revoke_client", b.revoke_client(&client, at(T0 + 6)).await)?,
        vec![second_entry.clone()],
        "revoke_client of the client holding a NUL: its unrevoked grant's entry"
    );

    // The subject's record and its entry.
    let subject_until = at(T0 + 500);
    ensure_eq!(
        ok(
            "issue_service",
            a.issue_service(&issuer, &subject, subject_until).await
        )?,
        0,
        "issue_service of the subject holding a NUL"
    );
    let subject_entry = Revocation::Subject {
        issuer: issuer.clone(),
        subject: subject.clone(),
        below: 1,
        until: subject_until,
    };
    let revoked = ok(
        "revoke_subject",
        b.revoke_subject(&issuer, &subject, at(T0 + 7)).await,
    )?;
    ensure_eq!(
        (revoked.generation, revoked.entries),
        (1, vec![subject_entry.clone()]),
        "revoke_subject of the subject holding a NUL"
    );

    // Every entry, read through the other handle.
    let page = ok(
        "revocations_since",
        a.revocations_since(None, at(T0 + 8)).await,
    )?;
    for (entry, what) in [
        (&token, "the token entry"),
        (&first_entry, "the first grant's entry"),
        (&second_entry, "the second grant's entry"),
        (&subject_entry, "the subject's entry"),
    ] {
        ensure!(
            page.entries.contains(entry),
            "{what}, read through the other handle: {:?}",
            page.entries
        );
    }

    // The subject cut at its NUL has a generation of its own.
    let cut = ok(
        "revoke_subject",
        a.revoke_subject(&issuer, &SubjectId::new("al"), at(T0 + 8))
            .await,
    )?;
    ensure_eq!(
        cut.generation,
        1,
        "revoke_subject of the subject cut at its NUL: its own first generation"
    );
    Ok(())
}
