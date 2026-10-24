//! A principal's Cedar entity is determined by its issuer and subject, and
//! two different (issuer, subject) pairs never share one (case 9).

use janiform::{Facts, IssuerId, Principal, SessionId, SubjectId};
use proptest::prelude::*;

fn principal(issuer: &str, subject: &str, session: &str) -> Principal {
    Principal {
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(issuer),
        session: Some(SessionId::new(session)),
    }
}

fn uid(issuer: &str, subject: &str) -> (String, String) {
    let r = Facts::entity_of(&principal(issuer, subject, "s"));
    (r.type_name().to_string(), r.id().to_string())
}

/// The issuer and subject in a principal entity id, read by its documented
/// format (the issuer's length in bytes, `:`, the issuer, the subject) and
/// computed here independently of janiform.
fn decode(id: &str) -> Option<(String, String)> {
    let (len, rest) = id.split_once(':')?;
    let len: usize = len.parse().ok()?;
    let issuer = rest.get(..len)?;
    Some((issuer.to_string(), rest[len..].to_string()))
}

/// Issuers and subjects drawn from an alphabet that includes the characters
/// a separator-based encoding would trip on.
fn part() -> impl Strategy<Value = String> {
    "[a#:0-9]{0,5}"
}

proptest! {
    #[test]
    fn case_9_distinct_pairs_map_to_distinct_uids(
        a in (part(), part()),
        b in (part(), part()),
    ) {
        prop_assume!(a != b);
        prop_assert_ne!(uid(&a.0, &a.1), uid(&b.0, &b.1));
    }

    /// The pairs that collide under a non-injective encoding are the ones
    /// whose issuer and subject join to the same string. Every other split
    /// of the same `issuer + subject` gets a different uid.
    #[test]
    fn case_9_resplitting_issuer_and_subject_changes_the_uid(
        issuer in part(),
        subject in part(),
    ) {
        let joined = format!("{issuer}{subject}");
        let original = uid(&issuer, &subject);
        for k in 0..=joined.len() {
            let (i, s) = joined.split_at(k);
            if i != issuer {
                prop_assert_ne!(uid(i, s), original.clone(), "split at {}", k);
            }
        }
    }

    /// The uid's id decodes, by the documented length-prefixed format, back
    /// to the issuer and subject it was built from.
    #[test]
    fn case_9_the_uid_decodes_to_its_issuer_and_subject(
        issuer in part(),
        subject in part(),
    ) {
        let (_, id) = uid(&issuer, &subject);
        prop_assert_eq!(decode(&id), Some((issuer, subject)));
    }

    #[test]
    fn case_9_the_session_is_not_part_of_the_uid(
        issuer in part(),
        subject in part(),
        s1 in "[a-z0-9]{1,8}",
        s2 in "[a-z0-9]{1,8}",
    ) {
        let a = Facts::entity_of(&principal(&issuer, &subject, &s1));
        let b = Facts::entity_of(&principal(&issuer, &subject, &s2));
        prop_assert_eq!(a, b);
    }
}

#[test]
fn case_9_the_same_subject_under_two_issuers_is_two_principals() {
    assert_ne!(
        uid("https://a.test", "alice"),
        uid("https://b.test", "alice")
    );
}

#[test]
fn case_9_separator_characters_in_the_issuer_do_not_collide() {
    // Each pair would collide under a plain `issuer#subject` or
    // `issuer:subject` join.
    assert_ne!(uid("a#b", "c"), uid("a", "b#c"));
    assert_ne!(uid("a:b", "c"), uid("a", "b:c"));
    assert_ne!(uid("1:a", "b"), uid("1", ":ab"));
}

#[test]
fn case_9_a_principal_is_a_janiform_principal_entity() {
    assert_eq!(uid("i", "s").0, "Janiform::Principal");
}
