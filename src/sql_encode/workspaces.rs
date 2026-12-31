//! How a SQL workspace store keeps its rows (ADR-0030 D127), apart from any
//! one dialect: the digests its tables are keyed by; roles as a JSON list;
//! an actor and a change of the history as JSON objects, read back strictly,
//! so that a field or a kind this janiform doesn't know is refused and never
//! dropped; and a `u64` that SQL orders and adds to ([`ordered`]).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::grants::digest::{key, Kind};
use crate::principal::{IssuerId, SubjectId};
#[cfg(feature = "postgres")]
use crate::workspaces::AttributeEvent;
use crate::workspaces::{
    AttributeName, AttributeValue, InvitationId, JoinedThrough, MemberKind, OfferId, RoleName,
    WorkspaceActor, WorkspaceBlock, WorkspaceChange, WorkspaceGrant, WorkspaceId, WorkspaceMember,
    WorkspacePerson, WorkspaceRule,
};

use super::Undecodable;

/// A digest a table is keyed by.
pub(crate) type Key = [u8; 32];

pub(crate) fn workspace_key(id: &WorkspaceId) -> Key {
    key(Kind::Workspace, &[id.as_str()])
}

/// The key every table keeps a person under (ADR-0021 D90).
pub(crate) fn person_key(who: &WorkspacePerson) -> Key {
    super::person_key(
        who.issuer.as_str().as_bytes(),
        who.subject.as_str().as_bytes(),
    )
}

pub(crate) fn invitation_key(id: &InvitationId) -> Key {
    key(Kind::WorkspaceInvitation, &[id.as_str()])
}

pub(crate) fn offer_key(id: &OfferId) -> Key {
    key(Kind::WorkspaceOffer, &[id.as_str()])
}

/// The key of the one rule a workspace has for `attribute` and `value`. The
/// value goes in as [`value_text`], which tells `true` from `"true"`.
pub(crate) fn rule_key(attribute: &AttributeName, value: &AttributeValue) -> Key {
    key(
        Kind::WorkspaceRule,
        &[attribute.as_str(), &value_text(value)],
    )
}

pub(crate) fn attribute_key(name: &AttributeName) -> Key {
    key(Kind::Attribute, &[name.as_str()])
}

/// The key of the receipt of `event` for one person, or for everyone if `who`
/// is `None`. Which of the two it is goes in as `0` or `1`, since a person's
/// issuer and subject can both be empty.
#[cfg(feature = "postgres")]
pub(crate) fn receipt_key(event: &AttributeEvent, who: Option<&WorkspacePerson>) -> Key {
    let (kind, issuer, subject) = match who {
        Some(who) => ("0", who.issuer.as_str(), who.subject.as_str()),
        None => ("1", "", ""),
    };
    key(
        Kind::EventReceipt,
        &[&event.source, &event.id, kind, issuer, subject],
    )
}

/// A `u64` as the `bigint` in the same place of its own order: 0 is the
/// least one and `u64::MAX` the greatest. SQL can then compare two and add
/// one, which it can't with [`super::bits`], over the whole range, which
/// [`super::count`] doesn't have.
pub(crate) fn ordered(n: u64) -> i64 {
    (n ^ (1 << 63)) as i64
}

/// The `u64` [`ordered`] kept.
pub(crate) fn unordered(n: i64) -> u64 {
    n as u64 ^ (1 << 63)
}

/// A yes or no kept as 0 or 1, read back as `what`. Postgres has booleans.
#[cfg(feature = "sqlite")]
pub(crate) fn flag(n: i64, what: &'static str) -> Result<bool, Undecodable> {
    match n {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Undecodable(what)),
    }
}

/// A member's kind as the `kind` column keeps it: 0 a person, 1 an agent.
pub(crate) fn kind_column(kind: MemberKind) -> i64 {
    match kind {
        MemberKind::Person => 0,
        MemberKind::Agent => 1,
    }
}

/// The kind [`kind_column`] kept, strictly.
pub(crate) fn kind_of(n: i64) -> Result<MemberKind, Undecodable> {
    match n {
        0 => Ok(MemberKind::Person),
        1 => Ok(MemberKind::Agent),
        _ => Err(Undecodable("a member's kind")),
    }
}

fn json(of: &impl Serialize) -> String {
    serde_json::to_string(of).expect("strings, booleans and lists of them serialize")
}

fn parse<'a, T: Deserialize<'a>>(text: &'a str, what: &'static str) -> Result<T, Undecodable> {
    serde_json::from_str(text).map_err(|_| Undecodable(what))
}

/// The names of `roles` as a JSON list, in their order.
pub(crate) fn roles_text(roles: &BTreeSet<RoleName>) -> String {
    json(&role_names(roles))
}

/// The roles [`roles_text`] wrote.
pub(crate) fn roles_of(text: &str) -> Result<BTreeSet<RoleName>, Undecodable> {
    parse(text, "a list of roles").map(roles)
}

/// An attribute's value as JSON: a string, `true` or `false`.
pub(crate) fn value_text(value: &AttributeValue) -> String {
    json(&ValueFields::from(value))
}

/// The value [`value_text`] wrote.
pub(crate) fn value_of(text: &str) -> Result<AttributeValue, Undecodable> {
    parse::<ValueFields>(text, "a rule's value").map(Into::into)
}

/// An actor as JSON.
pub(crate) fn actor_text(actor: &WorkspaceActor) -> String {
    json(&match actor {
        WorkspaceActor::Person(who) => ActorFields::Person(who.into()),
        WorkspaceActor::Host(label) => ActorFields::Host(label.clone()),
    })
}

/// The actor [`actor_text`] wrote.
pub(crate) fn actor_of(text: &str) -> Result<WorkspaceActor, Undecodable> {
    Ok(match parse(text, "an actor")? {
        ActorFields::Person(who) => WorkspaceActor::Person(who.into()),
        ActorFields::Host(label) => WorkspaceActor::Host(label),
    })
}

/// A change of the history as JSON.
pub(crate) fn change_text(change: &WorkspaceChange) -> String {
    json(&ChangeFields::from(change))
}

/// The change [`change_text`] wrote.
pub(crate) fn change_of(text: &str) -> Result<WorkspaceChange, Undecodable> {
    parse::<ChangeFields>(text, "a change of a workspace").map(Into::into)
}

fn role_names(roles: &BTreeSet<RoleName>) -> Vec<String> {
    roles.iter().map(|r| r.as_str().to_owned()).collect()
}

fn roles(names: Vec<String>) -> BTreeSet<RoleName> {
    names.into_iter().map(RoleName::new).collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonFields {
    issuer: String,
    subject: String,
}

impl From<&WorkspacePerson> for PersonFields {
    fn from(who: &WorkspacePerson) -> Self {
        Self {
            issuer: who.issuer.as_str().to_owned(),
            subject: who.subject.as_str().to_owned(),
        }
    }
}

impl From<PersonFields> for WorkspacePerson {
    fn from(who: PersonFields) -> Self {
        Self {
            issuer: IssuerId::new(who.issuer),
            subject: SubjectId::new(who.subject),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum ActorFields {
    Person(PersonFields),
    Host(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFields {
    roles: Vec<String>,
    manage: bool,
}

impl From<&WorkspaceGrant> for GrantFields {
    fn from(grant: &WorkspaceGrant) -> Self {
        Self {
            roles: role_names(&grant.roles),
            manage: grant.manage,
        }
    }
}

impl From<GrantFields> for WorkspaceGrant {
    fn from(grant: GrantFields) -> Self {
        Self {
            roles: roles(grant.roles),
            manage: grant.manage,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KindFields {
    Person,
    Agent,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberFields {
    who: PersonFields,
    kind: KindFields,
    grant: GrantFields,
    label: String,
}

impl From<&WorkspaceMember> for MemberFields {
    fn from(member: &WorkspaceMember) -> Self {
        Self {
            who: (&member.who).into(),
            kind: match member.kind {
                MemberKind::Person => KindFields::Person,
                MemberKind::Agent => KindFields::Agent,
            },
            grant: (&member.grant).into(),
            label: member.label.clone(),
        }
    }
}

impl From<MemberFields> for WorkspaceMember {
    fn from(member: MemberFields) -> Self {
        Self {
            who: member.who.into(),
            kind: match member.kind {
                KindFields::Person => MemberKind::Person,
                KindFields::Agent => MemberKind::Agent,
            },
            grant: member.grant.into(),
            label: member.label,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum ValueFields {
    Bool(bool),
    Text(String),
}

impl From<&AttributeValue> for ValueFields {
    fn from(value: &AttributeValue) -> Self {
        match value {
            AttributeValue::Text(text) => Self::Text(text.clone()),
            AttributeValue::Bool(is) => Self::Bool(*is),
        }
    }
}

impl From<ValueFields> for AttributeValue {
    fn from(value: ValueFields) -> Self {
        match value {
            ValueFields::Text(text) => Self::Text(text),
            ValueFields::Bool(is) => Self::Bool(is),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFields {
    attribute: String,
    value: ValueFields,
    grant: GrantFields,
}

impl From<&WorkspaceRule> for RuleFields {
    fn from(rule: &WorkspaceRule) -> Self {
        Self {
            attribute: rule.attribute.as_str().to_owned(),
            value: (&rule.value).into(),
            grant: (&rule.grant).into(),
        }
    }
}

impl From<RuleFields> for WorkspaceRule {
    fn from(rule: RuleFields) -> Self {
        Self {
            attribute: AttributeName::new(rule.attribute),
            value: rule.value.into(),
            grant: rule.grant.into(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum ThroughFields {
    Host,
    Invitation(String),
    Offer(String),
}

/// A [`WorkspaceChange`], each kind under its own name.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum ChangeFields {
    Made(MemberFields),
    Deleted,
    Joined {
        member: MemberFields,
        through: ThroughFields,
    },
    GrantSet {
        who: PersonFields,
        from: GrantFields,
        to: GrantFields,
    },
    Removed(PersonFields),
    RuleSet(RuleFields),
    RuleRemoved(RuleFields),
    Blocked {
        who: PersonFields,
        label: String,
    },
    Unblocked(PersonFields),
    Invited {
        id: String,
        grant: GrantFields,
        label: String,
    },
    InvitationWithdrawn(String),
    Offered {
        id: String,
        to: PersonFields,
        grant: GrantFields,
        label: String,
        replaced: Option<String>,
    },
    OfferWithdrawn(String),
    OfferDeclined(String),
}

impl From<&WorkspaceChange> for ChangeFields {
    fn from(change: &WorkspaceChange) -> Self {
        match change {
            WorkspaceChange::Made(member) => Self::Made(member.into()),
            WorkspaceChange::Deleted => Self::Deleted,
            WorkspaceChange::Joined { member, through } => Self::Joined {
                member: member.into(),
                through: match through {
                    JoinedThrough::Host => ThroughFields::Host,
                    JoinedThrough::Invitation(id) => {
                        ThroughFields::Invitation(id.as_str().to_owned())
                    }
                    JoinedThrough::Offer(id) => ThroughFields::Offer(id.as_str().to_owned()),
                },
            },
            WorkspaceChange::GrantSet { who, from, to } => Self::GrantSet {
                who: who.into(),
                from: from.into(),
                to: to.into(),
            },
            WorkspaceChange::Removed(who) => Self::Removed(who.into()),
            WorkspaceChange::RuleSet(rule) => Self::RuleSet(rule.into()),
            WorkspaceChange::RuleRemoved(rule) => Self::RuleRemoved(rule.into()),
            WorkspaceChange::Blocked(WorkspaceBlock { who, label }) => Self::Blocked {
                who: who.into(),
                label: label.clone(),
            },
            WorkspaceChange::Unblocked(who) => Self::Unblocked(who.into()),
            WorkspaceChange::Invited { id, grant, label } => Self::Invited {
                id: id.as_str().to_owned(),
                grant: grant.into(),
                label: label.clone(),
            },
            WorkspaceChange::InvitationWithdrawn(id) => {
                Self::InvitationWithdrawn(id.as_str().to_owned())
            }
            WorkspaceChange::Offered {
                id,
                to,
                grant,
                label,
                replaced,
            } => Self::Offered {
                id: id.as_str().to_owned(),
                to: to.into(),
                grant: grant.into(),
                label: label.clone(),
                replaced: replaced.as_ref().map(|id| id.as_str().to_owned()),
            },
            WorkspaceChange::OfferWithdrawn(id) => Self::OfferWithdrawn(id.as_str().to_owned()),
            WorkspaceChange::OfferDeclined(id) => Self::OfferDeclined(id.as_str().to_owned()),
        }
    }
}

impl From<ChangeFields> for WorkspaceChange {
    fn from(change: ChangeFields) -> Self {
        match change {
            ChangeFields::Made(member) => Self::Made(member.into()),
            ChangeFields::Deleted => Self::Deleted,
            ChangeFields::Joined { member, through } => Self::Joined {
                member: member.into(),
                through: match through {
                    ThroughFields::Host => JoinedThrough::Host,
                    ThroughFields::Invitation(id) => {
                        JoinedThrough::Invitation(InvitationId::new(id))
                    }
                    ThroughFields::Offer(id) => JoinedThrough::Offer(OfferId::new(id)),
                },
            },
            ChangeFields::GrantSet { who, from, to } => Self::GrantSet {
                who: who.into(),
                from: from.into(),
                to: to.into(),
            },
            ChangeFields::Removed(who) => Self::Removed(who.into()),
            ChangeFields::RuleSet(rule) => Self::RuleSet(rule.into()),
            ChangeFields::RuleRemoved(rule) => Self::RuleRemoved(rule.into()),
            ChangeFields::Blocked { who, label } => Self::Blocked(WorkspaceBlock {
                who: who.into(),
                label,
            }),
            ChangeFields::Unblocked(who) => Self::Unblocked(who.into()),
            ChangeFields::Invited { id, grant, label } => Self::Invited {
                id: InvitationId::new(id),
                grant: grant.into(),
                label,
            },
            ChangeFields::InvitationWithdrawn(id) => {
                Self::InvitationWithdrawn(InvitationId::new(id))
            }
            ChangeFields::Offered {
                id,
                to,
                grant,
                label,
                replaced,
            } => Self::Offered {
                id: OfferId::new(id),
                to: to.into(),
                grant: grant.into(),
                label,
                replaced: replaced.map(OfferId::new),
            },
            ChangeFields::OfferWithdrawn(id) => Self::OfferWithdrawn(OfferId::new(id)),
            ChangeFields::OfferDeclined(id) => Self::OfferDeclined(OfferId::new(id)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `u64` comes back, two compare as their `bigint`s do, and one
    /// more is one more, up to the last.
    #[test]
    fn an_ordered_u64_keeps_its_order_and_its_next() {
        let half = 1 << 63;
        let cases = [0, 1, 42, half - 1, half, half + 1, u64::MAX - 1, u64::MAX];
        for a in cases {
            assert_eq!(unordered(ordered(a)), a);
            for b in cases {
                assert_eq!(ordered(a).cmp(&ordered(b)), a.cmp(&b), "{a} and {b}");
            }
            if a < u64::MAX {
                assert_eq!(ordered(a) + 1, ordered(a + 1), "{a}");
            }
        }
        assert_eq!((ordered(0), ordered(u64::MAX)), (i64::MIN, i64::MAX));
    }

    fn nameless() -> WorkspacePerson {
        WorkspacePerson {
            issuer: IssuerId::new(""),
            subject: SubjectId::new(""),
        }
    }

    /// The JSON the tables hold is read by later versions, so its words are
    /// written out here. A NUL is kept, and so is an empty id.
    #[test]
    fn an_actor_and_a_change_are_kept_in_these_words() {
        let host = WorkspaceActor::Host("j\0b".into());
        let person = WorkspaceActor::Person(nameless());
        for (actor, text) in [
            (host, r#"{"host":"j\u0000b"}"#),
            (person, r#"{"person":{"issuer":"","subject":""}}"#),
        ] {
            assert_eq!(actor_text(&actor), text);
            assert_eq!(actor_of(text).unwrap(), actor);
        }
        let grant = WorkspaceGrant {
            roles: BTreeSet::from([RoleName::new("b"), RoleName::new("a")]),
            manage: true,
        };
        let member = WorkspaceMember {
            who: nameless(),
            kind: MemberKind::Agent,
            grant,
            label: "Bøt".into(),
        };
        let joined = WorkspaceChange::Joined {
            member,
            through: JoinedThrough::Offer(OfferId::new("o")),
        };
        let text = concat!(
            r#"{"joined":{"member":{"who":{"issuer":"","subject":""},"kind":"agent","#,
            r#""grant":{"roles":["a","b"],"manage":true},"label":"Bøt"},"#,
            r#""through":{"offer":"o"}}}"#
        );
        assert_eq!(change_text(&joined), text);
        assert_eq!(change_of(text).unwrap(), joined);
        assert_eq!(change_text(&WorkspaceChange::Deleted), r#""deleted""#);
    }

    /// `true` and `"true"` are two values, and two rules.
    #[test]
    fn a_text_and_a_boolean_are_two_values() {
        let (text, flag) = (
            AttributeValue::Text("true".into()),
            AttributeValue::Bool(true),
        );
        for (value, kept) in [(&text, r#""true""#), (&flag, "true")] {
            assert_eq!(value_text(value), kept);
            assert_eq!(value_of(kept).unwrap(), *value);
        }
        let name = AttributeName::new("suspended");
        assert_ne!(rule_key(&name, &text), rule_key(&name, &flag));
    }

    /// Each of the five values of a receipt's key tells two receipts apart,
    /// and so does where one ends and the next begins. Everyone is not the
    /// person whose issuer and subject are both empty.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_receipt_has_a_key_of_its_own() {
        let on = |source: &str, id: &str| AttributeEvent {
            source: source.into(),
            id: id.into(),
        };
        let who = |issuer: &str, subject: &str| WorkspacePerson {
            issuer: IssuerId::new(issuer),
            subject: SubjectId::new(subject),
        };
        let keys = BTreeSet::from([
            receipt_key(&on("ab", "c"), Some(&who("d", "e"))),
            receipt_key(&on("a", "bc"), Some(&who("d", "e"))),
            receipt_key(&on("ab", ""), Some(&who("d", "e"))),
            receipt_key(&on("ab", "c"), Some(&who("de", ""))),
            receipt_key(&on("ab", "c"), Some(&who("", "de"))),
            receipt_key(&on("ab", "c"), Some(&nameless())),
            receipt_key(&on("ab", "c"), None),
        ]);
        assert_eq!(keys.len(), 7);
    }

    /// What this janiform doesn't know is refused, never dropped, and the
    /// error doesn't quote it.
    #[test]
    fn what_is_not_known_is_refused() {
        for bad in [
            r#"{"renamed":"x-secret"}"#,
            r#"{"invited":{"id":"i","grant":{"roles":[],"manage":false},"label":"","why":"x-secret"}}"#,
            r#"{"removed":{"issuer":"","subject":"","email":"x-secret"}}"#,
        ] {
            let e = change_of(bad).expect_err(bad);
            assert_eq!(e.0, "a change of a workspace");
        }
        assert!(actor_of(r#"{"robot":"x"}"#).is_err());
        assert!(value_of("7").is_err());
        assert!(kind_of(2).is_err());
        #[cfg(feature = "sqlite")]
        assert!(flag(-1, "a flag").is_err());
    }
}
