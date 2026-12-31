//! The workspace store's model test (ADR-0030, "What proves it"), for any
//! `WorkspaceStore`: [`agrees_with_the_model`] drives the store and the
//! model's `Store` (`janiform-workspace-model`) with the same random calls
//! and clock ticks on one workspace, and compares every answer and, after
//! every step, what the store holds. A step is one call, two calls polled
//! together on one task, or a tick. A race is answered as one order of its
//! two calls, since each is one step; only a store that yields inside a call
//! is really raced.
//!
//! It is written against janiform's public API, so that a unit test of the
//! crate can include it for a store whose test clock is reachable only
//! there, as `tests/common/pending_model.rs` is.
//!
//! # The mapping
//!
//! The model never calls janiform (ADR-0003); this file maps one onto the
//! other.
//! - Each sequence has a workspace of its own, so one store serves them all,
//!   and ids are given a prefix that no other sequence uses.
//! - `Person(n)` is the subject `person-n` at `https://idp.test`, and a role
//!   `n` is `role-n`.
//! - A tick is one second on the store's `ManualClock`.
//! - A `Place` with an id below [`FIRST_OFFER`] is an invitation, and one
//!   from it on is an offer.
//! - The model's one rule is `team` is `Engineering`, giving `role-9`.
//! - What the store holds is read through `roster`, `access` for each
//!   person, `offers_to` for each person, and the newest rows of the
//!   history. The rows matter: when an invitation is accepted while its
//!   maker is removed, only their order shows whether the guest came in
//!   first.
#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::*;
use janiform_workspace_model::{Call, Grant, Id, Kind, Person, Place, Said, Store, Tick};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestError, TestRunner};

/// People: the one who made the workspace, and three more.
const PEOPLE: u8 = 4;

/// The ids of invitations are below this, and those of offers are not.
const FIRST_OFFER: Id = 2;

/// Invitations and offers a sequence names.
const PLACES: Id = 5;

/// One model tick on the clock.
const TICK: Duration = Duration::from_secs(1);

/// Sequences per run.
const CASES: u32 = 512;

/// The most parts in a sequence: a part is one step, or the three to
/// five of [`place_story`].
const PARTS: usize = 40;

/// One step of a sequence.
#[derive(Debug, Clone, Copy)]
pub enum Step {
    /// The clock moves one tick.
    Tick,
    /// One call.
    One(Call),
    /// Two calls polled together on one task.
    Both(Call, Call),
}

fn person() -> impl Strategy<Value = Person> {
    (0..PEOPLE).prop_map(Person)
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![3 => Just(Kind::Person), 1 => Just(Kind::Agent)]
}

fn grant() -> impl Strategy<Value = Grant> {
    (0..2u8, any::<bool>()).prop_map(|(role, manage)| Grant { role, manage })
}

fn make() -> impl Strategy<Value = Call> {
    let maker = prop_oneof![4 => person().prop_map(Some), 1 => Just(None)];
    (0..PLACES, maker, person(), grant(), 0..4u8).prop_map(|(id, maker, to, grant, life)| {
        Call::Make {
            id,
            maker,
            to: (id >= FIRST_OFFER).then_some(to),
            grant,
            life,
        }
    })
}

fn accept() -> impl Strategy<Value = Call> {
    (0..PLACES, person(), kind()).prop_map(|(id, who, kind)| {
        if id < FIRST_OFFER {
            Call::AcceptInvitation(id, who)
        } else {
            Call::AcceptOffer(id, who, kind)
        }
    })
}

/// A call that can take `Manage` from someone.
fn loss() -> impl Strategy<Value = Call> {
    prop_oneof![
        person().prop_map(Call::Remove),
        person().prop_map(Call::Block),
        (person(), grant()).prop_map(|(who, grant)| Call::SetGrant(who, grant)),
    ]
}

fn call() -> impl Strategy<Value = Call> {
    prop_oneof![
        6 => (person(), kind(), grant()).prop_map(|(p, k, g)| Call::Add(p, k, g)),
        8 => loss(),
        4 => person().prop_map(Call::Unblock),
        8 => make(),
        8 => accept(),
        2 => (0..PLACES).prop_map(Call::Withdraw),
        2 => (FIRST_OFFER..PLACES, person()).prop_map(|(id, who)| Call::Decline(id, who)),
        2 => any::<bool>().prop_map(|manage| Call::SetRule { manage }),
        2 => Just(Call::RemoveRule),
        3 => person().prop_map(Call::Show),
        1 => person().prop_map(Call::Hide),
        1 => prop::bool::weighted(0.2).prop_map(|really| {
            if really { Call::Delete } else { Call::RemoveRule }
        }),
    ]
}

/// Two calls at once: most often ones that a split step would lose.
fn race() -> impl Strategy<Value = Step> {
    prop_oneof![
        2 => (loss(), loss()),
        2 => (accept(), accept()),
        3 => (accept(), loss()),
        1 => (call(), call()),
    ]
    .prop_map(|(x, y)| Step::Both(x, y))
}

/// A second manager makes an invitation or an offer, and then one of the
/// things happens that decide whether it is still good. Calls made one by
/// one seldom name the same people and the same place, so they come to
/// these too seldom.
fn place_story() -> impl Strategy<Value = Vec<Step>> {
    let people = Just([1, 2, 3].map(Person)).prop_shuffle();
    let id = (0..PLACES, 1..PLACES - FIRST_OFFER);
    (people, id, grant(), loss_of(), 0..15u8).prop_map(
        |([maker, guest, other], (id, on), grant, loss, end)| {
            let offers = PLACES - FIRST_OFFER;
            let make = |id| Call::Make {
                id,
                maker: Some(maker),
                to: (id >= FIRST_OFFER).then_some(guest),
                grant,
                life: 3,
            };
            let accept = |id, who| {
                if id < FIRST_OFFER {
                    Call::AcceptInvitation(id, who)
                } else {
                    Call::AcceptOffer(id, who, Kind::Person)
                }
            };
            let manager = Grant {
                role: 0,
                manage: true,
            };
            let mut story = vec![
                Step::One(Call::Add(maker, Kind::Person, manager)),
                Step::One(make(id)),
            ];
            story.extend(match end {
                0..=2 => vec![Step::Both(accept(id, guest), loss(maker))],
                3..=5 => vec![Step::One(loss(maker)), Step::One(accept(id, guest))],
                6..=8 => {
                    // An offer is to one person, who accepts it twice.
                    let again = if id < FIRST_OFFER { other } else { guest };
                    vec![Step::Both(accept(id, guest), accept(id, again))]
                }
                // Seldom, since little can happen after it.
                9 => vec![Step::One(Call::Delete), Step::One(accept(id, guest))],
                10 | 11 => {
                    let offer = id.max(FIRST_OFFER);
                    vec![
                        Step::One(make(offer)),
                        Step::One(Call::Add(guest, Kind::Person, grant)),
                        Step::Both(Call::Remove(guest), accept(offer, guest)),
                    ]
                }
                _ => {
                    let first = id.max(FIRST_OFFER);
                    let second = FIRST_OFFER + (first - FIRST_OFFER + on) % offers;
                    vec![Step::One(make(first)), Step::One(make(second))]
                }
            });
            story
        },
    )
}

/// How someone loses `Manage`.
fn loss_of() -> impl Strategy<Value = fn(Person) -> Call> {
    let reader = |who| {
        let grant = Grant {
            role: 1,
            manage: false,
        };
        Call::SetGrant(who, grant)
    };
    prop::sample::select(vec![
        Call::Remove as fn(Person) -> Call,
        Call::Block,
        reader,
    ])
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let part = prop_oneof![
        2 => Just(vec![Step::Tick]),
        12 => call().prop_map(|call| vec![Step::One(call)]),
        4 => race().prop_map(|both| vec![both]),
        2 => place_story(),
    ];
    prop::collection::vec(part, 1..=PARTS).prop_map(|parts| parts.concat())
}

fn who(p: Person) -> WorkspacePerson {
    WorkspacePerson {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(format!("person-{}", p.0)),
    }
}

fn given(g: Grant) -> WorkspaceGrant {
    WorkspaceGrant {
        roles: BTreeSet::from([RoleName::new(format!("role-{}", g.role))]),
        manage: g.manage,
    }
}

fn member_kind(kind: Kind) -> MemberKind {
    match kind {
        Kind::Person => MemberKind::Person,
        Kind::Agent => MemberKind::Agent,
    }
}

const HOST: &str = "model-host";

fn maker(p: Option<Person>) -> Actor {
    match p {
        None => Actor::Host(HOST),
        Some(p) => {
            let WorkspacePerson { issuer, subject } = who(p);
            Actor::Person(Principal {
                issuer,
                subject,
                session: None,
            })
        }
    }
}

fn team(manage: bool) -> WorkspaceRule {
    WorkspaceRule {
        attribute: AttributeName::new("team"),
        value: AttributeValue::Text("Engineering".into()),
        grant: given(Grant { role: 9, manage }),
    }
}

/// A sequence's workspace in the store under test.
struct Subject {
    store: Arc<dyn WorkspaceStore>,
    /// The number no other sequence has.
    run: u64,
    /// The clock at the sequence's tick 0.
    start: SystemTime,
}

type Failed = Result<Said, WorkspaceStoreError>;

impl Subject {
    fn at(&self) -> WorkspaceId {
        WorkspaceId::new(format!("id-{}", self.run))
    }

    fn name(&self) -> WorkspaceName {
        WorkspaceName::new(format!("run-{}", self.run)).expect("a plain name")
    }

    fn id(&self, id: Id) -> String {
        format!("{}-{id}", self.run)
    }

    async fn create(&self) -> Result<(), TestCaseError> {
        let new = NewWorkspace {
            workspace: Workspace {
                id: self.at(),
                name: self.name(),
                title: String::new(),
            },
            manager: who(Person(0)),
            roles: BTreeSet::from([RoleName::new("role-0")]),
            label: String::new(),
        };
        let got = self.store.create(new, maker(Some(Person(0)))).await;
        let got = got.map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(got, WorkspaceCreate::Created);
        Ok(())
    }

    /// Makes `call` on the store: its answer, in the model's words.
    async fn ask(&self, call: Call) -> Failed {
        let (s, at) = (&self.store, self.at());
        let by = || maker(Some(Person(0)));
        Ok(match call {
            Call::Add(p, kind, grant) => {
                let new = WorkspaceMember {
                    who: who(p),
                    kind: member_kind(kind),
                    grant: given(grant),
                    label: String::new(),
                };
                match s.add_member(at, new, HOST).await? {
                    MemberAdd::Added => Said::Done,
                    MemberAdd::AlreadyMember => Said::AlreadyMember,
                    MemberAdd::Blocked => Said::Blocked,
                    MemberAdd::NoWorkspace => Said::NoWorkspace,
                }
            }
            Call::SetGrant(p, grant) => match s.set_grant(at, who(p), given(grant), by()).await? {
                GrantSet::Changed => Said::Done,
                GrantSet::Unchanged => Said::Unchanged,
                GrantSet::NotAMember => Said::NotAMember,
                GrantSet::LastManager => Said::LastManager,
                GrantSet::NoWorkspace => Said::NoWorkspace,
            },
            Call::Remove(p) => match s.remove_member(at, who(p), by()).await? {
                MemberRemove::Removed => Said::Done,
                MemberRemove::NotAMember => Said::NotAMember,
                MemberRemove::LastManager => Said::LastManager,
                MemberRemove::NoWorkspace => Said::NoWorkspace,
            },
            Call::SetRule { manage } => match s.set_rule(at, team(manage), by()).await? {
                RuleSet::Set => Said::Done,
                RuleSet::Unchanged => Said::Unchanged,
                RuleSet::GivesManage => Said::GivesManage,
                RuleSet::NoWorkspace => Said::NoWorkspace,
            },
            Call::RemoveRule => {
                let rule = team(false);
                match s.remove_rule(at, rule.attribute, rule.value, by()).await? {
                    RuleRemove::Removed => Said::Done,
                    RuleRemove::NoRule => Said::NoRule,
                    RuleRemove::NoWorkspace => Said::NoWorkspace,
                }
            }
            Call::Block(p) => {
                let block = WorkspaceBlock {
                    who: who(p),
                    label: String::new(),
                };
                match s.block(at, block, by()).await? {
                    MemberBlock::Blocked => Said::Done,
                    MemberBlock::AlreadyBlocked => Said::AlreadyBlocked,
                    MemberBlock::LastManager => Said::LastManager,
                    MemberBlock::NoWorkspace => Said::NoWorkspace,
                }
            }
            Call::Unblock(p) => match s.unblock(at, who(p), by()).await? {
                MemberUnblock::Unblocked => Said::Done,
                MemberUnblock::NotBlocked => Said::NotBlocked,
                MemberUnblock::NoWorkspace => Said::NoWorkspace,
            },
            Call::Make {
                id,
                maker: by,
                to,
                grant,
                life,
            } => self.make(id, by, to, grant, TICK * u32::from(life)).await?,
            Call::AcceptInvitation(id, p) => {
                let digest = InvitationDigest::of(&self.id(id));
                self.joined(s.accept_invitation(digest, who(p)).await?)
            }
            Call::AcceptOffer(id, p, kind) => {
                let id = OfferId::new(self.id(id));
                self.joined(s.accept_offer(id, who(p), member_kind(kind)).await?)
            }
            Call::Withdraw(id) => {
                let named = self.id(id);
                withdrawn(if id < FIRST_OFFER {
                    let id = InvitationId::new(named);
                    s.withdraw_invitation(at, id, by()).await?
                } else {
                    s.withdraw_offer(at, OfferId::new(named), by()).await?
                })
            }
            Call::Decline(id, p) => {
                withdrawn(s.decline_offer(OfferId::new(self.id(id)), who(p)).await?)
            }
            Call::Show(p) => match s.show_in_searches(at, who(p)).await? {
                SearchShow::Shown => Said::Done,
                SearchShow::NoWayIn => Said::NoWayIn,
                SearchShow::NoWorkspace => Said::NoWorkspace,
            },
            Call::Hide(p) => {
                s.hide_from_searches(at, who(p)).await?;
                Said::Done
            }
            Call::Delete => match s.delete(at, by()).await? {
                WorkspaceDelete::Deleted => Said::Done,
                WorkspaceDelete::NoWorkspace => Said::NoWorkspace,
            },
        })
    }

    async fn make(
        &self,
        id: Id,
        by: Option<Person>,
        to: Option<Person>,
        grant: Grant,
        lifetime: Duration,
    ) -> Failed {
        let (workspace, grant, label) = (self.at(), given(grant), String::new());
        let named = self.id(id);
        let Some(to) = to else {
            let new = NewInvitation {
                digest: InvitationDigest::of(&named),
                id: InvitationId::new(named),
                workspace,
                grant,
                label,
                lifetime,
            };
            return Ok(match self.store.invite(new, maker(by)).await? {
                InvitationPut::Invited => Said::Done,
                InvitationPut::MakerCannotManage => Said::MakerCannotManage,
                InvitationPut::Exists => Said::Exists,
                InvitationPut::NoWorkspace => Said::NoWorkspace,
                InvitationPut::TooLong => panic!("{lifetime:?} is too long"),
            });
        };
        let new = NewOffer {
            id: OfferId::new(named),
            workspace,
            to: who(to),
            grant,
            label,
            message: None,
            lifetime,
        };
        Ok(match self.store.make_offer(new, maker(by)).await? {
            OfferPut::Offered { replaced: None } => Said::Done,
            OfferPut::Offered {
                replaced: Some(old),
            } => {
                let ours = (FIRST_OFFER..PLACES).find(|id| self.id(*id) == old.as_str());
                Said::Replaced(ours.unwrap_or_else(|| panic!("replaced {old:?}")))
            }
            OfferPut::MakerCannotManage => Said::MakerCannotManage,
            OfferPut::Blocked => Said::Blocked,
            OfferPut::AlreadyMember => Said::AlreadyMember,
            OfferPut::Exists => Said::Exists,
            OfferPut::NoWorkspace => Said::NoWorkspace,
            OfferPut::TooLong => panic!("{lifetime:?} is too long"),
        })
    }

    fn joined(&self, join: WorkspaceJoin) -> Said {
        match join {
            WorkspaceJoin::Joined(workspace) => {
                assert_eq!(workspace.id, self.at(), "joined another workspace");
                Said::Done
            }
            WorkspaceJoin::Gone => Said::Gone,
            WorkspaceJoin::MakerCannotManage => Said::MakerCannotManage,
            WorkspaceJoin::Blocked => Said::Blocked,
            WorkspaceJoin::AlreadyMember => Said::AlreadyMember,
        }
    }
}

fn withdrawn(answer: Withdraw) -> Said {
    match answer {
        Withdraw::Withdrawn => Said::Done,
        Withdraw::Gone => Said::Gone,
    }
}

/// The model's store at its `now`, and how the history has gone.
#[derive(Debug, Clone)]
struct Oracle {
    now: Tick,
    store: Store,
    rows: u64,
    /// What the newest two rows are, newest last.
    newest: [&'static str; 2],
}

impl Oracle {
    fn new() -> Self {
        Self {
            now: 0,
            store: Store::made(),
            rows: 1,
            newest: ["", "made"],
        }
    }

    fn apply(&mut self, call: Call) -> Said {
        let said = self.store.apply(call, self.now, None);
        if let (Said::Done | Said::Replaced(_), Some(row)) = (said, row_of(call)) {
            self.rows += 1;
            self.newest = [self.newest[1], row];
        }
        said
    }

    /// What the store should hold.
    fn seen(&self, subject: &Subject) -> Seen {
        let s = &self.store;
        let places = |offers: bool| {
            let live = s.places.iter().filter(|(_, p)| self.now < p.expires);
            let named = live.filter(|(id, _)| (**id >= FIRST_OFFER) == offers);
            named.map(|(id, p)| self.place(subject, *id, p)).collect()
        };
        let people = (0..PEOPLE).map(Person);
        Seen {
            roster: s.live.then(|| Roster {
                members: s
                    .members
                    .iter()
                    .map(|(p, m)| (who(*p), member_kind(m.kind), given(m.grant)))
                    .collect(),
                blocks: s.blocked.iter().map(|p| who(*p)).collect(),
                ruled: s.ruled,
                invitations: places(false),
                offers: places(true),
            }),
            stands: people
                .clone()
                .map(|p| match (s.live, s.blocked.contains(&p)) {
                    (false, _) => Stands::Nowhere,
                    (true, true) => Stands::Blocked,
                    (true, false) => Stands::Open {
                        member: s.members.contains_key(&p),
                        ruled: s.ruled,
                        shown: s.shown.contains(&p),
                    },
                })
                .collect(),
            offered: people
                .map(|p| {
                    let open = !s.blocked.contains(&p) && !s.members.contains_key(&p);
                    let live = s.places.iter().filter(|(_, o)| {
                        open && self.now < o.expires && o.to == Some(p) && s.may_let_in(o.maker)
                    });
                    live.map(|(id, _)| subject.id(*id)).collect()
                })
                .collect(),
            rows: self.rows,
            newest: self.newest,
        }
    }

    fn place(&self, subject: &Subject, id: Id, p: &Place) -> Waiting {
        Waiting {
            id: subject.id(id),
            to: p.to.map(who),
            grant: given(p.grant),
            made_by: (&maker(p.maker)).into(),
            expires_at: subject.start + TICK * u32::from(p.expires),
        }
    }
}

/// The history row a call writes if it is done, if it writes one.
fn row_of(call: Call) -> Option<&'static str> {
    Some(match call {
        Call::Add(..) => "added",
        Call::SetGrant(..) => "grant set",
        Call::Remove(_) => "removed",
        Call::SetRule { .. } => "rule set",
        Call::RemoveRule => "rule removed",
        Call::Block(_) => "blocked",
        Call::Unblock(_) => "unblocked",
        Call::Make { to: None, .. } => "invited",
        Call::Make { to: Some(_), .. } => "offered",
        Call::AcceptInvitation(..) => "invitation used",
        Call::AcceptOffer(..) => "offer accepted",
        Call::Withdraw(id) if id < FIRST_OFFER => "invitation withdrawn",
        Call::Withdraw(_) => "offer withdrawn",
        Call::Decline(..) => "offer declined",
        Call::Delete => "deleted",
        Call::Show(_) | Call::Hide(_) => return None,
    })
}

fn row_name(change: &WorkspaceChange) -> &'static str {
    match change {
        WorkspaceChange::Made(_) => "made",
        WorkspaceChange::Deleted => "deleted",
        WorkspaceChange::Joined { through, .. } => match through {
            JoinedThrough::Host => "added",
            JoinedThrough::Invitation(_) => "invitation used",
            JoinedThrough::Offer(_) => "offer accepted",
        },
        WorkspaceChange::GrantSet { .. } => "grant set",
        WorkspaceChange::Removed(_) => "removed",
        WorkspaceChange::RuleSet(_) => "rule set",
        WorkspaceChange::RuleRemoved(_) => "rule removed",
        WorkspaceChange::Blocked(_) => "blocked",
        WorkspaceChange::Unblocked(_) => "unblocked",
        WorkspaceChange::Invited { .. } => "invited",
        WorkspaceChange::InvitationWithdrawn(_) => "invitation withdrawn",
        WorkspaceChange::Offered { .. } => "offered",
        WorkspaceChange::OfferWithdrawn(_) => "offer withdrawn",
        WorkspaceChange::OfferDeclined(_) => "offer declined",
    }
}

/// An invitation or an offer that waits, as either side tells it.
#[derive(Debug, Clone, PartialEq)]
struct Waiting {
    id: String,
    to: Option<WorkspacePerson>,
    grant: WorkspaceGrant,
    made_by: WorkspaceActor,
    expires_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq)]
struct Roster {
    members: Vec<(WorkspacePerson, MemberKind, WorkspaceGrant)>,
    blocks: Vec<WorkspacePerson>,
    ruled: bool,
    invitations: Vec<Waiting>,
    offers: Vec<Waiting>,
}

#[derive(Debug, Clone, PartialEq)]
enum Stands {
    Nowhere,
    Blocked,
    Open {
        member: bool,
        ruled: bool,
        shown: bool,
    },
}

/// What can be seen of the workspace, each list in the order of its ids.
#[derive(Debug, Clone, PartialEq)]
struct Seen {
    roster: Option<Roster>,
    stands: Vec<Stands>,
    offered: Vec<Vec<String>>,
    rows: u64,
    newest: [&'static str; 2],
}

/// Reads what the store holds.
async fn look(subject: &Subject) -> Result<Seen, WorkspaceStoreError> {
    let s = &subject.store;
    let roster = s.roster(subject.at()).await?.map(|r| {
        let mut members: Vec<_> = r
            .members
            .into_iter()
            .map(|m| (m.who, m.kind, m.grant))
            .collect();
        members.sort_by(|a, b| a.0.subject.as_str().cmp(b.0.subject.as_str()));
        let mut blocks: Vec<_> = r.blocks.into_iter().map(|b| b.who).collect();
        blocks.sort_by(|a, b| a.subject.as_str().cmp(b.subject.as_str()));
        let mut invitations: Vec<_> = r
            .invitations
            .into_iter()
            .map(|i| Waiting {
                id: i.id.as_str().into(),
                to: None,
                grant: i.grant,
                made_by: i.made_by,
                expires_at: i.expires_at,
            })
            .collect();
        invitations.sort_by(|a, b| a.id.cmp(&b.id));
        let mut offers: Vec<_> = r
            .offers
            .into_iter()
            .map(|o| Waiting {
                id: o.id.as_str().into(),
                to: Some(o.to),
                grant: o.grant,
                made_by: o.made_by,
                expires_at: o.expires_at,
            })
            .collect();
        offers.sort_by(|a, b| a.id.cmp(&b.id));
        Roster {
            members,
            blocks,
            ruled: !r.rules.is_empty(),
            invitations,
            offers,
        }
    });
    let (mut stands, mut offered) = (Vec::new(), Vec::new());
    for p in (0..PEOPLE).map(Person) {
        let access = s.access(subject.name(), who(p)).await?;
        stands.push(match access.standing {
            WorkspaceStanding::NoWorkspace => Stands::Nowhere,
            WorkspaceStanding::Blocked(_) => Stands::Blocked,
            WorkspaceStanding::Open {
                member,
                rules,
                in_searches,
                ..
            } => Stands::Open {
                member: member.is_some(),
                ruled: !rules.is_empty(),
                shown: in_searches,
            },
        });
        let mut ids: Vec<String> = s
            .offers_to(who(p))
            .await?
            .into_iter()
            .filter(|(w, _)| w.id == subject.at())
            .map(|(_, o)| o.id.as_str().into())
            .collect();
        ids.sort();
        offered.push(ids);
    }
    let rows = s.history(subject.at(), None, 2).await?;
    let nth = |n: usize| rows.get(n).map_or("", |r| row_name(&r.change));
    Ok(Seen {
        roster,
        stands,
        offered,
        rows: rows.first().map_or(0, |r| r.seq),
        newest: [nth(1), nth(0)],
    })
}

fn failed(e: WorkspaceStoreError) -> TestCaseError {
    TestCaseError::fail(format!("the store failed: {e}"))
}

/// Runs `steps` against `store`, whose clock is `clock`, and the model, on
/// a workspace of their own.
async fn run(
    store: Arc<dyn WorkspaceStore>,
    clock: Arc<ManualClock>,
    run: u64,
    steps: Vec<Step>,
) -> Result<(), TestCaseError> {
    let subject = Subject {
        store,
        run,
        start: clock.now(),
    };
    subject.create().await?;
    let mut oracle = Oracle::new();
    for (i, step) in steps.into_iter().enumerate() {
        let fits = match step {
            Step::Tick => {
                clock.advance(TICK);
                oracle.now += 1;
                vec![oracle]
            }
            Step::One(call) => {
                let got = subject.ask(call).await.map_err(failed)?;
                let want = oracle.apply(call);
                prop_assert_eq!(got, want, "step {}, {:?}", i, call);
                vec![oracle]
            }
            Step::Both(x, y) => {
                let (a, b) = tokio::join!(subject.ask(x), subject.ask(y));
                let got = (a.map_err(failed)?, b.map_err(failed)?);
                let mut x_first = oracle.clone();
                let a = x_first.apply(x);
                let in_order = (a, x_first.apply(y));
                let mut y_first = oracle;
                let b = y_first.apply(y);
                let reversed = (y_first.apply(x), b);
                let mut fits = Vec::new();
                if in_order == got {
                    fits.push(x_first);
                }
                if reversed == got {
                    fits.push(y_first);
                }
                prop_assert!(
                    !fits.is_empty(),
                    "step {}, {:?} and {:?} at once answered {:?}, which neither order gives",
                    i,
                    x,
                    y,
                    got
                );
                fits
            }
        };
        let seen = look(&subject).await.map_err(failed)?;
        let Some(next) = fits.iter().find(|o| o.seen(&subject) == seen) else {
            return Err(TestCaseError::fail(format!(
                "after step {i}, {step:?}, the store holds {seen:?}; the model {:?}",
                fits[0].seen(&subject)
            )));
        };
        oracle = next.clone();
    }
    Ok(())
}

/// Runs the model test against `store`, on `rt`: every generated sequence,
/// each on a workspace of its own, with every answer and what is held after
/// every step compared with the model's. `Err` holds the shrunk sequence the
/// store failed on, and why.
///
/// `store` reads `clock`, and nothing else, for its time; the test only
/// advances it. `rt` is the runtime the store was opened on, if it needs
/// one; call this from a plain `#[test]`, not from inside a runtime.
pub fn agrees_with_the_model(
    rt: &tokio::runtime::Runtime,
    store: Arc<dyn WorkspaceStore>,
    clock: Arc<ManualClock>,
) -> Result<(), TestError<Vec<Step>>> {
    agrees_with_the_model_in(rt, store, clock, CASES)
}

/// [`agrees_with_the_model`] over `cases` sequences in place of its 512: for
/// a store whose every call is a transaction on a file, which the read after
/// each step makes ten times over.
pub fn agrees_with_the_model_in(
    rt: &tokio::runtime::Runtime,
    store: Arc<dyn WorkspaceStore>,
    clock: Arc<ManualClock>,
    cases: u32,
) -> Result<(), TestError<Vec<Step>>> {
    let mut runner = TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let runs = AtomicU64::new(0);
    runner
        .run(&steps(), |steps| {
            let n = runs.fetch_add(1, Ordering::Relaxed);
            rt.block_on(run(store.clone(), clock.clone(), n, steps))
        })
        .map(|_| ())
}
