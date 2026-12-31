//! What the contract suite can't see of workspaces, because it can't set a
//! store's clock or give a name of the wrong form: the exact end of an
//! invitation, an offer and an event's receipt, seven days after each was
//! made (ADR-0030 D133, D140), and which names a workspace can have (D128).
#![cfg(feature = "workspaces")]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::*;

/// Seven days, spelled out apart from the constants under test.
const WEEK: Duration = Duration::from_secs(604_800);
const NANO: Duration = Duration::from_nanos(1);

fn person(subject: &str) -> WorkspacePerson {
    WorkspacePerson {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(subject),
    }
}

const HOST: Actor = Actor::Host("test");

/// A store with one workspace, `w`, and its clock.
async fn with_a_workspace() -> (MemoryWorkspaceStore, Arc<ManualClock>) {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    let clock = Arc::new(ManualClock::new(t0));
    let store = MemoryWorkspaceStore::new(clock.clone());
    let made = store
        .create(
            NewWorkspace {
                workspace: Workspace {
                    id: WorkspaceId::new("w"),
                    name: WorkspaceName::new("work").unwrap(),
                    title: "Work".into(),
                },
                manager: person("alice"),
                roles: BTreeSet::new(),
                label: "Alice".into(),
            },
            HOST,
        )
        .await;
    assert_eq!(made.unwrap(), WorkspaceCreate::Created);
    (store, clock)
}

#[test]
fn what_janiform_passes_lasts_seven_days() {
    assert_eq!(INVITATION_LIFETIME, WEEK);
    assert_eq!(EVENT_RECEIPT_LIFETIME, WEEK);
}

/// An invitation and an offer work until just before seven days have
/// passed, and not at seven days.
#[tokio::test]
async fn an_invitation_and_an_offer_end_at_seven_days() {
    for (passed, works) in [(WEEK - NANO, true), (WEEK, false)] {
        let (store, clock) = with_a_workspace().await;
        let digest = InvitationDigest::of("secret");
        let invited = store
            .invite(
                NewInvitation {
                    id: InvitationId::new("i"),
                    digest,
                    workspace: WorkspaceId::new("w"),
                    grant: WorkspaceGrant::default(),
                    label: "Bob".into(),
                    lifetime: INVITATION_LIFETIME,
                },
                HOST,
            )
            .await;
        assert_eq!(invited.unwrap(), InvitationPut::Invited);
        let offered = store
            .make_offer(
                NewOffer {
                    id: OfferId::new("o"),
                    workspace: WorkspaceId::new("w"),
                    to: person("carol"),
                    grant: WorkspaceGrant::default(),
                    label: "Carol".into(),
                    message: None,
                    lifetime: INVITATION_LIFETIME,
                },
                HOST,
            )
            .await;
        assert_eq!(offered.unwrap(), OfferPut::Offered { replaced: None });

        clock.advance(passed);
        let by_link = store.accept_invitation(digest, person("bob")).await;
        let by_offer = store
            .accept_offer(OfferId::new("o"), person("carol"), MemberKind::Person)
            .await;
        for got in [by_link.unwrap(), by_offer.unwrap()] {
            if works {
                assert!(matches!(got, WorkspaceJoin::Joined(_)), "{got:?}");
            } else {
                assert_eq!(got, WorkspaceJoin::Gone, "after {passed:?}");
            }
        }
    }
}

/// An event is a repeat until just before seven days have passed. At seven
/// days it is a new one. A repeat in between doesn't lengthen its receipt,
/// and a later event doesn't shorten it.
#[tokio::test]
async fn an_events_receipt_ends_at_seven_days() {
    use AttributesChange::{Applied, Repeat};
    let (store, clock) = with_a_workspace().await;
    let send = async |id: &str| {
        let receipt = EventReceipt {
            event: AttributeEvent {
                source: "directory".into(),
                id: id.into(),
            },
            lifetime: EVENT_RECEIPT_LIFETIME,
        };
        let sent = store.move_generation(person("bob"), Some(receipt));
        sent.await.unwrap()
    };
    assert_eq!(send("a").await, Applied);
    clock.advance(WEEK - NANO);
    assert_eq!(send("b").await, Applied);
    assert_eq!(send("a").await, Repeat);
    clock.advance(NANO);
    assert_eq!(send("a").await, Applied);
    assert_eq!(send("b").await, Repeat);
}

/// A lifetime past the clock's range fails the call, and leaves neither the
/// change nor a receipt.
#[tokio::test]
async fn a_receipt_that_cannot_end_fails_and_changes_nothing() {
    let (store, _) = with_a_workspace().await;
    let receipt = |lifetime| {
        Some(EventReceipt {
            event: AttributeEvent {
                source: "directory".into(),
                id: "a".into(),
            },
            lifetime,
        })
    };
    let bob = person("bob");
    let sent = store.move_generation(bob.clone(), receipt(Duration::MAX));
    assert!(sent.await.is_err());
    assert_eq!(
        store.freshness(bob.clone()).await.unwrap(),
        AttributeFreshness::default()
    );
    let sent = store.move_generation(bob, receipt(WEEK)).await;
    assert_eq!(sent.unwrap(), AttributesChange::Applied);
}

#[test]
fn a_workspace_name_is_one_plain_path_segment() {
    let longest = "a".repeat(63);
    for good in ["a", "7", "work", "book-club", "a--b", &longest] {
        assert_eq!(WorkspaceName::new(good).unwrap().as_str(), good);
    }
    let too_long = "a".repeat(64);
    for bad in [
        "",
        "-",
        "-work",
        "work-",
        "Work",
        "my work",
        "a/b",
        "..",
        "a.b",
        "a%2fb",
        "wörk",
        "w\u{43e}rk",
        "work\0",
        "work\n",
        "a_b",
        &too_long,
    ] {
        assert_eq!(WorkspaceName::new(bad), Err(WorkspaceNameError), "{bad:?}");
    }
}

/// The store's own `Debug` shows how much it holds, and nobody.
#[tokio::test]
async fn the_memory_stores_debug_names_nobody() {
    let (store, _) = with_a_workspace().await;
    let shown = format!("{store:?}");
    assert!(shown.contains("workspaces: 1"), "{shown}");
    assert!(!shown.to_lowercase().contains("alice"), "{shown}");
}
