//! The contract's race on the revocation list's cursor (invariant 51;
//! increment 6). Writers through both handles write entries of every kind
//! (a token's, a subject's, and grant entries from `revoke_grant` and
//! `revoke_client`) while a poller on each handle reads the list as an
//! instance's refresher does, each poll from the cursor the last one
//! answered. Once every writer has answered, one more poll from each
//! poller's cursor must leave it having read every entry written: a
//! cursor that passed an entry before that entry could be read has lost
//! it for good. A store that numbers entries from a sequence, handed out
//! in one order and committed in another, fails it; so does a cursor that
//! skips.
//!
//! The writers go in [`GROUPS`] groups, the calls of each group at once.
//! A group starts only once each poller has finished a poll it began
//! after the group before had answered, so a chain cannot read every
//! entry in one poll and race nothing, however fast the store: each chain
//! must read entries in at least one poll per group, and the case fails if
//! it did not.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::{active, at, join_all, ok, yield_once, Outcome, OWN, T0};
use crate::grants::{GrantId, GrantStore, GrantStoreError, Revocation, RevocationCursor};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// How many access token revocations race, how many service subjects,
/// grants and clients are revoked beside them, and in how many groups.
const TOKENS: usize = 16;
const SUBJECTS: usize = 4;
const GRANTS: usize = 4;
const CLIENTS: usize = 2;
const GROUPS: usize = 4;

/// What an entry names, so a poller's reads can be matched with what
/// was written.
fn named(entry: &Revocation) -> String {
    match entry {
        Revocation::Token { jti, .. } => format!("token {jti}"),
        Revocation::Grant { grant, .. } => format!("grant {}", grant.as_str()),
        Revocation::Subject { subject, .. } => format!("subject {}", subject.as_str()),
    }
}

/// What the writers and pollers share: how many writers of each group
/// have answered, and for each poller the groups that had all answered
/// when its last finished poll began.
struct Progress {
    answered: [AtomicUsize; GROUPS],
    size: [usize; GROUPS],
    seen: [AtomicUsize; 2],
}

impl Progress {
    /// How many groups, from the first, have every writer answered.
    fn groups_done(&self) -> usize {
        (0..GROUPS)
            .take_while(|&g| self.answered[g].load(Ordering::SeqCst) == self.size[g])
            .count()
    }

    /// Waits until each poller has finished a poll begun after the first
    /// `group` groups had answered.
    async fn wait_for_polls_after(&self, group: usize) {
        while self.seen.iter().any(|s| s.load(Ordering::SeqCst) < group) {
            yield_once().await;
        }
    }
}

/// What a chain of polls read: every entry, by name, and how many polls
/// read any.
type Chain = (BTreeSet<String>, usize);

/// Polls `store` from no cursor until every group has answered, then
/// once more: answers what the chain read.
async fn poller(
    store: Arc<dyn GrantStore>,
    progress: Arc<Progress>,
    me: usize,
) -> Result<Chain, String> {
    let mut cursor: Option<RevocationCursor> = None;
    let mut read = BTreeSet::new();
    let mut reading = 0;
    loop {
        // Read before the poll: a poll that starts after every group
        // answered is the last one needed.
        let done = progress.groups_done();
        let page = ok(
            "revocations_since",
            store.revocations_since(cursor, at(T0)).await,
        )?;
        if let Some(c) = cursor {
            ensure!(
                page.cursor >= c,
                "a poll from {c:?} answered the earlier cursor {:?}",
                page.cursor
            );
        }
        if !page.entries.is_empty() {
            reading += 1;
        }
        read.extend(page.entries.iter().map(named));
        cursor = Some(page.cursor);
        progress.seen[me].store(done, Ordering::SeqCst);
        if done == GROUPS {
            return Ok((read, reading));
        }
        yield_once().await;
    }
}

/// One writer: the entry it writes, by name, and its call.
type Writer = (
    String,
    Box<dyn FnOnce(Arc<dyn GrantStore>) -> BoxFut<'static, Result<(), GrantStoreError>> + Send>,
);

/// Of entries written concurrently through both handles, every one is
/// read by a chain of polls on each handle, polling while they are
/// written (invariant 51).
pub(super) async fn revocation_cursor_race([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let own = IssuerId::new(OWN);
    let mut writers: Vec<Writer> = Vec::new();
    for i in 0..TOKENS {
        let (own, jti) = (own.clone(), format!("contract-cursor-{i}"));
        writers.push((
            format!("token {jti}"),
            Box::new(move |s| {
                Box::pin(async move { s.revoke_token(&own, &jti, at(T0 + 300), at(T0)).await })
            }),
        ));
    }
    // Service subjects with a live `live_until`, so revoking one writes
    // its entry.
    for i in 0..SUBJECTS {
        let svc = SubjectId::new(format!("contract-svc-cursor-{i}"));
        ok(
            "issue_service",
            a.issue_service(&own, &svc, at(T0 + 300)).await,
        )?;
        let own = own.clone();
        writers.push((
            format!("subject {}", svc.as_str()),
            Box::new(move |s| {
                Box::pin(async move { s.revoke_subject(&own, &svc, at(T0)).await.map(|_| ()) })
            }),
        ));
    }
    // Active grants, each of its own principal at its own client, so any
    // caps leave room for them: their entries live until `T0 + 400`.
    for i in 0..GRANTS {
        let grant: GrantId = active(
            &*a,
            &format!("cursor-g{i}"),
            &format!("contract-client-cursor-g{i}"),
            &format!("person-cursor-g{i}"),
            &format!("contract-cursor-g{i}"),
        )
        .await?;
        writers.push((
            format!("grant {}", grant.as_str()),
            Box::new(move |s| {
                Box::pin(async move { s.revoke_grant(&grant, at(T0)).await.map(|_| ()) })
            }),
        ));
    }
    for i in 0..CLIENTS {
        let client = format!("https://meta.contract.test/cursor-{i}");
        let grant = active(
            &*a,
            &format!("cursor-c{i}"),
            &client,
            &format!("person-cursor-c{i}"),
            &format!("contract-cursor-c{i}"),
        )
        .await?;
        writers.push((
            format!("grant {}", grant.as_str()),
            Box::new(move |s| {
                Box::pin(async move {
                    s.revoke_client(&ClientId::new(client), at(T0))
                        .await
                        .map(|_| ())
                })
            }),
        ));
    }
    let mut size = [0; GROUPS];
    for j in 0..writers.len() {
        size[j % GROUPS] += 1;
    }
    let progress = Arc::new(Progress {
        answered: Default::default(),
        size,
        seen: Default::default(),
    });
    let mut all: Vec<BoxFut<'static, Result<Option<Chain>, String>>> = Vec::new();
    for (me, s) in [&a, &b].into_iter().enumerate() {
        let (s, progress) = (s.clone(), progress.clone());
        all.push(Box::pin(async move {
            let got = poller(s, progress.clone(), me).await;
            // A poller that failed polls no more: the writers waiting on
            // it go on, so the race ends and its failure is answered.
            if got.is_err() {
                progress.seen[me].store(usize::MAX, Ordering::SeqCst);
            }
            got.map(Some)
        }));
    }
    let mut written = BTreeSet::new();
    for (j, (name, write)) in writers.into_iter().enumerate() {
        written.insert(name);
        let s = if j % 2 == 0 { a.clone() } else { b.clone() };
        let (group, progress) = (j % GROUPS, progress.clone());
        all.push(Box::pin(async move {
            progress.wait_for_polls_after(group).await;
            let got = write(s).await;
            progress.answered[group].fetch_add(1, Ordering::SeqCst);
            ok("a racing revocation", got)?;
            Ok(None)
        }));
    }
    let mut chains = Vec::new();
    for answer in join_all(all).await {
        if let Some(chain) = answer? {
            chains.push(chain);
        }
    }
    for (handle, (read, reading)) in chains.iter().enumerate() {
        let missed: Vec<&String> = written.difference(read).collect();
        ensure!(
            missed.is_empty(),
            "the chain of polls on handle {handle} never read {missed:?}: its cursor passed them"
        );
        ensure!(
            *reading >= GROUPS,
            "the chain of polls on handle {handle} read entries in {reading} polls, fewer than \
             the {GROUPS} groups of writers: the race read the list in fewer polls than it was \
             written in"
        );
    }
    Ok(())
}
