//! A pending store written from the `PendingStore` trait's doc alone, with
//! one rule broken at a time (`Fault`): the recorded mutants (ADR-0003,
//! tier 1) of the pending store's contract suite
//! (`tests/pending_store_contract.rs`) and of its model oracle
//! (`tests/pending_store_model.rs`). Each test that uses it gives it a
//! clock and its caps.
#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use janiform::{
    BoxFut, Clock, PendingAuthorization, PendingBind, PendingKey, PendingKind, PendingMark,
    PendingPrincipal, PendingPut, PendingRow, PendingStore, PendingStoreError, PendingTake,
};

/// The one rule the reference store breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// None: every rule kept.
    None,
    /// A take reads its row, awaits, then deletes it.
    SplitTake,
    /// A put counts, awaits, then inserts.
    SplitCountAndInsert,
    /// No call removes a dead row; every reader skips one, a take judging
    /// its own row; the cap counts every row held, dead or alive.
    SkipDeadRows,
    /// A bind to another person binds the row to them.
    BindRebinds,
    /// A put answers `Exists` for any row under its key, dead or alive,
    /// judged before the dead are removed: a plain `INSERT` hitting the
    /// key. The dead are still removed, so only the conflict is wrong.
    DeadKeyConflicts,
    /// A take hands out its own row dead or alive, as if it were live.
    TakeDeadRow,
    /// A stale mark reads the mark, awaits, then sets it.
    SplitStaleMark,
    /// A put that answers `Exists` or `AtCapacity` returns before its
    /// sweep, judging live rows alone, so it leaves the dead held. A put
    /// that creates its row sweeps as it should.
    RefusedPutSkipsSweep,
}

/// The reference store's rows, each with its `expires_at`.
type Rows = HashMap<PendingKey, (PendingRow, SystemTime)>;

/// A pending store written from the trait's doc alone, on `clock`, one
/// lock taken per step, with `fault` broken.
pub struct Reference {
    fault: Fault,
    clock: Arc<dyn Clock>,
    /// The caps: live pending logins, live pending authorizations.
    caps: (usize, usize),
    rows: Mutex<Rows>,
}

impl Reference {
    /// An empty store on `clock`, with caps of `logins` live pending
    /// logins and `authorizations` live pending authorizations.
    pub fn new(fault: Fault, clock: Arc<dyn Clock>, logins: usize, authorizations: usize) -> Self {
        Self {
            fault,
            clock,
            caps: (logins, authorizations),
            rows: Mutex::new(HashMap::new()),
        }
    }

    /// The rows, and the clock read under their lock, every dead row
    /// removed first unless the fault is `SkipDeadRows`.
    fn step(&self) -> (std::sync::MutexGuard<'_, Rows>, SystemTime) {
        let mut rows = self.rows.lock().unwrap();
        let now = self.clock.now();
        if self.fault != Fault::SkipDeadRows {
            rows.retain(|_, (_, until)| now < *until);
        }
        (rows, now)
    }

    fn cap(&self, kind: PendingKind) -> usize {
        match kind {
            PendingKind::Login => self.caps.0,
            PendingKind::Authorization => self.caps.1,
        }
    }

    /// Whether `key` holds a row live at `now`, and how many rows of its
    /// kind count against the cap. Every row held is counted: the step
    /// removed the dead, but for `SkipDeadRows`, which keeps them.
    fn count(rows: &Rows, key: PendingKey, now: SystemTime) -> (bool, usize) {
        let held = rows.get(&key).is_some_and(|(_, until)| now < *until);
        let n = rows.keys().filter(|k| k.kind() == key.kind()).count();
        (held, n)
    }

    /// The authorization under `key`, if a live one is held.
    fn authorization(
        rows: &mut Rows,
        key: PendingKey,
        now: SystemTime,
    ) -> Option<&mut PendingAuthorization> {
        match rows.get_mut(&key) {
            Some((PendingRow::Authorization(a), until)) if now < *until => Some(a),
            _ => None,
        }
    }
}

/// Answers `Pending` once, waking at once: a racing call is polled here.
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

impl PendingStore for Reference {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        Box::pin(async move {
            if self.fault == Fault::DeadKeyConflicts {
                // The conflict is judged on every row under the key, dead or
                // alive; the dead are still removed after it.
                let conflict = self.rows.lock().unwrap().contains_key(&key);
                drop(self.step());
                if conflict {
                    return Ok(PendingPut::Exists);
                }
            }
            if self.fault == Fault::RefusedPutSkipsSweep {
                // Judged on the live rows, before any sweep; a refusal
                // returns without one.
                let rows = self.rows.lock().unwrap();
                let now = self.clock.now();
                let live = |k: &PendingKey| rows.get(k).is_some_and(|(_, until)| now < *until);
                if live(&key) {
                    return Ok(PendingPut::Exists);
                }
                let n = rows
                    .keys()
                    .filter(|k| k.kind() == key.kind() && live(k))
                    .count();
                if n >= self.cap(key.kind()) {
                    return Ok(PendingPut::AtCapacity);
                }
            }
            let until = {
                let (mut rows, now) = self.step();
                // Refused after the step, which removed the dead.
                if row.kind() != key.kind() {
                    return Err(PendingStoreError::Backend(
                        "a row put under a key of the other kind".into(),
                    ));
                }
                let (held, n) = Self::count(&rows, key, now);
                if held {
                    return Ok(PendingPut::Exists);
                }
                if n >= self.cap(key.kind()) {
                    return Ok(PendingPut::AtCapacity);
                }
                let until = now + lifetime;
                // A row with no lifetime is dead at its put: created, and
                // never held.
                if until <= now {
                    return Ok(PendingPut::Created);
                }
                if self.fault != Fault::SplitCountAndInsert {
                    rows.insert(key, (row, until));
                    return Ok(PendingPut::Created);
                }
                until
            };
            yield_once().await;
            self.rows.lock().unwrap().insert(key, (row, until));
            Ok(PendingPut::Created)
        })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        Box::pin(async move {
            if self.fault == Fault::SplitTake {
                let answer = {
                    let mut rows = self.rows.lock().unwrap();
                    let now = self.clock.now();
                    let answer = match rows.get(&key) {
                        Some((row, until)) if now < *until => PendingTake::Taken(row.clone()),
                        Some(_) => PendingTake::Expired,
                        None => PendingTake::Unknown,
                    };
                    rows.retain(|k, (_, until)| *k == key || now < *until);
                    answer
                };
                yield_once().await;
                self.rows.lock().unwrap().remove(&key);
                return Ok(answer);
            }
            // The take judges its own row before the step's sweep.
            let mut rows = self.rows.lock().unwrap();
            let now = self.clock.now();
            let answer = match rows.remove(&key) {
                Some((row, until)) if now < until || self.fault == Fault::TakeDeadRow => {
                    PendingTake::Taken(row)
                }
                Some(_) => PendingTake::Expired,
                None => PendingTake::Unknown,
            };
            if self.fault != Fault::SkipDeadRows {
                rows.retain(|_, (_, until)| now < *until);
            }
            Ok(answer)
        })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, now) = self.step();
            let Some(row) = Self::authorization(&mut rows, key, now) else {
                return Ok(PendingBind::Gone);
            };
            match &row.principal {
                Some(bound) if *bound != who && self.fault != Fault::BindRebinds => {
                    rows.remove(&key);
                    Ok(PendingBind::Discarded)
                }
                _ => {
                    row.principal = Some(who);
                    Ok(PendingBind::Bound(row.clone()))
                }
            }
        })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        Box::pin(async move {
            if self.fault == Fault::SplitStaleMark {
                {
                    let (mut rows, now) = self.step();
                    match Self::authorization(&mut rows, key, now) {
                        None => return Ok(PendingMark::Gone),
                        Some(row) if row.stale => return Ok(PendingMark::Already),
                        Some(_) => {}
                    }
                }
                yield_once().await;
                if let Some((PendingRow::Authorization(row), _)) =
                    self.rows.lock().unwrap().get_mut(&key)
                {
                    row.stale = true;
                }
                return Ok(PendingMark::First);
            }
            let (mut rows, now) = self.step();
            Ok(match Self::authorization(&mut rows, key, now) {
                None => PendingMark::Gone,
                Some(row) if row.stale => PendingMark::Already,
                Some(row) => {
                    row.stale = true;
                    PendingMark::First
                }
            })
        })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, now) = self.step();
            if let Some(row) = Self::authorization(&mut rows, key, now) {
                row.stale = false;
            }
            Ok(())
        })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, _) = self.step();
            rows.remove(&key);
            Ok(())
        })
    }
}
