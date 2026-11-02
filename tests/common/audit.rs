//! Host audit plumbing for tests: a sink that keeps what it is handed and
//! can fail or hold chosen writes, and a failure policy that answers with a
//! fixed decision.

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::{Arc, Mutex};

use janiform::{
    AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord, AuditSink, BoxFut,
    OnAuditFailure, OnFail,
};
use tokio::sync::Notify;

/// A sink that keeps every record it is handed, acknowledged or not.
#[derive(Default)]
pub struct Sink {
    records: Mutex<Vec<AuditRecord>>,
    /// Writes at these points fail.
    fail_at: Vec<AuditPoint>,
    /// Writes at this point wait for [`Gate::release`] before answering.
    gate: Option<(AuditPoint, Arc<Gate>)>,
}

/// Holds a write open until the test releases it.
#[derive(Default)]
pub struct Gate {
    entered: Notify,
    released: Notify,
}

impl Gate {
    /// Waits until a write is being held.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the held write answer.
    pub fn release(&self) {
        self.released.notify_one();
    }

    /// Called by what is being held: signals that it is held, then waits
    /// for [`Gate::release`].
    pub async fn enter_and_wait(&self) {
        self.entered.notify_one();
        self.released.notified().await;
    }
}

impl Sink {
    /// Acknowledges every write.
    pub fn acking() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Fails every write at the given points and acknowledges the rest.
    pub fn failing_at(points: &[AuditPoint]) -> Arc<Self> {
        Arc::new(Self {
            fail_at: points.to_vec(),
            ..Self::default()
        })
    }

    /// Fails every write.
    pub fn failing() -> Arc<Self> {
        Self::failing_at(&[
            AuditPoint::Login,
            AuditPoint::Callback,
            AuditPoint::Logout,
            AuditPoint::Check,
            AuditPoint::Token,
            AuditPoint::Authorize,
        ])
    }

    /// Holds writes at `point` until the gate is released, then fails them;
    /// acknowledges the rest.
    pub fn gated_failing_at(point: AuditPoint, gate: Arc<Gate>) -> Arc<Self> {
        Arc::new(Self {
            fail_at: vec![point],
            gate: Some((point, gate)),
            ..Self::default()
        })
    }

    pub fn records(&self) -> Vec<AuditRecord> {
        self.records.lock().unwrap().clone()
    }

    /// (point, outcome, reason) of each record, in order.
    pub fn summary(&self) -> Vec<(AuditPoint, AuditOutcome, Option<&'static str>)> {
        self.records()
            .iter()
            .map(|r| (r.point, r.outcome, r.reason))
            .collect()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the test sink refused the write")]
struct Refused;

impl AuditSink for Sink {
    fn write(&self, rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>> {
        let point = rec.point;
        self.records.lock().unwrap().push(rec);
        Box::pin(async move {
            if let Some((at, gate)) = &self.gate {
                if *at == point {
                    gate.enter_and_wait().await;
                }
            }
            if self.fail_at.contains(&point) {
                Err(AuditError::Sink(Box::new(Refused)))
            } else {
                Ok(())
            }
        })
    }
}

/// A failure policy that gives its answers in order, repeating the last
/// one, and remembers where it was asked.
pub struct Decide {
    answers: Vec<OnFail>,
    asked: Mutex<Vec<AuditPoint>>,
}

impl Decide {
    /// Always answers `decision`.
    pub fn new(decision: OnFail) -> Arc<Self> {
        Self::in_order(&[decision])
    }

    /// Answers `answers` in turn, then keeps answering the last one.
    pub fn in_order(answers: &[OnFail]) -> Arc<Self> {
        assert!(!answers.is_empty());
        Arc::new(Self {
            answers: answers.to_vec(),
            asked: Mutex::new(Vec::new()),
        })
    }

    pub fn asked(&self) -> Vec<AuditPoint> {
        self.asked.lock().unwrap().clone()
    }
}

impl OnAuditFailure for Decide {
    fn decide(&self, at: AuditPoint, _err: &AuditError) -> OnFail {
        let mut asked = self.asked.lock().unwrap();
        asked.push(at);
        let i = (asked.len() - 1).min(self.answers.len() - 1);
        self.answers[i]
    }
}

/// Required audit into `sink`, with `on_fail` deciding failed writes.
pub fn required(sink: &Arc<Sink>, on_fail: &Arc<Decide>) -> AuditMode {
    AuditMode::Required {
        sink: sink.clone(),
        on_fail: on_fail.clone(),
    }
}
