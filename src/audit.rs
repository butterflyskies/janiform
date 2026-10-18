//! The audit contract: the host chooses diagnostic-only or required,
//! acknowledged audit delivery.

use std::sync::Arc;
use std::time::SystemTime;

use http::StatusCode;

use crate::principal::{IssuerId, SubjectId};
use crate::BoxFut;

/// The host's audit choice.
#[derive(Clone)]
pub enum AuditMode {
    /// Structured `tracing` events only; no acknowledged delivery.
    DiagnosticOnly,
    /// Every login, callback and logout outcome is written to `sink`, in
    /// addition to the `tracing` event; when a write fails, `on_fail`
    /// decides whether the request proceeds. See [`AuditSink`] for when
    /// each route writes.
    Required {
        /// Where audit records are delivered.
        sink: Arc<dyn AuditSink>,
        /// What happens to the request when a write fails.
        on_fail: Arc<dyn OnAuditFailure>,
    },
}

impl std::fmt::Debug for AuditMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DiagnosticOnly => f.write_str("DiagnosticOnly"),
            Self::Required { .. } => f.write_str("Required { .. }"),
        }
    }
}

/// Where in janiform an audit record was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuditPoint {
    /// The login route.
    Login,
    /// The callback route.
    Callback,
    /// The logout route.
    Logout,
}

/// How the request at an audit point ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuditOutcome {
    /// The step succeeded.
    Ok,
    /// Janiform refused the request.
    Rejected,
    /// Janiform or a dependency failed.
    Error,
}

/// One audit record handed to an [`AuditSink`]. It never carries the
/// session id, which is a bearer secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditRecord {
    /// Where the record was produced.
    pub point: AuditPoint,
    /// How the request ended there.
    pub outcome: AuditOutcome,
    /// For a rejection or an error, a stable machine-readable tag naming
    /// why, the same one the `tracing` event carries.
    pub reason: Option<&'static str>,
    /// The caller's subject, when the request is tied to one.
    pub subject: Option<SubjectId>,
    /// The identity provider that vouched for `subject`, when known.
    pub issuer: Option<IssuerId>,
    /// When the record was produced, read from the clock janiform was
    /// given ([`crate::Janiform::with_clock`]).
    pub at: SystemTime,
}

impl AuditRecord {
    /// A record for `outcome` at `point`, produced at `at`, with no reason
    /// and no caller.
    pub fn new(point: AuditPoint, outcome: AuditOutcome, at: SystemTime) -> Self {
        Self {
            point,
            outcome,
            reason: None,
            subject: None,
            issuer: None,
            at,
        }
    }
}

/// An audit write was not acknowledged.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    /// The sink reported an error.
    #[error("audit sink error: {0}")]
    Sink(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied acknowledged audit delivery.
///
/// Janiform writes one record per outcome at each audit point and waits for
/// the answer before it responds:
///
/// - `/login` writes after it records the pending login. If the host
///   rejects a failed write, the pending login is forgotten and no login
///   cookie is set. It is also forgotten when the request is dropped while
///   the write is pending.
/// - `/callback` writes after the ID token verifies and before the session
///   is saved, so a rejected write leaves no session. If the save then
///   fails, a second record (`Error`, reason `session_store`) follows.
/// - `/logout` revokes the session first and writes afterwards, so the
///   session is already invalid while the write runs.
///
/// A write that never completes holds the request open: janiform puts no
/// timeout on it. A sink that can stall should bound its own writes and
/// return an error when the bound is reached.
pub trait AuditSink: Send + Sync + 'static {
    /// `Ok` means the sink acknowledged the record. It does not mean the
    /// application's operation committed.
    fn write(&self, rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>>;
}

/// Host-supplied decision for a failed required audit write at login,
/// callback or logout. The principal layer only reads an existing session and is
/// not an audit point.
///
/// On [`OnFail::Reject`] the host's status replaces the one janiform would
/// have answered with, whether the request was succeeding or already
/// refused. A cookie janiform's own response clears is still cleared, and
/// a rejected callback always clears the login cookie, whose login is
/// spent. A rejected request never gains a login or session cookie.
pub trait OnAuditFailure: Send + Sync + 'static {
    /// Decides what happens to the request whose audit write failed.
    fn decide(&self, at: AuditPoint, err: &AuditError) -> OnFail;
}

/// The outcome of [`OnAuditFailure::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFail {
    /// Continue handling the request.
    Proceed,
    /// Reject the request with this status.
    Reject(StatusCode),
}
