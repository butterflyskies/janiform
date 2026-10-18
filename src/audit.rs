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
    /// Every audit point writes to `sink`; when a write fails, `on_fail`
    /// decides whether the request proceeds.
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
pub trait AuditSink: Send + Sync + 'static {
    /// `Ok` means the sink acknowledged the record. It does not mean the
    /// application's operation committed.
    fn write(&self, rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>>;
}

/// Host-supplied decision for a failed required audit write at login,
/// callback or logout. The principal layer only reads an existing session and is
/// not an audit point.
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
