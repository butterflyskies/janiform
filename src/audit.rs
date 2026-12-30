//! The audit contract: the host chooses diagnostic-only or required,
//! acknowledged audit delivery.

use std::sync::Arc;
use std::time::SystemTime;

use http::StatusCode;

use crate::check::{Action, Decision, Resource};
use crate::principal::{ClientId, IssuerId, Principal, SubjectId};
use crate::BoxFut;

/// The host's audit choice.
#[derive(Clone)]
pub enum AuditMode {
    /// Structured `tracing` events only; no acknowledged delivery.
    DiagnosticOnly,
    /// Every login, callback, logout, check and token request outcome is
    /// written to `sink`, in addition to the `tracing` event. When a
    /// route's write fails, `on_fail` decides whether the request
    /// proceeds, at the token endpoint whether a token is issued; at a check,
    /// an Allow whose write fails is returned as
    /// [`crate::CheckError::AuditUnacknowledged`] instead. See
    /// [`AuditSink`] for when each audit point writes.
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
pub enum AuditPoint {
    /// The login route.
    Login,
    /// The callback route.
    Callback,
    /// The logout route.
    Logout,
    /// A policy check ([`crate::Janiform::check`]).
    Check,
    /// A request to the authorization server's token endpoint, for any
    /// grant and any outcome (D27).
    Token,
    /// The authorization endpoint's consent answer, `POST
    /// {issuer}/consent`, for any outcome (D27).
    Authorize,
    /// A revocation (D27; #25 increment 5): `POST {issuer}/revoke`, the
    /// host's own [`crate::Janiform::revoke_subject`], and `GET
    /// {issuer}/authorize` revoking every grant of a client whose metadata
    /// document names another `client_id` (D74). It is written after the
    /// revocation, so a failing sink cannot keep a grant alive. When the
    /// grant store fails, `POST {issuer}/revoke` and `revoke_subject` write
    /// it with outcome `Error` and reason `grant_store`.
    Revoke,
    /// The host's own rotation of the authorization server's signing key,
    /// [`crate::Janiform::rotate_signing_key`] (ADR-0014; ADR-0020 D86).
    /// Written after the rotation with outcome `Ok`, so a failing sink
    /// cannot undo it, or with outcome `Error` and reason `key_store` or
    /// `random` when the rotation failed.
    RotateSigningKey,
    /// The host's own ending of every session of one person,
    /// [`crate::Janiform::end_sessions`] (janiform#126; ADR-0020 D85,
    /// D86). Written after the revokes with outcome `Ok`, so a failing sink
    /// cannot keep a session alive, or with outcome `Error` and reason
    /// `session_store` when the session store failed part way.
    EndSessions,
    /// The handle's export of its stores, [`crate::Janiform::export`], a
    /// lookup that reads what belongs to people (ADR-0023 D99; ADR-0020
    /// D85). Written after the stores are read: under
    /// [`AuditMode::Required`] a sink that fails withholds the export.
    Export,
    /// The handle's import of an export into its stores,
    /// [`crate::Janiform::import`], an act that writes (ADR-0023 D99;
    /// ADR-0020 D85). Written after the writes, whichever way they went,
    /// so a failing sink cannot undo them.
    Import,
}

/// Who performed an administrative act on the handle (ADR-0020 D86). Every
/// act takes one: leaving the actor out is a constant someone wrote, not an
/// absence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Actor {
    /// A person, as the [`Principal`] the host names. Its session id is a
    /// bearer secret and never reaches a record: the record's actor holds
    /// the subject and the issuer, with `session` `None`.
    Person(Principal),
    /// The host itself, for an act no person asked for, under a short
    /// label the host chooses, such as `"deprovisioning-job"`.
    Host(&'static str),
}

impl Actor {
    /// This actor as a record holds it: a person without the session id.
    pub(crate) fn recorded(&self) -> Self {
        match self {
            Self::Person(p) => Self::Person(Principal {
                subject: p.subject.clone(),
                issuer: p.issuer.clone(),
                session: None,
            }),
            Self::Host(label) => Self::Host(label),
        }
    }

    /// The person's subject, for the `janiform::audit` event.
    pub(crate) fn subject(&self) -> Option<&str> {
        match self {
            Self::Person(p) => Some(p.subject.as_str()),
            Self::Host(_) => None,
        }
    }

    /// The person's issuer, for the `janiform::audit` event.
    pub(crate) fn issuer(&self) -> Option<&str> {
        match self {
            Self::Person(p) => Some(p.issuer.as_str()),
            Self::Host(_) => None,
        }
    }

    /// The host's label, for the `janiform::audit` event.
    pub(crate) fn host(&self) -> Option<&'static str> {
        match self {
            Self::Person(_) => None,
            Self::Host(label) => Some(label),
        }
    }
}

/// How a record's actor is known (ADR-0020 D86): two strengths of evidence,
/// kept apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActorEvidence {
    /// The host's word: the actor was passed to a method on the handle,
    /// which authorizes nothing (D87), and a [`Principal`]'s fields are
    /// public. Every act on the handle records this.
    Asserted,
    /// janiform resolved the person from a session or a token, through the
    /// admin router (D88). The router is not built, so no record carries
    /// this yet.
    Resolved,
}

impl ActorEvidence {
    /// The stable tag the `janiform::audit` event carries.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Asserted => "asserted",
            Self::Resolved => "resolved",
        }
    }
}

/// How the request at an audit point ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditOutcome {
    /// The step succeeded. For a check, the policies were evaluated and
    /// the record carries the decision.
    Ok,
    /// Janiform refused the request.
    Rejected,
    /// Janiform or a dependency failed.
    Error,
}

/// One audit record handed to an [`AuditSink`]. It never carries the
/// session id, which is a bearer secret, and never a fact value: a check's
/// record names the action, the resource and the decision only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Where the record was produced.
    pub point: AuditPoint,
    /// How the request ended there.
    pub outcome: AuditOutcome,
    /// For a rejection or an error, or a check whose Deny was forced by a
    /// policy that raised an error (`policy_error`), a stable
    /// machine-readable tag naming why, the same one the `tracing` event
    /// carries.
    pub reason: Option<&'static str>,
    /// The caller's subject, when the request is tied to one. At login,
    /// callback, logout, check and the consent answer (`Authorize`), the
    /// subject the upstream identity provider asserted; at
    /// `/token` and `/revoke`, the person a grant is for (the token's
    /// `sub`), once `/token` takes its code, or once its refresh token is
    /// matched to the client that presents it, at `/token` only while the
    /// grant is not revoked. Before that, and for any other token, the
    /// client id in `client_id`, which is a client token's `sub`
    /// (ADR-0017). A public client's id is a claim there too, not proof.
    /// Absent at `/authorize`'s `Revoke` (D74), which names the client in
    /// `client_id` alone.
    pub subject: Option<SubjectId>,
    /// Who vouched for `subject`, when known: the upstream identity
    /// provider, or, where `subject` is a client id, janiform's own
    /// authorization server, by its issuer. It authenticated a
    /// confidential client; a public client only names itself.
    pub issuer: Option<IssuerId>,
    /// When the record was produced, read from the clock janiform was
    /// given ([`crate::Janiform::with_clock`]).
    pub at: SystemTime,
    /// For a check that was decided, the decision.
    pub decision: Option<Decision>,
    /// For a check, the action asked for.
    pub action: Option<Action>,
    /// For a check, the resource it was asked for (type and id).
    pub resource: Option<Resource>,
    /// At the token endpoint, the authenticated confidential client or the
    /// accepted public client id. Absent when the client was refused: a
    /// refused request's claimed id is not recorded as a client (D27). At the
    /// consent answer (`Authorize`), the client the pending authorization
    /// was started for, once the answer's pending authorization is found.
    /// At `/authorize`'s `Revoke` (D74), the client whose grants were
    /// revoked. At `/authorize`'s `Authorize` refusals for the pending
    /// store, at its cap (`too_many_pending`) or on a failed write
    /// (`pending_store`), the client the request names, as the only field
    /// the request fills: no subject, issuer, scope or audience, since any
    /// site can send a signed-in browser there.
    ///
    /// For a public client (ADR-0016) this is a claim, not proof: it
    /// identifies itself by its `client_id` and does not authenticate, so
    /// anyone can present that id, at `/authorize` as at `/token`. Only a
    /// confidential client's id was proved, by its assertion.
    pub client_id: Option<ClientId>,
    /// At the token endpoint, the grant type, such as
    /// `client_credentials`, once it is one janiform supports (D27).
    pub grant_type: Option<&'static str>,
    /// At the token endpoint, for an issued token, the granted scope names,
    /// space-separated as in the token (D27). At the consent answer
    /// (`Authorize`), the scope names asked for, once the answer is tied to
    /// the session's principal: on an allowed answer, and on a denial or
    /// refusal from there on.
    pub scope: Option<String>,
    /// At the token endpoint, for an issued token, the one resource it was
    /// issued for, its `aud` (RFC 8707; D27, which names this field
    /// `resource`, a name [`AuditRecord::resource`] already holds). At the
    /// consent answer (`Authorize`), the resource asked for, when `scope`
    /// is set.
    pub audience: Option<String>,
    /// For an administrative act on the handle (ADR-0020 D86), its name: the
    /// method's, such as `revoke_subject` or `rotate_signing_key`. Set
    /// with `actor` and `actor_evidence`.
    pub act: Option<&'static str>,
    /// For an administrative act, who performed it. A person's `session` is
    /// always `None` here: the session id is a bearer secret.
    pub actor: Option<Actor>,
    /// For an administrative act, how `actor` is known: asserted by the
    /// host on a handle call, or resolved by janiform (D86).
    pub actor_evidence: Option<ActorEvidence>,
    /// For an export or an import (ADR-0023 D99), what the export holds:
    /// its sections, whether the signing key seeds and the sessions are
    /// in, and the count of each section, never a value.
    pub export: Option<crate::export::Contents>,
}

impl AuditRecord {
    /// A record for `outcome` at `point`, produced at `at`, with no reason,
    /// no caller, no check details, no token request details and no act.
    pub fn new(point: AuditPoint, outcome: AuditOutcome, at: SystemTime) -> Self {
        Self {
            point,
            outcome,
            reason: None,
            subject: None,
            issuer: None,
            at,
            decision: None,
            action: None,
            resource: None,
            client_id: None,
            grant_type: None,
            scope: None,
            audience: None,
            act: None,
            actor: None,
            actor_evidence: None,
            export: None,
        }
    }

    /// The record of the administrative act `act`, performed by `actor`
    /// and asserted by the host on a handle call (D86).
    pub(crate) fn asserted_act(
        point: AuditPoint,
        outcome: AuditOutcome,
        at: SystemTime,
        act: &'static str,
        actor: &Actor,
    ) -> Self {
        let mut rec = Self::new(point, outcome, at);
        rec.act = Some(act);
        rec.actor = Some(actor.recorded());
        rec.actor_evidence = Some(ActorEvidence::Asserted);
        rec
    }
}

/// Writes the record of a host's own act, logging a write the sink did not
/// acknowledge: when the act failed too, the host gets the act's error and
/// the log is the only sign of the lost record.
pub(crate) async fn write_act(sink: &dyn AuditSink, rec: AuditRecord) -> Result<(), AuditError> {
    let point = rec.point;
    let written = sink.write(rec).await;
    if written.is_err() {
        tracing::warn!(operation = "write", point = ?point, "audit write failed");
    }
    written
}

/// An audit write was not acknowledged.
///
/// When a write returns this error, janiform logs a static message whose
/// `operation` field names the method. It does not log the error's
/// `Display`, its `Debug` or its sources: the sink's text is the host's
/// and may carry secrets.
#[derive(Debug, thiserror::Error)]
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
///   rejects a failed write, the pending login is removed and no login
///   cookie is set. If that removal fails, or the request is dropped while
///   the write is pending, the login stays in the pending store until it
///   expires, and nobody can finish it.
/// - `/callback` writes after the ID token verifies and before the session
///   is saved, so a rejected write leaves no session. If the save then
///   fails, a second record (`Error`, reason `session_store`) follows.
/// - `/logout` revokes the session first and writes afterwards, so the
///   session is already invalid while the write runs.
/// - [`crate::Janiform::check`] writes after the policies are evaluated.
///   An Allow the sink did not acknowledge is returned as
///   [`crate::CheckError::AuditUnacknowledged`]; a Deny is returned with
///   the sink's answer in [`crate::Checked::audit`].
/// - The token endpoint, `POST {issuer}/token` (D27), writes one record
///   per request at [`AuditPoint::Token`]. For a request it grants, it
///   writes after every check and before anything is signed, so a
///   rejected write leaves no token. If issuance then fails, a second
///   record (`Error`, tagged by what failed, such as `key_store`)
///   follows. For the authorization code grant it writes after the code
///   is taken and checked and before the grant is activated, so a
///   rejected write leaves the grant `Pending` and sends no token.
/// - The consent answer, `POST {issuer}/consent`, writes one record per
///   answer at [`AuditPoint::Authorize`]. For an allowed consent it writes
///   after every check and before the code is created, so a rejected write
///   leaves no code. If the store then refuses the code, a second record
///   (`code_capacity` or `grant_store`) follows.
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
/// callback, logout, the token endpoint ([`AuditPoint::Token`]), the
/// consent answer ([`AuditPoint::Authorize`], where `Proceed` on an
/// allowed consent issues the code though its record was not written), or a
/// revocation made over HTTP ([`AuditPoint::Revoke`]: `POST /revoke`, and
/// `GET /authorize` revoking a client's grants). A host's own
/// `revoke_subject` and `rotate_signing_key` are not HTTP routes and do
/// not consult it: once the act has happened, a failed write is
/// [`crate::RevokeError::AuditUnacknowledged`] or [`crate::Rotated::audit`],
/// and when the act failed, its own error is what the host gets. The
/// principal layer only reads an existing session and is not an audit
/// point. A check does not consult it: an Allow whose write failed is an
/// error, and a Deny is returned with the failed write.
///
/// At the token endpoint, [`OnFail::Proceed`] on the record of a granted
/// request issues the token though the record was not written. A `decide`
/// that matches the points it knows and ends `_ => Proceed` does that for
/// [`AuditPoint::Token`]: name it.
///
/// On [`OnFail::Reject`] the host's status replaces the one janiform would
/// have answered with, whether the request was succeeding or already
/// refused. A cookie janiform's own response clears is still cleared. A
/// rejected callback clears the login cookie once
/// [`PendingStore::take`](crate::PendingStore::take) has answered, also when
/// the login had expired or was unknown. One refused before that call, or
/// whose call failed, keeps it, since the login it names may still finish.
/// A rejected request never gains a login or session cookie.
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
