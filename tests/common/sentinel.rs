//! Host backend errors that carry a secret only the test knows (#165,
//! #173): the `Display`, the `Debug` and every error in the source chain
//! of [`grant_error`], [`session_error`], [`audit_error`],
//! [`key_store_error`] and [`policy_store_error`] contain [`SENTINEL`].
//! Grant, signing key and policy stores that fail the operations a test
//! names with that error, and the checks a test makes on what it captured:
//! the sentinel reached no event, and the static event that names the
//! failed operation did.
//!
//! The sentinel is invented; it is no real credential.
//!
//! Only `janiform` and `tracing` types are named here, so a unit test can
//! pull this file in with `#[path]` (the crate names itself `janiform`
//! under `cfg(test)`).

#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use janiform::{
    AssertionUse, AuditError, BoxFut, ClientId, CodePut, CodeRecord, CodeTake, CompareAndSet,
    GrantActivation, GrantId, GrantStore, GrantStoreError, InstanceId, IssuanceCharge,
    IssuanceLimit, IssuanceShare, IssuerId, KeyRing, KeyStoreError, MemoryGrantStore,
    MemoryPolicyStore, MemorySigningKeyStore, Policies, PolicyStore, PolicyStoreError,
    RefreshIssue, RefreshRotation, RefreshView, Revocation, RevocationCursor, RevocationPage,
    SigningKeyStore, StoreError, SubjectId, SubjectRevocation, TokenDigest,
};

/// The secret a host backend's error carries.
pub const SENTINEL: &str = "SENTINEL-janiform-165-d0e3";

/// A host backend's error: its text and its cause's both carry the
/// sentinel, and so does its derived `Debug`.
#[derive(Debug, thiserror::Error)]
#[error("host backend refused the call: {SENTINEL} (outer)")]
pub struct Leak(#[source] LeakCause);

/// [`LeakCause::code`] of every error made here.
pub const LEAK_CODE: u32 = 48_213;

/// The cause in [`Leak`]'s source chain.
#[derive(Debug, thiserror::Error)]
#[error("host backend cause: {detail}")]
pub struct LeakCause {
    detail: &'static str,
    /// Left out of the text, so only the error itself can answer it, and
    /// not a copy of what it says.
    pub code: u32,
}

fn leak() -> Leak {
    Leak(LeakCause {
        detail: SENTINEL,
        code: LEAK_CODE,
    })
}

/// A grant store error carrying the sentinel.
pub fn grant_error() -> GrantStoreError {
    GrantStoreError::Backend(Box::new(leak()))
}

/// A session store error carrying the sentinel.
pub fn session_error() -> StoreError {
    StoreError::Backend(Box::new(leak()))
}

/// An audit sink error carrying the sentinel.
pub fn audit_error() -> AuditError {
    AuditError::Sink(Box::new(leak()))
}

/// A signing key store error carrying the sentinel.
pub fn key_store_error() -> KeyStoreError {
    KeyStoreError::Backend(Box::new(leak()))
}

/// A policy store error carrying the sentinel.
pub fn policy_store_error() -> PolicyStoreError {
    PolicyStoreError::Backend(Box::new(leak()))
}

/// One captured event: field name to recorded value (`Debug`-recorded
/// fields as their `Debug` text), with `message`, `target` and `level`.
pub type Event = BTreeMap<String, String>;

/// `text` does not carry the sentinel; `what` names it in the failure.
pub fn assert_clean(what: &str, text: &str) {
    assert!(
        !text.contains(SENTINEL),
        "the host backend's error text reached {what}: {text}"
    );
}

/// No field of any event carries the sentinel.
pub fn assert_no_sentinel(events: &[Event]) {
    for e in events {
        for (name, value) in e {
            assert!(
                !value.contains(SENTINEL),
                "the host backend's error text reached field `{name}` of {e:?}"
            );
        }
    }
}

/// Exactly the events whose `message` is `message` and whose `operation`
/// is `operation`, at `level`, are counted; at least one fired.
pub fn assert_static_event(events: &[Event], level: &str, message: &str, operation: &str) {
    let hits = static_events(events, message, operation);
    assert!(
        !hits.is_empty(),
        "no {level} event `{message}` with operation `{operation}` among {events:#?}"
    );
    for e in &hits {
        assert_eq!(e["level"], level, "{e:?}");
    }
}

/// The events whose message is `message` and whose `operation` field is
/// `operation`.
pub fn static_events(events: &[Event], message: &str, operation: &str) -> Vec<Event> {
    events
        .iter()
        .filter(|e| {
            e.get("message").is_some_and(|m| m == message)
                && e.get("operation").is_some_and(|o| o == operation)
        })
        .cloned()
        .collect()
}

/// The operations a sentinel store fails, by method name, and how many
/// calls of each it failed.
#[derive(Debug, Default)]
struct Failing {
    failing: Mutex<BTreeSet<&'static str>>,
    failed: Mutex<BTreeMap<&'static str, usize>>,
}

impl Failing {
    fn fail(&self, op: &'static str) {
        self.failing.lock().unwrap().insert(op);
    }

    fn recover(&self, op: &str) {
        self.failing.lock().unwrap().remove(op);
    }

    fn failed(&self, op: &str) -> usize {
        self.failed.lock().unwrap().get(op).copied().unwrap_or(0)
    }

    /// Whether this call of `op` fails, counting it if it does.
    fn fails(&self, op: &'static str) -> bool {
        let fails = self.failing.lock().unwrap().contains(op);
        if fails {
            *self.failed.lock().unwrap().entry(op).or_default() += 1;
        }
        fails
    }
}

/// A memory grant store that fails the operations named by [`Self::fail`]
/// with [`grant_error`], and counts each failure it answered.
#[derive(Debug, Default)]
pub struct SentinelGrantStore {
    inner: MemoryGrantStore,
    ops: Failing,
}

impl SentinelGrantStore {
    /// Every later call of `op`, a `GrantStore` method name, fails.
    pub fn fail(&self, op: &'static str) {
        self.ops.fail(op);
    }

    /// Every later call of `op` is answered by the memory store again.
    pub fn recover(&self, op: &str) {
        self.ops.recover(op);
    }

    /// How many calls of `op` this store failed.
    pub fn failed(&self, op: &str) -> usize {
        self.ops.failed(op)
    }

    fn fails(&self, op: &'static str) -> bool {
        self.ops.fails(op)
    }
}

/// Answers [`grant_error`] when `$op` fails, else what the memory store
/// answers.
macro_rules! guarded {
    ($self:ident, $op:literal, $call:expr) => {
        if $self.fails($op) {
            Box::pin(async { Err(grant_error()) })
        } else {
            $call
        }
    };
}

impl GrantStore for SentinelGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        guarded!(
            self,
            "use_assertion",
            self.inner.use_assertion(client, jti, exp, now)
        )
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        guarded!(
            self,
            "charge_issuance",
            self.inner.charge_issuance(share, limit, instance, now)
        )
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        guarded!(self, "put_code", self.inner.put_code(code, now))
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        guarded!(self, "take_code", self.inner.take_code(digest, grant, now))
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        guarded!(
            self,
            "activate_grant",
            self.inner.activate_grant(grant, refresh, live_until)
        )
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        guarded!(self, "revoke_grant", self.inner.revoke_grant(grant, now))
    }

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
        guarded!(self, "refresh", self.inner.refresh(digest))
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        guarded!(
            self,
            "rotate_refresh",
            self.inner.rotate_refresh(presented, next, now, live_until)
        )
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        guarded!(
            self,
            "issue_service",
            self.inner.issue_service(issuer, subject, live_until)
        )
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>> {
        guarded!(
            self,
            "revoke_subject",
            self.inner.revoke_subject(issuer, subject, now)
        )
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
        guarded!(self, "revoke_client", self.inner.revoke_client(client, now))
    }

    fn revoke_token<'a>(
        &'a self,
        issuer: &'a IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        guarded!(
            self,
            "revoke_token",
            self.inner.revoke_token(issuer, jti, until, now)
        )
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
        guarded!(
            self,
            "revocations_since",
            self.inner.revocations_since(cursor, now)
        )
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        guarded!(
            self,
            "consent",
            self.inner.consent(issuer, subject, client, resource)
        )
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        guarded!(
            self,
            "put_consent",
            self.inner
                .put_consent(issuer, subject, client, resource, scope)
        )
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        guarded!(
            self,
            "add_consent_scopes",
            self.inner
                .add_consent_scopes(issuer, subject, client, resource, scope)
        )
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        guarded!(
            self,
            "revoke_consent",
            self.inner.revoke_consent(issuer, subject, client, resource)
        )
    }

    fn export(
        &self,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::GrantExport, GrantStoreError>> {
        guarded!(self, "export", self.inner.export(now))
    }

    fn import(
        &self,
        export: janiform::GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, GrantStoreError>> {
        guarded!(self, "import", self.inner.import(export, now))
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, GrantStoreError>> {
        guarded!(self, "holds_workspaces", self.inner.holds_workspaces())
    }
}

/// A memory signing key store that fails the operations named by
/// [`Self::fail`] with [`key_store_error`], and counts each failure it
/// answered.
#[derive(Debug, Default)]
pub struct SentinelKeyStore {
    inner: MemorySigningKeyStore,
    ops: Failing,
}

impl SentinelKeyStore {
    /// Every later call of `op`, a `SigningKeyStore` method name, fails.
    pub fn fail(&self, op: &'static str) {
        self.ops.fail(op);
    }

    /// Every later call of `op` is answered by the memory store again.
    pub fn recover(&self, op: &str) {
        self.ops.recover(op);
    }

    /// How many calls of `op` this store failed.
    pub fn failed(&self, op: &str) -> usize {
        self.ops.failed(op)
    }
}

impl SigningKeyStore for SentinelKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        if self.ops.fails("load") {
            Box::pin(async { Err(key_store_error()) })
        } else {
            self.inner.load()
        }
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        if self.ops.fails("replace") {
            Box::pin(async { Err(key_store_error()) })
        } else {
            self.inner.replace(expected_generation, ring)
        }
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, KeyStoreError>> {
        if self.ops.fails("holds_workspaces") {
            Box::pin(async { Err(key_store_error()) })
        } else {
            self.inner.holds_workspaces()
        }
    }
}

/// A memory policy store that fails the operations named by
/// [`Self::fail`] with [`policy_store_error`], and counts each failure it
/// answered.
pub struct SentinelPolicyStore {
    inner: MemoryPolicyStore,
    ops: Failing,
}

impl SentinelPolicyStore {
    /// A store holding `policies`, failing nothing yet.
    pub fn new(policies: Policies) -> Self {
        Self {
            inner: MemoryPolicyStore::new(policies),
            ops: Failing::default(),
        }
    }

    /// Every later call of `op`, a `PolicyStore` method name, fails.
    pub fn fail(&self, op: &'static str) {
        self.ops.fail(op);
    }

    /// How many calls of `op` this store failed.
    pub fn failed(&self, op: &str) -> usize {
        self.ops.failed(op)
    }
}

impl PolicyStore for SentinelPolicyStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        if self.ops.fails("current") {
            Box::pin(async { Err(policy_store_error()) })
        } else {
            PolicyStore::current(&self.inner)
        }
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        if self.ops.fails("replace") {
            Box::pin(async { Err(policy_store_error()) })
        } else {
            PolicyStore::replace(&self.inner, policies)
        }
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, PolicyStoreError>> {
        if self.ops.fails("holds_workspaces") {
            Box::pin(async { Err(policy_store_error()) })
        } else {
            self.inner.holds_workspaces()
        }
    }
}
