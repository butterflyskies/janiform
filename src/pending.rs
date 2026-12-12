//! Pending logins and pending authorizations in a store (ADR-0024): the
//! host-supplied [`PendingStore`], its rows, keys and answers, and
//! [`MemoryPendingStore`].
//!
//! A pending login is what `/login` holds between the redirect to the
//! provider and the callback; a pending authorization is what
//! `/authorize` holds until the consent answer. Both are written on
//! unauthenticated routes, live [`crate::LOGIN_TTL`], and are taken once
//! to be finished. A store holds them so that any instance can finish a
//! flow another started (ADR-0021 D93).
//!
//! The rules every store keeps (ADR-0024):
//! - **A key is a kind and a digest** ([`PendingKey`]): the store is handed
//!   the SHA-256 of the login's `state`, or of the pending authorization's
//!   composition's issuer and its id together, never a bearer value, as
//!   sessions are (ADR-0021 D92) (Q4).
//! - **The cap is the store's** (Q1): at most a set number of live rows of
//!   each kind. A `put` at the cap is refused with
//!   [`PendingPut::AtCapacity`]; no live row is ever removed to make room.
//!   The count and the insert are one step.
//! - **The clock is the store's** (Q2): no call is given a `now`. A row's
//!   `expires_at` is the store's `now` at its `put` plus the lifetime the
//!   caller names, and the row is dead from that instant.
//! - **Every call removes every dead row of either kind**, in the same
//!   step as the call (Q2): `put` before it counts, so a dead row never
//!   holds a slot. A take judges its own row before that sweep, and
//!   answers [`PendingTake::Expired`] for a row it finds dead; a row an
//!   earlier call removed is not there to judge, and the take answers
//!   [`PendingTake::Unknown`].
//! - **Every call is one read, check and write** (Q4): the caller names no
//!   expected state, and each check is on the row as the store holds it at
//!   that step.
//!
//! A row's fields are public, as a [`crate::CodeRecord`]'s are, so a
//! host-written store holds every part of it in a form of its own
//! choosing; the store reads only the key, the kind, the principal and the
//! stale mark, and hands every other field back as it was put, a pending
//! authorization's creation time to the nanosecond.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::clock::Clock;
use crate::consent::MAX_PENDING_AUTHORIZATIONS;
use crate::oidc::MAX_PENDING_LOGINS;
use crate::principal::{ClientId, IssuerId, Principal, SubjectId};
use crate::BoxFut;

pub(crate) mod contract;

/// The two kinds of pending row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PendingKind {
    /// A pending login, keyed by its `state`.
    Login,
    /// A pending authorization, keyed by its composition's issuer and its
    /// id together.
    Authorization,
}

/// The name of a pending row: its kind, and a SHA-256 digest, never the
/// bearer value the browser holds (ADR-0024 Q4). For a login it is the
/// digest of its `state`; for a pending authorization janiform names, the
/// digest of the issuer of the composition that holds it, written as its
/// length in bytes, `:` and the issuer, then the id, so one id names
/// another key on each composition. A read of the store, or a copy of it,
/// is then no set of working values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PendingKey {
    kind: PendingKind,
    digest: [u8; 32],
}

impl PendingKey {
    /// The key of the row of `kind` named by `value`: SHA-256 of its bytes.
    /// For a pending authorization, janiform's `value` is its
    /// composition's issuer and its id together, as [`PendingKey`] says,
    /// not the id alone. Public, as [`crate::SessionDigest::of`] is, so
    /// that a host's test can name a row it put.
    pub fn of(kind: PendingKind, value: &str) -> Self {
        use sha2::Digest as _;
        Self {
            kind,
            digest: sha2::Sha256::digest(value.as_bytes()).into(),
        }
    }

    /// Wraps a digest computed elsewhere, as a store reads it back.
    pub fn from_digest(kind: PendingKind, digest: [u8; 32]) -> Self {
        Self { kind, digest }
    }

    /// The kind of row the key names.
    pub fn kind(&self) -> PendingKind {
        self.kind
    }

    /// The digest's bytes.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// A secret a pending login holds in the clear, because it is needed to
/// finish the login: its nonce or its PKCE verifier (ADR-0024 Q4). Its
/// `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingSecret(String);

impl PendingSecret {
    /// Wraps `value`.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PendingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingSecret(<redacted>)")
    }
}

/// A pending login: what the callback needs to finish it (ADR-0005,
/// ADR-0024 Q4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLogin {
    /// The nonce the ID token must carry.
    pub nonce: PendingSecret,
    /// The PKCE verifier the code is redeemed with (ADR-0002).
    pub verifier: PendingSecret,
    /// The key of the pending authorization this login was started for,
    /// when `/authorize` started it (D17); `None` for a login from
    /// `/login`.
    pub authorization: Option<PendingKey>,
}

/// A person, as a pending authorization is bound to one: issuer and
/// subject, never a value from the request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PendingPrincipal {
    /// The identity provider that authenticated the subject.
    pub issuer: IssuerId,
    /// The subject, according to `issuer`.
    pub subject: SubjectId,
}

/// The one way janiform binds a pending authorization to a person: the
/// principal's issuer and subject, and nothing of its session or of the
/// request (invariant 19).
impl From<&Principal> for PendingPrincipal {
    fn from(p: &Principal) -> Self {
        Self {
            issuer: p.issuer.clone(),
            subject: p.subject.clone(),
        }
    }
}

/// An authorization request as `/authorize` accepted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// The client that asked.
    pub client_id: ClientId,
    /// The redirect URI, verbatim, as it matched the client's.
    pub redirect_uri: String,
    /// The client's own `state` parameter, echoed back to it, if it sent
    /// one: the client's value, not a key of this store.
    pub client_state: Option<String>,
    /// The request's `code_challenge` (S256).
    pub code_challenge: String,
    /// The one resource the request is for (D7).
    pub resource: String,
    /// The requested scope names, unexpanded (D8).
    pub scope: Vec<String>,
}

/// What the flow reads, after `/authorize`, of a client metadata document
/// `/authorize` validated (D58): the consent page shows this, never a
/// fresh fetch (invariant 36), and the code carries its `refresh_token`
/// (D74).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientDocument {
    /// The client's own name for itself, untrusted (D67).
    pub client_name: String,
    /// The document's redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Whether the document's `grant_types` lists `refresh_token` (D74).
    pub refresh_token: bool,
}

/// A pending authorization (ADR-0024 Q4): the request, the composition
/// that holds it, when it was made, who it is bound to, and its stale
/// mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAuthorization {
    /// The request as `/authorize` accepted it.
    pub request: AuthorizationRequest,
    /// The issuer of the authorization server whose `/authorize` accepted
    /// the request: the composition that holds it (D3). Janiform keys the
    /// row by this issuer and the id together, so only that composition's
    /// consent page and consent answer find it, and the callback continues
    /// a login `/authorize` started to that composition's consent route
    /// (D17).
    pub server_issuer: String,
    /// When `/authorize` accepted the request, on the host clock: the
    /// instant the consent page and the consent answer measure freshness
    /// at (D18b). Not the row's lifetime, which the store sets on its own
    /// clock (Q2).
    pub created: SystemTime,
    /// The person of the session it was started under, or, started signed
    /// out, the first one a bind gave it; `None` until then (D18a, D44).
    pub principal: Option<PendingPrincipal>,
    /// Whether the consent page has recorded this authorization's stale
    /// refusal, or is writing it now (D53): set by
    /// [`PendingStore::mark_stale`], cleared by
    /// [`PendingStore::unmark_stale`].
    pub stale: bool,
    /// For a client registered by metadata document, the document as
    /// `/authorize` validated it; `None` for a pre-registered client.
    pub document: Option<ClientDocument>,
}

/// A pending row: one of the two shapes.
// As `PendingTake`: a row is put or handed out once per call, and boxing
// the authorization would only change the public variant for a few bytes.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingRow {
    /// A pending login.
    Login(PendingLogin),
    /// A pending authorization.
    Authorization(PendingAuthorization),
}

impl PendingRow {
    /// The row's kind.
    pub fn kind(&self) -> PendingKind {
        match self {
            Self::Login(_) => PendingKind::Login,
            Self::Authorization(_) => PendingKind::Authorization,
        }
    }
}

/// The answer of [`PendingStore::put`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingPut {
    /// The row is held.
    Created,
    /// The store holds its cap of live rows of the key's kind; nothing is
    /// held, and no row was removed (ADR-0024 Q1).
    AtCapacity,
    /// The store already holds a live row under the key; nothing is held,
    /// and the held row is unchanged. A key is the digest of a fresh
    /// random value, so a second put under it comes only from a bug.
    Exists,
}

/// The answer of [`PendingStore::take`].
// One answer per call, moved once: boxing the row would only change the
// public variant for a few bytes.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingTake {
    /// The caller is the one taker: the row, as it was held, and it is
    /// held no longer.
    Taken(PendingRow),
    /// The row was held, and dead; it is removed, and nothing is handed
    /// out.
    Expired,
    /// No row is held under the key: never put, taken, removed, or removed
    /// by an earlier call once it died (ADR-0024 Q2).
    Unknown,
}

/// The answer of [`PendingStore::bind`].
// As `PendingTake`: one answer per call, moved once.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingBind {
    /// The pending authorization is bound to the person given: it was
    /// bound to no one and now is, or already was. The row as the bind
    /// left it, for the consent page to show.
    Bound(PendingAuthorization),
    /// It was bound to another person, and is removed (D18a, D44).
    Discarded,
    /// No live pending authorization is held under the key.
    Gone,
}

/// The answer of [`PendingStore::mark_stale`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingMark {
    /// The mark was clear and is now set: the caller writes the stale
    /// refusal's record (D53).
    First,
    /// The mark was already set: the record is written, or being written.
    Already,
    /// No live pending authorization is held under the key.
    Gone,
}

/// A pending store failed.
#[derive(Debug, thiserror::Error)]
pub enum PendingStoreError {
    /// The backend reported an error.
    #[error("pending store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied storage for pending logins and pending authorizations
/// (ADR-0024 Q4), shared by every instance of the host.
///
/// Every call is one step: it reads the store's own clock, removes every
/// row of either kind whose `expires_at` is at or before it, and then
/// reads, checks and writes its own row. No call is given a clock reading
/// (Q2), and no call takes or answers a bearer value: rows are named by
/// [`PendingKey`] (Q4).
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn PendingStore>`. Janiform ships it in memory
/// ([`MemoryPendingStore`]); [`crate::pending_store_contract`] is the
/// contract a store passes.
pub trait PendingStore: Send + Sync + 'static {
    /// Holds `row` under `key`, live for `lifetime` from the store's
    /// `now`: [`PendingPut::Created`], or [`PendingPut::AtCapacity`] when
    /// the store already holds its cap of live rows of the key's kind, or
    /// [`PendingPut::Exists`] when it holds a live row under `key`, which
    /// it leaves unchanged. Dead rows are removed before either check
    /// (Q1, Q2), and the key is checked before the cap: a put under a key
    /// held at the cap answers `Exists`. A row given no lifetime is dead
    /// at its put: it is created, and never held (Q2). A row is put only
    /// under a key of its own kind; a store may refuse another with an
    /// error.
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>>;

    /// Removes the row under `key` and hands it out if it is live
    /// ([`PendingTake::Taken`]), or answers [`PendingTake::Expired`] if it
    /// is dead, judged before the call's sweep, or
    /// [`PendingTake::Unknown`] if none is held. At most one call takes a
    /// given row.
    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>>;

    /// Binds the live pending authorization under `key` to `who` if it is
    /// bound to no one, keeps it if bound to `who` (both
    /// [`PendingBind::Bound`]), and removes it if bound to another
    /// ([`PendingBind::Discarded`]) (D18a, D44). None held, a dead one, or
    /// a login: [`PendingBind::Gone`].
    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>>;

    /// Sets the stale mark of the live pending authorization under `key`:
    /// [`PendingMark::First`] if it was clear, [`PendingMark::Already`] if
    /// it was set (D53). None held, a dead one, or a login:
    /// [`PendingMark::Gone`].
    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>>;

    /// Clears the stale mark of the pending authorization under `key`, if
    /// one is held, so the next [`PendingStore::mark_stale`] answers
    /// [`PendingMark::First`] (D53). None held changes nothing.
    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>>;

    /// Removes the row under `key`, of either kind. None held changes
    /// nothing.
    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>>;
}

/// An in-process pending store, for one instance, tests and examples:
/// what it holds does not survive a restart and is not shared between
/// processes. Its clock is the host's [`Clock`] (ADR-0004; ADR-0024 Q2),
/// and its caps default to [`MAX_PENDING_LOGINS`] and
/// [`MAX_PENDING_AUTHORIZATIONS`] (Q1). Both tables are behind one lock,
/// taken once per call.
pub struct MemoryPendingStore {
    clock: Arc<dyn Clock>,
    /// The caps, pending logins and pending authorizations, when the host
    /// set them; the defaults otherwise.
    caps: Option<(usize, usize)>,
    tables: Mutex<Tables>,
}

/// Lists the caps and how many rows each table holds, never a row.
impl std::fmt::Debug for MemoryPendingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tables = self.tables();
        f.debug_struct("MemoryPendingStore")
            .field("caps", &self.caps())
            .field("logins", &tables.logins.len())
            .field("authorizations", &tables.authorizations.len())
            .finish_non_exhaustive()
    }
}

/// A row as the memory store holds it.
#[derive(Debug)]
struct Held<T> {
    row: T,
    expires_at: SystemTime,
}

/// The memory store's two tables, by digest, and every row's key ordered
/// by its death, so a sweep reads only the dead.
#[derive(Debug, Default)]
struct Tables {
    logins: HashMap<[u8; 32], Held<PendingLogin>>,
    authorizations: HashMap<[u8; 32], Held<PendingAuthorization>>,
    by_death: BTreeSet<(SystemTime, PendingKey)>,
}

impl Tables {
    /// How many rows of `kind` are held.
    fn len(&self, kind: PendingKind) -> usize {
        match kind {
            PendingKind::Login => self.logins.len(),
            PendingKind::Authorization => self.authorizations.len(),
        }
    }

    /// Whether a row is held under `key`.
    fn holds(&self, key: PendingKey) -> bool {
        match key.kind {
            PendingKind::Login => self.logins.contains_key(&key.digest),
            PendingKind::Authorization => self.authorizations.contains_key(&key.digest),
        }
    }

    /// Removes the row under `key`, and its place in the order of death.
    fn forget(&mut self, key: PendingKey) -> Option<(PendingRow, SystemTime)> {
        let (row, expires_at) = match key.kind {
            PendingKind::Login => self
                .logins
                .remove(&key.digest)
                .map(|h| (PendingRow::Login(h.row), h.expires_at))?,
            PendingKind::Authorization => self
                .authorizations
                .remove(&key.digest)
                .map(|h| (PendingRow::Authorization(h.row), h.expires_at))?,
        };
        self.by_death.remove(&(expires_at, key));
        Some((row, expires_at))
    }

    /// Holds `row` under `key` until `expires_at`. The caller has checked
    /// that no row is held under `key`.
    fn hold(&mut self, key: PendingKey, row: PendingRow, expires_at: SystemTime) {
        match row {
            PendingRow::Login(row) => {
                self.logins.insert(key.digest, Held { row, expires_at });
            }
            PendingRow::Authorization(row) => {
                self.authorizations
                    .insert(key.digest, Held { row, expires_at });
            }
        }
        self.by_death.insert((expires_at, key));
    }

    /// Removes every row of either kind dead at `now`: its `expires_at`
    /// at or before `now` (ADR-0024 Q2).
    fn sweep(&mut self, now: SystemTime) {
        while let Some(&(expires_at, key)) = self.by_death.first() {
            if expires_at > now {
                break;
            }
            self.forget(key);
        }
    }

    /// The pending authorization held under `key`, if `key` names one.
    fn authorization(&mut self, key: PendingKey) -> Option<&mut PendingAuthorization> {
        match key.kind {
            PendingKind::Login => None,
            PendingKind::Authorization => {
                self.authorizations.get_mut(&key.digest).map(|h| &mut h.row)
            }
        }
    }
}

impl MemoryPendingStore {
    /// An empty store that reads `clock`, with the default caps.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            caps: None,
            tables: Mutex::new(Tables::default()),
        }
    }

    /// A store whose cap of live pending logins is `logins`, and of live
    /// pending authorizations is `authorizations`, in place of
    /// [`MAX_PENDING_LOGINS`] and [`MAX_PENDING_AUTHORIZATIONS`]
    /// (ADR-0024 Q1).
    pub fn with_caps(mut self, logins: usize, authorizations: usize) -> Self {
        self.caps = Some((logins, authorizations));
        self
    }

    fn caps(&self) -> (usize, usize) {
        self.caps
            .unwrap_or((MAX_PENDING_LOGINS, MAX_PENDING_AUTHORIZATIONS))
    }

    fn cap(&self, kind: PendingKind) -> usize {
        let (logins, authorizations) = self.caps();
        match kind {
            PendingKind::Login => logins,
            PendingKind::Authorization => authorizations,
        }
    }

    /// The tables, and the store's `now`, read under the lock so that each
    /// call's clock reading and its step are one.
    fn step(&self) -> (std::sync::MutexGuard<'_, Tables>, SystemTime) {
        let tables = self.tables();
        let now = self.clock.now();
        (tables, now)
    }

    fn tables(&self) -> std::sync::MutexGuard<'_, Tables> {
        // A panic while holding the lock cannot leave the tables
        // half-written: every critical section is one call, whose sweep
        // removes whole rows one at a time, each from its table and the
        // order of death together, and whose own write is one insert,
        // removal or field write after its checks.
        self.tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn put_now(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> Result<PendingPut, PendingStoreError> {
        let (mut tables, now) = self.step();
        // The sweep comes first, so that a refused put still removes the
        // dead (ADR-0024 Q2).
        tables.sweep(now);
        if row.kind() != key.kind {
            return Err(PendingStoreError::Backend(
                "a row put under a key of the other kind".into(),
            ));
        }
        let Some(expires_at) = now.checked_add(lifetime) else {
            return Err(PendingStoreError::Backend(
                "a lifetime past the clock's range".into(),
            ));
        };
        if tables.holds(key) {
            return Ok(PendingPut::Exists);
        }
        if tables.len(key.kind) >= self.cap(key.kind) {
            return Ok(PendingPut::AtCapacity);
        }
        // A row with no lifetime is dead at its put, and the same step
        // removes it: it is created, and never held.
        if expires_at > now {
            tables.hold(key, row, expires_at);
        }
        Ok(PendingPut::Created)
    }

    fn take_now(&self, key: PendingKey) -> PendingTake {
        let (mut tables, now) = self.step();
        // The take judges its own row before the sweep, so that a row
        // still held when it died answers `Expired`.
        let answer = match tables.forget(key) {
            Some((row, expires_at)) if now < expires_at => PendingTake::Taken(row),
            Some(_) => PendingTake::Expired,
            None => PendingTake::Unknown,
        };
        tables.sweep(now);
        answer
    }

    fn bind_now(&self, key: PendingKey, who: PendingPrincipal) -> PendingBind {
        let (mut tables, now) = self.step();
        tables.sweep(now);
        let Some(row) = tables.authorization(key) else {
            return PendingBind::Gone;
        };
        match &row.principal {
            Some(bound) if *bound != who => {
                tables.forget(key);
                PendingBind::Discarded
            }
            Some(_) => PendingBind::Bound(row.clone()),
            None => {
                row.principal = Some(who);
                PendingBind::Bound(row.clone())
            }
        }
    }

    fn mark_now(&self, key: PendingKey) -> PendingMark {
        let (mut tables, now) = self.step();
        tables.sweep(now);
        match tables.authorization(key) {
            None => PendingMark::Gone,
            Some(row) if row.stale => PendingMark::Already,
            Some(row) => {
                row.stale = true;
                PendingMark::First
            }
        }
    }

    fn unmark_now(&self, key: PendingKey) {
        let (mut tables, now) = self.step();
        tables.sweep(now);
        if let Some(row) = tables.authorization(key) {
            row.stale = false;
        }
    }

    fn remove_now(&self, key: PendingKey) {
        let (mut tables, now) = self.step();
        tables.sweep(now);
        tables.forget(key);
    }
}

impl PendingStore for MemoryPendingStore {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        let answer = self.put_now(key, row, lifetime);
        Box::pin(async move { answer })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        let answer = self.take_now(key);
        Box::pin(async move { Ok(answer) })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        let answer = self.bind_now(key, who);
        Box::pin(async move { Ok(answer) })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        let answer = self.mark_now(key);
        Box::pin(async move { Ok(answer) })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        self.unmark_now(key);
        Box::pin(async { Ok(()) })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        self.remove_now(key);
        Box::pin(async { Ok(()) })
    }
}
