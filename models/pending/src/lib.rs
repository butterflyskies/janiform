//! A model of janiform's pending logins and pending authorizations once
//! they live in one store that every instance shares (ADR-0021 D93; the
//! design is ADR-0024).
//!
//! The model is plain data and a step function, with no dependency at all,
//! so that it can serve two checks:
//!
//! - the model checker in `tests/`, which explores every interleaving of
//!   the actions below within small bounds and checks the properties in
//!   [`properties`] in every state it reaches;
//! - oracle tests in janiform that drive the real code and the model with
//!   the same sequences and compare each answer: janiform's
//!   `agrees_with_the_model` (`tests/common/pending_model.rs`) drives a
//!   `PendingStore` and [`Store`] call by call; a later test of the routes can drive them and
//!   [`PendingModel::step`], which returns the [`Answer`] a route gives.
//!
//! # What is modelled
//!
//! A deployment of `instances` instances shares one store. Browsers run
//! flows: a plain login (`/login`, then `/callback`), or an authorization
//! (`/authorize`, which starts a login of its own, then `/callback`, then
//! the consent page and the consent answer). Any instance serves any
//! request: there is no sticky routing (D93). Each instance has one
//! request in flight at a time, and a request that makes more than one
//! store call takes one step per call, so the calls of two requests
//! interleave in every order.
//!
//! Each store call is one linearizable step, which is the contract
//! ADR-0024 sets for the trait. A store call may fail: the store is
//! up, down (a call changes nothing and fails), or committing then
//! failing (a call takes effect and the caller is told it failed, as a
//! connection lost after the commit).
//!
//! Time moves in whole ticks; a row lives `ttl` ticks. The clock is the
//! store's (ADR-0024 Q2): the store stamps a row's death and judges it by
//! its own clock, so the instances' clocks, and any skew between them,
//! play no part in this protocol, and one clock is the protocol as
//! specified rather than a simplification of it. Nothing here is
//! random: the 256-bit ids of the real code are the flow's index, since
//! two flows never share an id.
//!
//! # Rules and their sources
//!
//! Every rule cites what it encodes (ADR-0003, "The oracle cites its
//! source"). Rules marked ADR-0024 are that ADR's decisions, accepted;
//! janiform does not build them yet.
//!
//! - A login's row is written before the browser is sent to the
//!   provider, and the browser is sent only once the write is
//!   acknowledged (ADR-0005, "Login state lives on the server"; ADR-0021
//!   D93, "No login starts on a state that was not saved").
//! - A store at its bound refuses a new row, never evicts a live one,
//!   and the route answers 503 (ADR-0005, "The table is bounded"; today
//!   `MAX_PENDING_LOGINS` and `MAX_PENDING_AUTHORIZATIONS`).
//! - The bound counts the rows of the whole deployment, in the store
//!   (ADR-0024).
//! - A store that cannot be written makes `/login` and `/authorize`
//!   answer 503, with no cookie and no redirect (ADR-0024).
//! - A row is dead at its creation plus `ttl` (`LOGIN_TTL`; `expired` in
//!   `src/oidc.rs` and `src/consent.rs`: `now >= started + LOGIN_TTL`),
//!   both read on the store's clock (ADR-0024).
//! - Every store call removes every row dead at its own `now`, in the
//!   same step (ADR-0024; ADR-0021 D93, "an expired row is removed by the
//!   store and not only skipped by the reader").
//! - Taking a row to finish it is single use: of two calls, one gets the
//!   row (ADR-0005, check 2; `consent_answer` check 3; ADR-0021 D93).
//! - A dead row is never handed out; taking one the store still holds
//!   answers `Expired`, so the callback says `login_expired` (ADR-0005,
//!   check 3). One another call has already removed answers `Unknown`,
//!   and the callback says `unknown_state` (ADR-0024).
//! - The callback of a login `/authorize` started tells the pending
//!   authorization who signed in: bound if it was bound to no one, kept
//!   if bound to that person, discarded if bound to another (D18a,
//!   `SignedIn for Authorizations` in `src/consent.rs`). The consent page
//!   makes the same call before it shows the page (D44, `show`). A
//!   callback whose bind fails answers 503 and signs no one in, rather
//!   than continuing to the page with the row unbound (ADR-0024).
//! - The consent page marks a stale refusal as recorded before it writes
//!   the record, once per pending authorization, and clears the mark when
//!   the write fails (D53, `first_stale` and `stale_unrecorded`).
//! - A host that rejects the login's audit write gets the row removed
//!   (the `Reserved` guard in `src/oidc.rs`), and `/authorize` removes its
//!   pending authorization when its login does not start (`authorize` in
//!   `src/consent.rs`). A removal that fails leaves the row until it
//!   expires, counted against the bound (ADR-0024).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// A point in model time, in ticks.
pub type Tick = u8;

/// A browser's flow, by its index in the configuration. It is also the id
/// of the flow's rows: the login row's state and the pending
/// authorization's id.
pub type Flow = usize;

/// An instance, by index.
pub type Instance = usize;

/// A person who can sign in at the provider. Only identity matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Person(pub u8);

/// The two kinds of pending row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// A pending login: `/login` or `/authorize` to `/callback`.
    Login,
    /// A pending authorization: `/authorize` to the consent answer.
    Authorization,
}

/// A row's key in the store.
pub type Key = (Kind, Flow);

/// One pending row, as the store holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Row {
    /// The tick at which the row is dead: its creation plus `ttl`.
    pub expires: Tick,
    /// A pending authorization's principal: the one it was started under,
    /// or bound to later. Always `None` for a login.
    pub principal: Option<Person>,
    /// A pending authorization's stale-refusal mark (D53).
    pub stale_recorded: bool,
    /// The first person the pending authorization was bound to: the one
    /// it was started under, or the first it was bound to later. Set by
    /// the model after each step from `principal`, never by the store and
    /// never read by it: a record for the properties that a store bug
    /// cannot rewrite. The real store has no such field; an oracle
    /// comparing rows ignores it.
    pub first_bound: Option<Person>,
}

impl Row {
    /// Whether the row is dead at `now`.
    pub fn dead_at(&self, now: Tick) -> bool {
        now >= self.expires
    }
}

/// Whether the store answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Health {
    /// Every call takes effect and answers.
    Up,
    /// Every call fails and changes nothing.
    Down,
    /// Every call takes effect, then fails: the caller cannot tell it from
    /// `Down`.
    CommitsThenFails,
}

/// A deliberate bug, to show that a property can fail (ADR-0003: each
/// property has a mutant it is seen to catch). `None` in
/// [`Config::fault`] is the design.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fault {
    /// Taking a row is a read, then a delete in a second call.
    SplitTake,
    /// Taking a dead row hands it out as if it were live.
    TakeDeadRow,
    /// The store never removes a dead row; readers skip it.
    SkipDeadRows,
    /// `/login` sends the browser to the provider when the write failed.
    IgnoreFailedWrite,
    /// The bound is a count in one call and an insert in a second.
    SplitBound,
    /// The stale mark is a read, then a write in a second call.
    SplitStaleMark,
    /// Binding a pending authorization bound to another person rebinds it
    /// to the caller instead of discarding it.
    BindOverwrites,
}

/// The bounds of one model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Instances sharing the store.
    pub instances: usize,
    /// Plain login flows (`/login`). They come first among the flows.
    pub logins: usize,
    /// Authorization flows (`/authorize`), after the plain logins. Each is
    /// started signed out or under a session of the first person too old
    /// for the request (D18a), so each goes through an upstream login; the
    /// checker tries both.
    pub authorizations: usize,
    /// Who may sign in at the provider in an authorization flow's login.
    /// A plain login signs in the first.
    pub people: Vec<Person>,
    /// A row's lifetime in ticks (`LOGIN_TTL`).
    pub ttl: Tick,
    /// The last tick.
    pub horizon: Tick,
    /// At most this many login rows (`MAX_PENDING_LOGINS`).
    pub login_bound: usize,
    /// At most this many authorization rows (`MAX_PENDING_AUTHORIZATIONS`).
    pub authorization_bound: usize,
    /// How many requests a browser sends in one leg of a flow: the request
    /// itself and its replays (a retry, a second tab, a captured URL).
    pub deliveries: u8,
    /// The bug in this model, if any.
    pub fault: Option<Fault>,
}

impl Config {
    /// Three instances, one plain login and one authorization flow, two
    /// people, a lifetime of two ticks over ticks 0 to 4, a bound of one
    /// row of each kind, and three requests per leg. The bound of one
    /// makes the plain login and the authorization's login compete for
    /// one slot.
    pub fn small() -> Self {
        Self {
            instances: 3,
            logins: 1,
            authorizations: 1,
            people: vec![Person(0), Person(1)],
            ttl: 2,
            horizon: 4,
            login_bound: 1,
            authorization_bound: 1,
            deliveries: 3,
            fault: None,
        }
    }

    /// The same model with `fault`.
    pub fn with_fault(mut self, fault: Fault) -> Self {
        self.fault = Some(fault);
        self
    }

    fn flows(&self) -> usize {
        self.logins + self.authorizations
    }

    fn is_authorization(&self, flow: Flow) -> bool {
        flow >= self.logins
    }

    fn bound(&self, kind: Kind) -> usize {
        match kind {
            Kind::Login => self.login_bound,
            Kind::Authorization => self.authorization_bound,
        }
    }
}

/// What a store call answered, apart from failing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Put {
    /// The row is stored.
    Created,
    /// The store holds `bound` live rows of that kind; nothing changed.
    AtBound,
}

/// What taking a row answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Take {
    /// This call has the row; it is gone from the store.
    Taken(Row),
    /// The row was dead; it is gone from the store.
    Expired,
    /// No such row.
    Unknown,
}

/// What telling a pending authorization who signed in answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bind {
    /// It is bound to that person now.
    Bound,
    /// It was bound to another person and is now removed (D18a, D44).
    Discarded,
    /// No such live row.
    Gone,
}

/// What marking a stale refusal answered (D53).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mark {
    /// This call set the mark: the caller writes the record.
    First,
    /// The mark was already set.
    Already,
    /// No such live row.
    Gone,
}

/// The store every instance shares: the operations ADR-0024 decides,
/// each one linearizable. Each takes `now`, the store's own clock at that
/// call; no instance's clock is read.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Store {
    /// Every row held, of both kinds.
    pub rows: BTreeMap<Key, Row>,
    /// Whether calls answer.
    pub health: Health,
}

impl Store {
    fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            health: Health::Up,
        }
    }

    /// Rows of `kind` held.
    pub fn count(&self, kind: Kind) -> usize {
        self.rows.keys().filter(|(k, _)| *k == kind).count()
    }

    /// Rows of `kind` held and live at `now`.
    pub fn live(&self, kind: Kind, now: Tick) -> usize {
        self.rows
            .iter()
            .filter(|((k, _), r)| *k == kind && !r.dead_at(now))
            .count()
    }

    /// Removes every row dead at `now` (ADR-0024).
    fn sweep(&mut self, now: Tick, fault: Option<Fault>) {
        if fault == Some(Fault::SkipDeadRows) {
            return;
        }
        self.rows.retain(|_, r| !r.dead_at(now));
    }

    /// Stores `row` under `key` unless `bound` live rows of its kind are
    /// held (ADR-0005, "The table is bounded").
    pub fn put(&mut self, key: Key, row: Row, bound: usize, now: Tick, f: Option<Fault>) -> Put {
        self.sweep(now, f);
        if self.count(key.0) >= bound {
            return Put::AtBound;
        }
        self.rows.insert(key, row);
        Put::Created
    }

    /// Takes the row under `key` to finish it: single use (ADR-0005,
    /// check 2), and never a dead row (check 3).
    pub fn take(&mut self, key: Key, now: Tick, f: Option<Fault>) -> Take {
        let taken = match self.rows.get(&key) {
            None => Take::Unknown,
            Some(r) if r.dead_at(now) && f != Some(Fault::TakeDeadRow) => {
                if f != Some(Fault::SkipDeadRows) {
                    self.rows.remove(&key);
                }
                Take::Expired
            }
            Some(_) => match self.rows.remove(&key) {
                Some(row) => Take::Taken(row),
                None => Take::Unknown,
            },
        };
        self.sweep(now, f);
        taken
    }

    /// Reads the live row under `key` without taking it: the first half of
    /// [`Fault::SplitTake`]'s take, and of [`Fault::SplitBound`]'s count.
    fn read(&mut self, key: Key, now: Tick, f: Option<Fault>) -> Option<Row> {
        self.sweep(now, f);
        self.rows.get(&key).copied().filter(|r| !r.dead_at(now))
    }

    /// Tells the pending authorization under `key` that `who` signed in
    /// (D18a) or is looking at its page (D44).
    pub fn bind(&mut self, key: Key, who: Person, now: Tick, f: Option<Fault>) -> Bind {
        self.sweep(now, f);
        let Some(row) = self.rows.get_mut(&key).filter(|r| !r.dead_at(now)) else {
            return Bind::Gone;
        };
        match row.principal {
            None => {
                row.principal = Some(who);
                Bind::Bound
            }
            Some(p) if p == who => Bind::Bound,
            Some(_) if f == Some(Fault::BindOverwrites) => {
                row.principal = Some(who);
                Bind::Bound
            }
            Some(_) => {
                self.rows.remove(&key);
                Bind::Discarded
            }
        }
    }

    /// Sets the stale-refusal mark of the pending authorization under
    /// `key` (D53).
    pub fn mark_stale(&mut self, key: Key, now: Tick, f: Option<Fault>) -> Mark {
        self.sweep(now, f);
        match self.rows.get_mut(&key).filter(|r| !r.dead_at(now)) {
            None => Mark::Gone,
            Some(r) if r.stale_recorded => Mark::Already,
            Some(r) => {
                r.stale_recorded = true;
                Mark::First
            }
        }
    }

    /// Clears the mark after a failed write, so the next page writes the
    /// record again (D53).
    pub fn unmark_stale(&mut self, key: Key, now: Tick, f: Option<Fault>) {
        self.sweep(now, f);
        if let Some(r) = self.rows.get_mut(&key) {
            r.stale_recorded = false;
        }
    }

    /// Removes the row under `key`, whatever it holds.
    pub fn remove(&mut self, key: Key, now: Tick, f: Option<Fault>) {
        self.rows.remove(&key);
        self.sweep(now, f);
    }
}

/// How writing a new row went, as a route sees it.
enum Wrote {
    /// The row is stored.
    Created,
    /// The store is at its bound.
    AtBound,
    /// The call failed.
    Failed,
    /// [`Fault::SplitBound`]: counted under the bound; the insert is the
    /// request's next step.
    Deferred,
}

/// Where a browser is in its flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Leg {
    /// Not started.
    Idle,
    /// Its first request is in flight.
    Starting,
    /// Sent to the provider with its login cookie.
    AtProvider,
    /// Back from the provider, signed in as `who`, sent to the consent
    /// page with its authorization cookie.
    AtConsent {
        /// Whose session the browser now holds.
        who: Person,
    },
    /// Finished: signed in, or the consent answered.
    Finished,
    /// Its first request was refused with this answer; nothing was sent on.
    Refused(Answer),
}

/// One browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Browser {
    /// Where it is.
    pub leg: Leg,
    /// Requests sent in this leg.
    pub sent: u8,
}

/// A request an instance has in flight, between two of its store calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Request {
    /// The login row is saved; the login's audit write is next, then the
    /// redirect, or on a host Reject the removal (ADR-0006).
    LoginSaved {
        /// The flow.
        flow: Flow,
    },
    /// The pending authorization is saved; its login's row is next.
    AuthorizationSaved {
        /// The flow.
        flow: Flow,
    },
    /// `/authorize`'s login did not start; the pending authorization is
    /// removed next, then `answer` is given.
    Unwind {
        /// The flow.
        flow: Flow,
        /// What the route answers once the row is removed.
        answer: Answer,
    },
    /// The callback took a login `/authorize` started; the pending
    /// authorization learns who signed in next.
    Bind {
        /// The flow.
        flow: Flow,
        /// Who signed in.
        who: Person,
    },
    /// The consent page set the stale mark; the record's write is next.
    StaleMarked {
        /// The flow.
        flow: Flow,
    },
    /// [`Fault::SplitTake`]: the row was read; the delete is next.
    Read {
        /// The row's key.
        key: Key,
        /// The row as read.
        row: Row,
        /// The person on the request: who signed in, at a callback, or
        /// whose session answers, at the consent.
        who: Person,
    },
    /// [`Fault::SplitBound`]: the count was under the bound; the insert is
    /// next.
    Counted {
        /// The row's key.
        key: Key,
        /// The row to insert.
        row: Row,
    },
    /// [`Fault::SplitStaleMark`]: the mark was read unset; the write is
    /// next.
    StaleRead {
        /// The flow.
        flow: Flow,
    },
}

impl Request {
    /// Whether the next step writes an audit record, whose outcome the
    /// checker chooses.
    fn writes_audit(&self) -> bool {
        matches!(
            self,
            Request::LoginSaved { .. } | Request::StaleMarked { .. }
        )
    }
}

/// What a route answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Answer {
    /// 303 to the provider, with the login cookie (and, for `/authorize`,
    /// the authorization cookie).
    ToProvider,
    /// 303 to the consent page (the callback of a login `/authorize`
    /// started).
    ToConsent,
    /// 200, the consent page.
    Page,
    /// The flow is finished: a session and a redirect, or the consent
    /// answer's redirect with a code or `access_denied`.
    Finished,
    /// 503: too many pending rows (`too_many_pending`).
    AtBound,
    /// 503: the store could not be written or read (ADR-0024).
    Unavailable,
    /// 400, no such pending row (`unknown_state`, `pending_unknown`).
    Unknown,
    /// 400, the pending row was dead (`login_expired`, `pending_expired`).
    Expired,
    /// 400, the pending authorization belongs to another person
    /// (`principal_mismatch`, or discarded, D44).
    Discarded,
    /// 400, the session is too old for the request (`auth_stale`, D53).
    Stale,
    /// The host's status: it rejected the audit write (ADR-0006).
    Rejected,
}

/// What a step did that a property needs and the state does not show.
/// Nothing here feeds back into the steps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct History {
    /// Every key whose write the store acknowledged to the request that
    /// made it.
    pub acked: BTreeSet<Key>,
    /// Every key whose browser was sent on: to the provider for a login,
    /// and for a pending authorization, to the provider with its cookie.
    pub sent_on: BTreeSet<Key>,
    /// A browser was sent on with a row the store no longer held: it died
    /// and was removed between its write and the redirect.
    pub sent_on_gone: bool,
    /// How many calls got each row to finish it.
    pub taken: BTreeMap<Key, u8>,
    /// A row was handed out to finish when it was dead.
    pub dead_row_taken: bool,
    /// The tick of the last store call that took effect.
    pub last_call: Option<Tick>,
    /// A route answered `AtBound` while fewer than the bound's live rows
    /// of that kind were held.
    pub refused_under_bound: bool,
    /// How many stale-refusal records were written per flow.
    pub stale_records: BTreeMap<Flow, u8>,
    /// A take found a dead row.
    pub saw_expired: bool,
    /// A pending authorization was discarded for another person.
    pub saw_discard: bool,
    /// Keys a browser was sent on with that a call removed while dead,
    /// other than by a take that answered `Expired` for them.
    pub removed_dead: BTreeSet<Key>,
    /// A take answered `Unknown` for a row another call removed when it
    /// died.
    pub saw_unknown_after_sweep: bool,
    /// An authorization finished for someone other than its row's
    /// [`Row::first_bound`].
    pub finished_for_another: bool,
}

/// The whole model state: the store, the instances' requests in flight,
/// the browsers and the clock.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    /// The store's clock, the only clock the protocol reads (ADR-0024
    /// Q2).
    pub now: Tick,
    /// The shared store.
    pub store: Store,
    /// Each instance's request in flight.
    pub requests: Vec<Option<Request>>,
    /// Each flow's browser.
    pub browsers: Vec<Browser>,
    /// What the properties read.
    pub history: History,
}

/// One step: a browser's request reaching an instance, an instance's
/// request taking its next step, or the world moving.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// The clock moves one tick.
    Tick,
    /// The store's health changes.
    Health(Health),
    /// `GET /login` reaches instance `at` and writes the login row.
    Login {
        /// The instance.
        at: Instance,
        /// The flow.
        flow: Flow,
    },
    /// `GET /authorize` reaches `at` and writes the pending authorization,
    /// started under a stale session of `under`, or signed out.
    Authorize {
        /// The instance.
        at: Instance,
        /// The flow.
        flow: Flow,
        /// Whose session, too old for the request, the browser holds.
        under: Option<Person>,
    },
    /// `GET /callback` reaches `at`, with `who` signed in at the provider,
    /// and takes the login row.
    Callback {
        /// The instance.
        at: Instance,
        /// The flow.
        flow: Flow,
        /// Who signed in.
        who: Person,
    },
    /// `GET /consent` reaches `at`; the session is `fresh` enough or not
    /// (D18a).
    ConsentPage {
        /// The instance.
        at: Instance,
        /// The flow.
        flow: Flow,
        /// Whether the session is fresh enough.
        fresh: bool,
    },
    /// `POST /consent` reaches `at` and takes the pending authorization.
    ConsentAnswer {
        /// The instance.
        at: Instance,
        /// The flow.
        flow: Flow,
    },
    /// The request in flight at `at` takes its next step; `ok` is the
    /// audit write's outcome where the step writes one.
    Continue {
        /// The instance.
        at: Instance,
        /// Whether the audit write succeeds.
        ok: bool,
    },
    /// The request in flight at `at` is dropped: the client went away, or
    /// the instance stopped. What it wrote stays until it expires.
    Drop {
        /// The instance.
        at: Instance,
    },
}

/// The model: a configuration, and the functions over [`State`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingModel {
    /// Its bounds.
    pub config: Config,
}

impl PendingModel {
    /// A model with `config`'s bounds.
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// The one initial state: an empty store that answers, at tick 0.
    pub fn init_state(&self) -> State {
        State {
            now: 0,
            store: Store::new(),
            requests: vec![None; self.config.instances],
            browsers: vec![
                Browser {
                    leg: Leg::Idle,
                    sent: 0
                };
                self.config.flows()
            ],
            history: History::default(),
        }
    }

    /// Every action enabled in `s`, in a fixed order.
    pub fn actions(&self, s: &State, out: &mut Vec<Action>) {
        let c = &self.config;
        if s.now < c.horizon {
            out.push(Action::Tick);
        }
        for h in [Health::Up, Health::Down, Health::CommitsThenFails] {
            if h != s.store.health {
                out.push(Action::Health(h));
            }
        }
        for at in 0..c.instances {
            if let Some(req) = &s.requests[at] {
                out.push(Action::Continue { at, ok: true });
                if req.writes_audit() {
                    out.push(Action::Continue { at, ok: false });
                }
                out.push(Action::Drop { at });
                continue;
            }
            for (flow, &b) in s.browsers.iter().enumerate().take(c.flows()) {
                match b.leg {
                    Leg::Idle if c.is_authorization(flow) => {
                        for under in [None, Some(c.people[0])] {
                            out.push(Action::Authorize { at, flow, under });
                        }
                    }
                    Leg::Idle => out.push(Action::Login { at, flow }),
                    Leg::AtProvider if b.sent < c.deliveries => {
                        if c.is_authorization(flow) {
                            for &who in &c.people {
                                out.push(Action::Callback { at, flow, who });
                            }
                        } else {
                            let who = c.people[0];
                            out.push(Action::Callback { at, flow, who });
                        }
                    }
                    Leg::AtConsent { .. } if b.sent < c.deliveries => {
                        out.push(Action::ConsentPage {
                            at,
                            flow,
                            fresh: true,
                        });
                        out.push(Action::ConsentPage {
                            at,
                            flow,
                            fresh: false,
                        });
                        out.push(Action::ConsentAnswer { at, flow });
                    }
                    _ => {}
                }
            }
        }
    }

    /// Applies `a` to `s`: the next state, and what a route answered in
    /// this step, if one did. `None` when `a` is not enabled in `s`.
    pub fn step(&self, s: &State, a: Action) -> Option<(State, Option<Answer>)> {
        let mut n = s.clone();
        let answer = match a {
            Action::Tick => {
                if n.now >= self.config.horizon {
                    return None;
                }
                n.now += 1;
                None
            }
            Action::Health(h) => {
                n.store.health = h;
                None
            }
            Action::Drop { at } => {
                n.requests.get_mut(at)?.take()?;
                None
            }
            Action::Login { at, flow } => {
                self.idle(&mut n, at, flow, false)?;
                self.start_login(&mut n, at, flow)
            }
            Action::Authorize { at, flow, under } => {
                self.idle(&mut n, at, flow, true)?;
                self.authorize(&mut n, at, flow, under)
            }
            Action::Callback { at, flow, who } => {
                self.deliver(&mut n, at, flow, |l| l == Leg::AtProvider)?;
                self.callback(&mut n, at, flow, who)
            }
            Action::ConsentPage { at, flow, fresh } => {
                let who = self.at_consent(&mut n, at, flow)?;
                self.consent_page(&mut n, at, flow, who, fresh)
            }
            Action::ConsentAnswer { at, flow } => {
                let who = self.at_consent(&mut n, at, flow)?;
                self.consent_answer(&mut n, at, flow, who)
            }
            Action::Continue { at, ok } => {
                let req = n.requests.get_mut(at)?.take()?;
                if !ok && !req.writes_audit() {
                    return None;
                }
                self.resume(&mut n, at, req, ok)
            }
        };
        for row in n.store.rows.values_mut() {
            if row.first_bound.is_none() {
                row.first_bound = row.principal;
            }
        }
        Some((n, answer))
    }

    /// Checks that instance `at` is free and the flow is a browser not yet
    /// started of the right kind, and marks it starting.
    fn idle(&self, n: &mut State, at: Instance, flow: Flow, authz: bool) -> Option<()> {
        let free = n.requests.get(at)?.is_none();
        let b = n.browsers.get_mut(flow)?;
        if !free || b.leg != Leg::Idle || self.config.is_authorization(flow) != authz {
            return None;
        }
        b.leg = Leg::Starting;
        Some(())
    }

    /// Checks that instance `at` is free and the browser may send another
    /// request in a leg `leg_ok` accepts, and counts it.
    fn deliver(
        &self,
        n: &mut State,
        at: Instance,
        flow: Flow,
        leg_ok: impl Fn(Leg) -> bool,
    ) -> Option<Leg> {
        let free = n.requests.get(at)?.is_none();
        let b = n.browsers.get_mut(flow)?;
        if !free || !leg_ok(b.leg) || b.sent >= self.config.deliveries {
            return None;
        }
        b.sent += 1;
        Some(b.leg)
    }

    /// [`Self::deliver`] for the consent leg: whose session the browser
    /// holds.
    fn at_consent(&self, n: &mut State, at: Instance, flow: Flow) -> Option<Person> {
        match self.deliver(n, at, flow, |l| matches!(l, Leg::AtConsent { .. }))? {
            Leg::AtConsent { who } => Some(who),
            _ => None,
        }
    }

    /// One store call at `n.now`: its result, or `None` when the call
    /// failed. A call that took effect is recorded in `last_call`, and the
    /// dead rows it removed in `removed_dead`.
    fn call<T>(
        &self,
        n: &mut State,
        op: impl FnOnce(&mut Store, Tick, Option<Fault>) -> T,
    ) -> Option<T> {
        let now = n.now;
        let f = self.config.fault;
        if n.store.health == Health::Down {
            return None;
        }
        let dead: Vec<Key> = n
            .store
            .rows
            .iter()
            .filter(|(_, r)| r.dead_at(now))
            .map(|(k, _)| *k)
            .collect();
        let t = op(&mut n.store, now, f);
        n.history.last_call = Some(now);
        for k in dead {
            if n.history.sent_on.contains(&k) && !n.store.rows.contains_key(&k) {
                n.history.removed_dead.insert(k);
            }
        }
        match n.store.health {
            Health::CommitsThenFails => None,
            _ => Some(t),
        }
    }

    /// A new row, live for `ttl` ticks.
    fn new_row(&self, n: &State, principal: Option<Person>) -> Row {
        Row {
            expires: n.now.saturating_add(self.config.ttl),
            principal,
            stale_recorded: false,
            first_bound: principal,
        }
    }

    /// Writes a new row under `key`, for `principal` if a pending
    /// authorization.
    fn put(&self, n: &mut State, at: Instance, key: Key, principal: Option<Person>) -> Wrote {
        let row = self.new_row(n, principal);
        let bound = self.config.bound(key.0);
        if self.config.fault == Some(Fault::SplitBound) {
            let under = self.call(n, |st, now, f| {
                st.sweep(now, f);
                st.count(key.0) < bound
            });
            return match under {
                Some(true) => {
                    n.requests[at] = Some(Request::Counted { key, row });
                    Wrote::Deferred
                }
                Some(false) => self.at_bound(n, key.0),
                None => Wrote::Failed,
            };
        }
        match self.call(n, |st, now, f| st.put(key, row, bound, now, f)) {
            Some(Put::Created) => {
                n.history.acked.insert(key);
                Wrote::Created
            }
            Some(Put::AtBound) => self.at_bound(n, key.0),
            None => Wrote::Failed,
        }
    }

    /// Records a refusal at the bound, noting one made while fewer than
    /// the bound's live rows were held.
    fn at_bound(&self, n: &mut State, kind: Kind) -> Wrote {
        if n.store.live(kind, n.now) < self.config.bound(kind) {
            n.history.refused_under_bound = true;
        }
        Wrote::AtBound
    }

    /// `Oidc::start`: the login row, then the audit write and the redirect
    /// (ADR-0005; ADR-0006, "record the pending login, then write").
    fn start_login(&self, n: &mut State, at: Instance, flow: Flow) -> Option<Answer> {
        match self.put(n, at, (Kind::Login, flow), None) {
            Wrote::Deferred => None,
            Wrote::Created => {
                n.requests[at] = Some(Request::LoginSaved { flow });
                None
            }
            Wrote::AtBound => self.login_refused(n, at, flow, Answer::AtBound),
            Wrote::Failed if self.config.fault == Some(Fault::IgnoreFailedWrite) => {
                self.redirect(n, flow)
            }
            Wrote::Failed => self.login_refused(n, at, flow, Answer::Unavailable),
        }
    }

    /// A login that does not start: a plain login answers now; one
    /// `/authorize` started removes its pending authorization first.
    fn login_refused(&self, n: &mut State, at: Instance, flow: Flow, a: Answer) -> Option<Answer> {
        if self.config.is_authorization(flow) {
            n.requests[at] = Some(Request::Unwind { flow, answer: a });
            None
        } else {
            self.refuse_start(n, flow, a)
        }
    }

    /// The browser's first request is refused: nothing is sent on.
    fn refuse_start(&self, n: &mut State, flow: Flow, a: Answer) -> Option<Answer> {
        n.browsers[flow].leg = Leg::Refused(a);
        Some(a)
    }

    /// 303 to the provider: the browser carries the login's state, and
    /// for `/authorize` the pending authorization's id.
    fn redirect(&self, n: &mut State, flow: Flow) -> Option<Answer> {
        let mut keys = vec![(Kind::Login, flow)];
        if self.config.is_authorization(flow) {
            keys.push((Kind::Authorization, flow));
        }
        for key in keys {
            n.history.sent_on.insert(key);
            if !n.store.rows.contains_key(&key) {
                n.history.sent_on_gone = true;
            }
        }
        n.browsers[flow] = Browser {
            leg: Leg::AtProvider,
            sent: 0,
        };
        Some(Answer::ToProvider)
    }

    /// `authorize`: the pending authorization, then its login.
    fn authorize(
        &self,
        n: &mut State,
        at: Instance,
        flow: Flow,
        under: Option<Person>,
    ) -> Option<Answer> {
        match self.put(n, at, (Kind::Authorization, flow), under) {
            Wrote::Deferred => None,
            Wrote::Created => {
                n.requests[at] = Some(Request::AuthorizationSaved { flow });
                None
            }
            Wrote::AtBound => self.refuse_start(n, flow, Answer::AtBound),
            Wrote::Failed => self.refuse_start(n, flow, Answer::Unavailable),
        }
    }

    /// `callback`: takes the login row (ADR-0005, checks 2 and 3).
    fn callback(&self, n: &mut State, at: Instance, flow: Flow, who: Person) -> Option<Answer> {
        let key = (Kind::Login, flow);
        if self.config.fault == Some(Fault::SplitTake) {
            return self.read_to_take(n, at, key, who);
        }
        match self.call(n, |st, now, f| st.take(key, now, f)) {
            None => Some(Answer::Unavailable),
            Some(Take::Unknown) => self.unknown(n, key),
            Some(Take::Expired) => {
                n.history.saw_expired = true;
                n.history.removed_dead.remove(&key);
                Some(Answer::Expired)
            }
            Some(Take::Taken(row)) => self.took(n, at, key, row, who),
        }
    }

    /// A take found no row under `key`: `unknown_state` or
    /// `pending_unknown`, including for a row that died and was removed by
    /// another call before this one (ADR-0024 Q2).
    fn unknown(&self, n: &mut State, key: Key) -> Option<Answer> {
        if n.history.removed_dead.contains(&key) {
            n.history.saw_unknown_after_sweep = true;
        }
        Some(Answer::Unknown)
    }

    /// A call got `row` under `key` to finish it.
    fn took(&self, n: &mut State, at: Instance, key: Key, row: Row, who: Person) -> Option<Answer> {
        *n.history.taken.entry(key).or_insert(0) += 1;
        if row.dead_at(n.now) {
            n.history.dead_row_taken = true;
        }
        let (kind, flow) = key;
        match kind {
            Kind::Login if self.config.is_authorization(flow) => {
                n.requests[at] = Some(Request::Bind { flow, who });
                None
            }
            Kind::Login => {
                n.browsers[flow].leg = Leg::Finished;
                Some(Answer::Finished)
            }
            // `consent_answer` check 5: the principal it was started under
            // or shown to.
            Kind::Authorization if row.principal == Some(who) => {
                if row.first_bound != Some(who) {
                    n.history.finished_for_another = true;
                }
                n.browsers[flow].leg = Leg::Finished;
                Some(Answer::Finished)
            }
            Kind::Authorization => Some(Answer::Discarded),
        }
    }

    /// [`Fault::SplitTake`]'s first half: a read; the delete is the next
    /// step.
    fn read_to_take(&self, n: &mut State, at: Instance, key: Key, who: Person) -> Option<Answer> {
        match self.call(n, |st, now, f| st.read(key, now, f)) {
            None => Some(Answer::Unavailable),
            Some(None) => Some(Answer::Unknown),
            Some(Some(row)) => {
                n.requests[at] = Some(Request::Read { key, row, who });
                None
            }
        }
    }

    /// `consent_page`: binds or discards (D44), then, for a session too
    /// old, the stale mark (D53).
    fn consent_page(
        &self,
        n: &mut State,
        at: Instance,
        flow: Flow,
        who: Person,
        fresh: bool,
    ) -> Option<Answer> {
        let key = (Kind::Authorization, flow);
        match self.call(n, |st, now, f| st.bind(key, who, now, f)) {
            None => return Some(Answer::Unavailable),
            Some(Bind::Gone) => return Some(Answer::Unknown),
            Some(Bind::Discarded) => {
                n.history.saw_discard = true;
                return Some(Answer::Discarded);
            }
            Some(Bind::Bound) if fresh => return Some(Answer::Page),
            Some(Bind::Bound) => {}
        }
        if self.config.fault == Some(Fault::SplitStaleMark) {
            let unset = self.call(n, |st, now, f| {
                st.read(key, now, f).map(|r| !r.stale_recorded)
            });
            return match unset {
                None => Some(Answer::Unavailable),
                Some(Some(true)) => {
                    n.requests[at] = Some(Request::StaleRead { flow });
                    None
                }
                Some(_) => Some(Answer::Stale),
            };
        }
        match self.call(n, |st, now, f| st.mark_stale(key, now, f)) {
            None => Some(Answer::Unavailable),
            Some(Mark::Gone) => Some(Answer::Unknown),
            Some(Mark::Already) => Some(Answer::Stale),
            Some(Mark::First) => {
                n.requests[at] = Some(Request::StaleMarked { flow });
                None
            }
        }
    }

    /// `consent_answer`: takes the pending authorization (check 3), never
    /// a dead one (check 4).
    fn consent_answer(
        &self,
        n: &mut State,
        at: Instance,
        flow: Flow,
        who: Person,
    ) -> Option<Answer> {
        let key = (Kind::Authorization, flow);
        if self.config.fault == Some(Fault::SplitTake) {
            return self.read_to_take(n, at, key, who);
        }
        match self.call(n, |st, now, f| st.take(key, now, f)) {
            None => Some(Answer::Unavailable),
            Some(Take::Unknown) => self.unknown(n, key),
            Some(Take::Expired) => {
                n.history.saw_expired = true;
                n.history.removed_dead.remove(&key);
                Some(Answer::Expired)
            }
            Some(Take::Taken(row)) => self.took(n, at, key, row, who),
        }
    }

    /// The next step of a request in flight.
    fn resume(&self, n: &mut State, at: Instance, req: Request, ok: bool) -> Option<Answer> {
        match req {
            Request::LoginSaved { flow } if ok => self.redirect(n, flow),
            Request::LoginSaved { flow } => {
                // The host rejected the audit write: the row goes; a
                // failed removal leaves it until it expires.
                let key = (Kind::Login, flow);
                self.call(n, |st, now, f| st.remove(key, now, f));
                self.login_refused(n, at, flow, Answer::Rejected)
            }
            Request::AuthorizationSaved { flow } => self.start_login(n, at, flow),
            Request::Unwind { flow, answer } => {
                let key = (Kind::Authorization, flow);
                self.call(n, |st, now, f| st.remove(key, now, f));
                self.refuse_start(n, flow, answer)
            }
            Request::Bind { flow, who } => {
                // A failed bind answers 503 and signs no one in, so no
                // browser reaches the page with the row left unbound
                // (ADR-0024 Q3). The login row is spent: a replay of the
                // callback answers `Unknown`. Whatever a bind that answered
                // says, the callback continues to the consent page, which
                // binds again before it shows anything (`callback` in
                // `src/oidc.rs`).
                let key = (Kind::Authorization, flow);
                match self.call(n, |st, now, f| st.bind(key, who, now, f)) {
                    None => return Some(Answer::Unavailable),
                    Some(Bind::Discarded) => n.history.saw_discard = true,
                    Some(_) => {}
                }
                n.browsers[flow] = Browser {
                    leg: Leg::AtConsent { who },
                    sent: 0,
                };
                Some(Answer::ToConsent)
            }
            Request::StaleMarked { flow } if ok => {
                *n.history.stale_records.entry(flow).or_insert(0) += 1;
                Some(Answer::Stale)
            }
            Request::StaleMarked { flow } => {
                let key = (Kind::Authorization, flow);
                self.call(n, |st, now, f| st.unmark_stale(key, now, f));
                Some(Answer::Stale)
            }
            Request::Read { key, row, who } => {
                match self.call(n, |st, _, _| st.rows.remove(&key)) {
                    None => Some(Answer::Unavailable),
                    Some(_) => self.took(n, at, key, row, who),
                }
            }
            Request::Counted { key, row } => {
                if self.call(n, |st, _, _| st.rows.insert(key, row)).is_none() {
                    return match key.0 {
                        Kind::Login => self.login_refused(n, at, key.1, Answer::Unavailable),
                        Kind::Authorization => self.refuse_start(n, key.1, Answer::Unavailable),
                    };
                }
                n.history.acked.insert(key);
                n.requests[at] = Some(match key.0 {
                    Kind::Login => Request::LoginSaved { flow: key.1 },
                    Kind::Authorization => Request::AuthorizationSaved { flow: key.1 },
                });
                None
            }
            Request::StaleRead { flow } => {
                let key = (Kind::Authorization, flow);
                let set = self.call(n, |st, _, _| match st.rows.get_mut(&key) {
                    Some(r) => {
                        r.stale_recorded = true;
                        true
                    }
                    None => false,
                });
                match set {
                    None => Some(Answer::Unavailable),
                    Some(false) => Some(Answer::Unknown),
                    Some(true) => {
                        n.requests[at] = Some(Request::StaleMarked { flow });
                        None
                    }
                }
            }
        }
    }
}

/// The properties, as functions of one state, so that the checker and a
/// later oracle test read the same statements.
pub mod properties {
    use super::{Kind, Leg, PendingModel, State};

    /// (a) At most one call finishes a given pending row: of two
    /// instances that take it, one gets it (ADR-0021 D93; ADR-0005,
    /// check 2).
    pub fn one_take_per_row(_: &PendingModel, s: &State) -> bool {
        s.history.taken.values().all(|&n| n <= 1)
    }

    /// (b), first half: a row is never handed out to finish once dead
    /// (ADR-0005, check 3; `pending_expired`).
    pub fn no_dead_row_finishes(_: &PendingModel, s: &State) -> bool {
        !s.history.dead_row_taken
    }

    /// (b), second half: the store removes a dead row. After any store
    /// call that took effect at tick `t`, it holds no row dead at `t`
    /// (ADR-0021 D93: "removed by the store and not only skipped").
    pub fn store_removes_dead_rows(_: &PendingModel, s: &State) -> bool {
        match s.history.last_call {
            None => true,
            Some(t) => s.store.rows.values().all(|r| !r.dead_at(t)),
        }
    }

    /// (c) No login starts on a state that was not saved: a browser is
    /// sent on only with keys whose write the store acknowledged to the
    /// request that sent it (ADR-0021 D93). This is the write, not the row
    /// at the redirect: a row may die and be removed between the two
    /// ([`a_browser_is_sent_on_with_a_row_gone`]), and its callback is
    /// then refused like any late one.
    pub fn sent_on_only_when_saved(_: &PendingModel, s: &State) -> bool {
        s.history.sent_on.is_subset(&s.history.acked)
    }

    /// An authorization finishes only for the person it was started under
    /// or first bound to, at the callback or the consent page (D18a, D44).
    pub fn finishes_only_for_the_bound_person(_: &PendingModel, s: &State) -> bool {
        !s.history.finished_for_another
    }

    /// (d), first half: no row is created past the bound (ADR-0005, "The
    /// table is bounded").
    pub fn within_bound(m: &PendingModel, s: &State) -> bool {
        s.store.count(Kind::Login) <= m.config.login_bound
            && s.store.count(Kind::Authorization) <= m.config.authorization_bound
    }

    /// (d), second half: a route answers `AtBound` (503) only when the
    /// store holds the bound's live rows of that kind: dead rows never
    /// hold a slot (ADR-0024).
    pub fn refused_only_at_bound(_: &PendingModel, s: &State) -> bool {
        !s.history.refused_under_bound
    }

    /// A stale refusal is recorded at most once per pending
    /// authorization (D53), now that the mark is a store write
    /// (ADR-0021 D93).
    pub fn stale_recorded_once(_: &PendingModel, s: &State) -> bool {
        s.history.stale_records.values().all(|&n| n <= 1)
    }

    /// Reachable: a plain login finishes.
    pub fn a_login_finishes(m: &PendingModel, s: &State) -> bool {
        (0..m.config.logins).any(|f| s.browsers[f].leg == Leg::Finished)
    }

    /// Reachable: an authorization finishes.
    pub fn an_authorization_finishes(m: &PendingModel, s: &State) -> bool {
        (m.config.logins..s.browsers.len()).any(|f| s.browsers[f].leg == Leg::Finished)
    }

    /// Reachable: a route answers 503 at the bound.
    pub fn a_start_is_refused_at_the_bound(_: &PendingModel, s: &State) -> bool {
        s.browsers
            .iter()
            .any(|b| b.leg == Leg::Refused(super::Answer::AtBound))
    }

    /// Reachable: a route answers 503 because the store failed.
    pub fn a_start_is_refused_by_a_failed_write(_: &PendingModel, s: &State) -> bool {
        s.browsers
            .iter()
            .any(|b| b.leg == Leg::Refused(super::Answer::Unavailable))
    }

    /// Reachable: a take finds a dead row.
    pub fn a_dead_row_is_refused(_: &PendingModel, s: &State) -> bool {
        s.history.saw_expired
    }

    /// Reachable: a pending authorization is discarded for another
    /// person.
    pub fn an_authorization_is_discarded(_: &PendingModel, s: &State) -> bool {
        s.history.saw_discard
    }

    /// Reachable: a stale refusal is recorded.
    pub fn a_stale_refusal_is_recorded(_: &PendingModel, s: &State) -> bool {
        !s.history.stale_records.is_empty()
    }

    /// Reachable: a take answers `Unknown` (`unknown_state`,
    /// `pending_unknown`) for a row that died and was removed by another
    /// call, not `Expired` (ADR-0024 Q2).
    pub fn a_swept_row_answers_unknown(_: &PendingModel, s: &State) -> bool {
        s.history.saw_unknown_after_sweep
    }

    /// Reachable: a browser is sent on with a row that died and was
    /// removed after its write was acknowledged, so (c) is about the write.
    pub fn a_browser_is_sent_on_with_a_row_gone(_: &PendingModel, s: &State) -> bool {
        s.history.sent_on_gone
    }
}
