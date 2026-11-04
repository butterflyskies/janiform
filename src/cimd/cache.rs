//! The resolver: a `client_id` to a validated document, through the
//! cache and its revalidation, the attempt interval, the per-client fetch
//! cap, shared fetches and the in-flight cap (invariants 33 and 35; D60,
//! D61, D72).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use openidconnect::url::Url;
use tokio::sync::watch;

use super::document::{DocRefusal, Document};
use super::transport::{Answer, FetchError, Fetched, Transport, Validators};
use crate::clock::Clock;

/// The resolver's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) attempt_interval: Duration,
    pub(crate) default_ttl: Duration,
    pub(crate) floor: Duration,
    pub(crate) ceiling: Duration,
    pub(crate) capacity: usize,
    /// The most attempts remembered; the oldest is forgotten first.
    pub(crate) attempt_capacity: usize,
    pub(crate) max_in_flight: usize,
    /// The most fetches of one id's document per window, one attempt
    /// interval long. The fetch that opens a window is never refused by
    /// the cap, so zero allows one, as one does.
    pub(crate) fetch_cap: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            attempt_interval: super::ATTEMPT_INTERVAL,
            default_ttl: super::DEFAULT_CACHE_TTL,
            floor: super::CACHE_FLOOR,
            ceiling: super::CACHE_CEILING,
            capacity: super::CACHE_CAPACITY,
            attempt_capacity: super::ATTEMPT_CAPACITY,
            max_in_flight: super::MAX_IN_FLIGHT,
            fetch_cap: super::FETCH_CAP,
        }
    }
}

/// Why no document was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveError {
    /// The fetch failed.
    Fetch(FetchError),
    /// The document was refused.
    Document(DocRefusal),
    /// Nothing reusable, and a failed attempt for this id was made within
    /// the attempt interval, or its fetch cap is spent in its window
    /// (D72).
    Throttled,
    /// The instance already runs its most fetches at once.
    Overloaded,
}

impl ResolveError {
    /// The status `/authorize` answers on its error page (invariant 36).
    pub(crate) fn status(self) -> http::StatusCode {
        match self {
            Self::Fetch(f) if f.transient() => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::Throttled | Self::Overloaded => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::Fetch(_) | Self::Document(_) => http::StatusCode::BAD_REQUEST,
        }
    }
}

impl ResolveError {
    /// The failure's stable tag, for `tracing`.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::Fetch(f) => f.tag(),
            Self::Document(d) => d.tag(),
            Self::Throttled => "throttled",
            Self::Overloaded => "overloaded",
        }
    }
}

/// Whether, and how, a document may be reused (D61, D72).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reuse {
    /// Never kept: fetched again at every request.
    Never,
    /// Kept, but asked about before every reuse, by a conditional request
    /// when the response gave a validator; with none, not kept.
    Revalidate,
    /// Reused without asking for this long; after it, asked about as
    /// [`Reuse::Revalidate`] is.
    For(Duration),
}

/// How a document may be reused, from its response's `Cache-Control`
/// (D61, D72).
///
/// janiform's cache answers every person's sign-in, so it is a shared
/// cache (RFC 9111, section 3), and `no-store` and `private`, with or
/// without a value, mean [`Reuse::Never`] (sections 5.2.2.5 and 5.2.2.7);
/// either wins over everything else. `no-cache`, with or without a value,
/// means [`Reuse::Revalidate`] (section 5.2.2.4; a field list is read as
/// the whole response, which the section allows). Otherwise `s-maxage`,
/// then `max-age`; with neither, or neither a number, the default; every
/// lifetime held between the floor and the ceiling. Directive names are
/// read in any case (RFC 9111, section 5.2).
pub(crate) fn reuse_from(cache_control: Option<&str>, settings: &Settings) -> Reuse {
    let mut max_age = None;
    let mut s_maxage = None;
    let mut no_cache = false;
    for directive in cache_control.unwrap_or_default().split(',') {
        let (name, value) = match directive.split_once('=') {
            Some((name, value)) => (name, Some(value.trim())),
            None => (directive, None),
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "no-store" | "private" => return Reuse::Never,
            "no-cache" => no_cache = true,
            "max-age" => max_age = value.and_then(seconds),
            "s-maxage" => s_maxage = value.and_then(seconds),
            _ => {}
        }
    }
    if no_cache {
        return Reuse::Revalidate;
    }
    let life = s_maxage
        .or(max_age)
        .map_or(settings.default_ttl, Duration::from_secs);
    Reuse::For(life.clamp(settings.floor, settings.ceiling))
}

/// A delta-seconds value (RFC 9111, section 1.2.2), quoted or not; one too
/// large for a `u64` is read as the largest, which the ceiling cuts.
fn seconds(v: &str) -> Option<u64> {
    let v = v.trim_matches('"');
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(v.parse().unwrap_or(u64::MAX))
}

/// A cached document: reused without asking while the monotonic reading
/// is before `until`; at or after it, kept only to be revalidated, which
/// needs a validator (D72).
struct Entry {
    document: Arc<Document>,
    until: Duration,
    /// What the conditional request sends. An entry past `until` with
    /// none is dropped by [`Resolver::step`], never revalidated.
    validators: Validators,
    /// The stored response's rule, for a 304 that gives no
    /// `Cache-Control` of its own (RFC 9111, section 4.3.4).
    reuse: Reuse,
}

/// What a fetch in flight will answer, for the requests that wait on it:
/// `None` until it does.
type Outcome = Option<Result<Arc<Document>, ResolveError>>;

/// An attempt: when, on the monotonic reading, and its place in
/// [`Attempts::order`], with what the id's fetches in the interval hold
/// it to.
#[derive(Clone, Copy)]
struct Stamp {
    /// The last attempt's start. The stamp lives until `at` plus the
    /// interval, which is never before `window` plus the interval.
    at: Duration,
    seq: u64,
    /// Whether the last attempt holds the id for the interval: from its
    /// stamp until it answers a valid document (D60).
    held: bool,
    /// When the id's fetch window began, one interval long, and how many
    /// fetches started in it, revalidations included (D72): at least
    /// one, the fetch that opened it, as only [`Attempts::stamp`] sets it.
    window: Duration,
    fetches: usize,
}

/// The attempts the interval and the fetch cap are decided from, at most
/// `attempt_capacity` of them (D60, D72). Stamps are made in time order,
/// under the lock, so the oldest is at the front of `order`: expired ones
/// are popped from there, and past the cap the oldest is forgotten. Each
/// stamp is pushed once and popped once, so a request's work is O(1)
/// amortised, whatever the map holds. The fetch cap lives in the same
/// stamps, so it is held to the same bound and adds no map.
#[derive(Default)]
struct Attempts {
    /// The last attempt for each id.
    last: HashMap<Arc<str>, Stamp>,
    /// Every stamp still counted against the cap, oldest first. An entry
    /// whose `seq` is no longer the id's in `last` is stale: dropped when
    /// it reaches the front.
    order: VecDeque<(u64, Arc<str>)>,
    next: u64,
}

impl Attempts {
    /// Whether `id` may not be fetched at `now`: a failed attempt (or one
    /// not yet answered) within `interval`, or `fetch_cap` fetches started
    /// in its window, which is `interval` long.
    fn throttled(&self, id: &str, now: Duration, interval: Duration, fetch_cap: usize) -> bool {
        self.last.get(id).is_some_and(|s| {
            (s.held && now < s.at + interval)
                || (now < s.window + interval && s.fetches >= fetch_cap)
        })
    }

    /// Stamps `id` at `now`, held, and counts the fetch in its window, or
    /// opens a new window if the last one has passed. First it drops
    /// expired stamps from the front and then, at the cap, the oldest.
    fn stamp(&mut self, id: &str, now: Duration, interval: Duration, cap: usize) {
        // Read first, so the id's own count survives its stamp being the
        // oldest at the cap.
        let (window, fetches) = match self.last.get(id) {
            Some(s) if now < s.window + interval => (s.window, s.fetches + 1),
            _ => (now, 1),
        };
        while let Some((seq, oldest)) = self.order.front() {
            match self.last.get(oldest) {
                Some(s) if s.seq == *seq && now < s.at + interval => break,
                _ => self.pop_front(),
            }
        }
        while self.order.len() >= cap.max(1) {
            self.pop_front();
        }
        let seq = self.next;
        self.next += 1;
        let id: Arc<str> = Arc::from(id);
        self.order.push_back((seq, id.clone()));
        self.last.insert(
            id,
            Stamp {
                at: now,
                seq,
                held: true,
                window,
                fetches,
            },
        );
    }

    /// Drops the oldest entry of `order`, and its stamp if still current.
    fn pop_front(&mut self) {
        if let Some((seq, id)) = self.order.pop_front() {
            if self.last.get(&id).is_some_and(|s| s.seq == seq) {
                self.last.remove(&id);
            }
        }
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<String, Entry>,
    attempts: Attempts,
    /// The fetch in flight for each id.
    in_flight: HashMap<String, watch::Receiver<Outcome>>,
}

/// Resolves `client_id`s to documents for one instance.
///
/// Times are [`Clock::monotonic`] readings, so a step of the host's wall
/// clock neither ages nor revives an entry, nor reopens an interval.
pub(crate) struct Resolver {
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    settings: Settings,
    state: Mutex<State>,
}

/// What a request does, decided under the lock.
enum Step {
    Answer(Result<Arc<Document>, ResolveError>),
    Wait(watch::Receiver<Outcome>),
    /// Fetch, with the monotonic reading, and the expired entry to
    /// revalidate, if it has a validator.
    Fetch(watch::Sender<Outcome>, Duration, Option<Entry>),
}

/// Ends a fetch however its caller leaves: the id is no longer in flight,
/// and the requests waiting on it are answered, `Throttled` if the caller
/// went away before the fetch did (its attempt is stamped).
struct InFlight<'r> {
    resolver: &'r Resolver,
    id: &'r str,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.resolver.lock().in_flight.remove(self.id);
    }
}

impl Resolver {
    pub(crate) fn new(
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
        settings: Settings,
    ) -> Self {
        Self {
            transport,
            clock,
            settings,
            state: Mutex::default(),
        }
    }

    // Every critical section is a few map operations after their checks,
    // none of which can panic halfway, so a poisoned lock holds nothing
    // half-written.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The document for `client_id`, which has passed the syntax check.
    ///
    /// In order: a cached document still within its lifetime; else the
    /// fetch already in flight for the id, whose answer is shared; else,
    /// within the attempt interval of a failed attempt, or with the id's
    /// fetch cap spent in its window, `Throttled`, never a stored document
    /// its headers forbid reusing; else, with the in-flight cap reached,
    /// `Overloaded`, with no attempt stamped; else a fetch, stamped and
    /// counted before it is awaited, the hold cleared again if the fetch
    /// answers a valid document (D60, D61, D72).
    /// The fetch is conditional when an expired entry has a validator: a
    /// 304 renews that entry, and a 200 replaces it (D72).
    pub(crate) async fn resolve(&self, client_id: &str) -> Result<Arc<Document>, ResolveError> {
        let Ok(url) = Url::parse(client_id) else {
            return Err(ResolveError::Fetch(FetchError::Address));
        };
        let step = self.step(client_id);
        let (tx, at, stale) = match step {
            Step::Answer(answer) => return answer,
            Step::Wait(mut rx) => {
                return match rx.wait_for(Option::is_some).await {
                    Ok(outcome) => outcome.clone().unwrap_or(Err(ResolveError::Throttled)),
                    // The fetch's caller went away: its attempt counts.
                    Err(_) => Err(ResolveError::Throttled),
                };
            }
            Step::Fetch(tx, at, stale) => (tx, at, stale),
        };
        let _in_flight = InFlight {
            resolver: self,
            id: client_id,
        };
        let none = Validators::default();
        let asked = stale.as_ref().map_or(&none, |e| &e.validators);
        let answer = self.transport.fetch_if(&url, asked).await;
        let outcome = match answer {
            Err(e) => Err(ResolveError::Fetch(e)),
            Ok(Answer::NotModified {
                cache_control,
                validators,
            }) => match stale {
                // Nothing was asked, so a 304 has nothing to refer to.
                None => Err(ResolveError::Fetch(FetchError::Status(304))),
                Some(entry) => {
                    self.not_modified(client_id, entry, cache_control.as_deref(), validators, at)
                }
            },
            Ok(Answer::Document(fetched)) => self.fetched(client_id, fetched, at),
        };
        // ADR-0008's shape: an info event with an outcome tag, not an audit
        // point; never the body (invariant 42).
        let id = super::loggable(client_id);
        match &outcome {
            Ok(_) => {
                tracing::info!(outcome = "ok", client_id = %id, "client metadata document fetched")
            }
            Err(e) => {
                tracing::info!(outcome = e.tag(), client_id = %id, "client metadata document fetched")
            }
        }
        tx.send_replace(Some(outcome.clone()));
        outcome
    }

    /// Decides what a request for `id` does, and for a fetch stamps the
    /// attempt and marks it in flight, all under one lock.
    fn step(&self, id: &str) -> Step {
        let mut s = self.lock();
        // Read under the lock, so stamps are made in time order.
        let now = self.clock.monotonic();
        if let Some(e) = s.entries.get(id) {
            if now < e.until {
                return Step::Answer(Ok(e.document.clone()));
            }
        }
        if let Some(rx) = s.in_flight.get(id) {
            return Step::Wait(rx.clone());
        }
        let interval = self.settings.attempt_interval;
        // Over the fetch cap, a stored entry its headers send back to the
        // origin is not reused: it stays unused, and the answer is 503.
        if s.attempts
            .throttled(id, now, interval, self.settings.fetch_cap)
        {
            return Step::Answer(Err(ResolveError::Throttled));
        }
        if s.in_flight.len() >= self.settings.max_in_flight {
            return Step::Answer(Err(ResolveError::Overloaded));
        }
        // An expired entry leaves the cache whatever the fetch answers. It
        // is used again only on a 304 to the condition it sends, so one
        // with no validator is dropped here (D72).
        let stale = s.entries.remove(id).filter(|e| !e.validators.is_empty());
        s.attempts
            .stamp(id, now, interval, self.settings.attempt_capacity);
        let (tx, rx) = watch::channel(None);
        s.in_flight.insert(id.to_string(), rx);
        Step::Fetch(tx, now, stale)
    }

    /// A 200's answer: the document validated, kept as its
    /// `Cache-Control` allows, and the stamp's hold released if it is
    /// valid.
    fn fetched(
        &self,
        id: &str,
        fetched: Fetched,
        at: Duration,
    ) -> Result<Arc<Document>, ResolveError> {
        let document =
            Arc::new(super::document::validate(id, &fetched.body).map_err(ResolveError::Document)?);
        let reuse = reuse_from(fetched.cache_control.as_deref(), &self.settings);
        self.keep(id, document.clone(), at, fetched.validators, reuse);
        // Only a failure holds the id for the interval: a valid document
        // marked uncacheable is fetched again at the next request, under
        // the fetch cap (D60, D72). The hold is released only here, after
        // the fetch, so a fetch whose caller went away keeps it.
        self.unstamp(id);
        Ok(document)
    }

    /// A 304's answer, to the condition `entry` sent: the stored document,
    /// kept again under the 304's `Cache-Control`, or the stored one's when
    /// it gives none, and with any validator it gives (RFC 9111, section
    /// 4.3.4). A 304 whose `Cache-Control` says `no-store` or `private`
    /// forbids what it would allow, so it is a fetch error, and the entry
    /// is gone: the next request fetches whole, so the error is transient
    /// (invariant 36).
    fn not_modified(
        &self,
        id: &str,
        entry: Entry,
        cache_control: Option<&str>,
        validators: Validators,
        at: Duration,
    ) -> Result<Arc<Document>, ResolveError> {
        let reuse = match cache_control {
            Some(cc) => reuse_from(Some(cc), &self.settings),
            None => entry.reuse,
        };
        if reuse == Reuse::Never {
            return Err(ResolveError::Fetch(FetchError::NotModifiedNoStore));
        }
        let validators = Validators {
            etag: validators.etag.or(entry.validators.etag),
            last_modified: validators.last_modified.or(entry.validators.last_modified),
        };
        self.keep(id, entry.document.clone(), at, validators, reuse);
        self.unstamp(id);
        Ok(entry.document)
    }

    /// Releases the hold of the attempt for `id` that this fetch stamped;
    /// its count in the window stays (D72). No other stamp can have
    /// replaced it: from the stamp in [`Resolver::step`] to here the id is
    /// in flight (its [`InFlight`] guard is dropped only after this), so
    /// every other request for it waits on this fetch instead of stamping.
    /// The id's stamp is this fetch's, or already forgotten at the cap.
    fn unstamp(&self, id: &str) {
        if let Some(s) = self.lock().attempts.last.get_mut(id) {
            s.held = false;
        }
    }

    /// Caches `document` for `id`, fetched or revalidated at `at`, as
    /// `reuse` allows: [`Reuse::For`] reused until its end, and
    /// [`Reuse::Revalidate`] kept already expired, so the next request
    /// asks first; neither kept past its end without a validator, and
    /// [`Reuse::Never`] not kept. Room is made when the cache is full:
    /// expired entries first, then the entry that expires soonest.
    fn keep(
        &self,
        id: &str,
        document: Arc<Document>,
        at: Duration,
        validators: Validators,
        reuse: Reuse,
    ) {
        let until = match reuse {
            Reuse::Never => return,
            Reuse::Revalidate if validators.is_empty() => return,
            Reuse::Revalidate => at,
            Reuse::For(life) => at + life,
        };
        let now = self.clock.monotonic();
        let mut s = self.lock();
        if !s.entries.contains_key(id) && s.entries.len() >= self.settings.capacity {
            s.entries.retain(|_, e| now < e.until);
            while s.entries.len() >= self.settings.capacity {
                let Some(soonest) = s
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.until)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                s.entries.remove(&soonest);
            }
        }
        if self.settings.capacity > 0 {
            s.entries.insert(
                id.to_string(),
                Entry {
                    document,
                    until,
                    validators,
                    reuse,
                },
            );
        }
    }

    /// How many documents the cache holds.
    #[cfg(test)]
    pub(crate) fn cached(&self) -> usize {
        self.lock().entries.len()
    }

    /// How many attempts are remembered, and how many entries hold the
    /// attempt order (stale ones included).
    #[cfg(test)]
    pub(crate) fn stamps(&self) -> (usize, usize) {
        let s = self.lock();
        (s.attempts.last.len(), s.attempts.order.len())
    }
}

/// Invariants 33 and 35: lifetimes, the attempt interval, errors, the
/// capacity, and shared, dropped and over-cap fetches, on `ManualClock`
/// over the fake transport. The model test in `cache_model.rs` drives
/// random sequences of the same.
#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::{reuse_from, ResolveError, Resolver, Reuse, Settings};
    use crate::cimd::document::DocRefusal;
    use crate::cimd::fake::{document, FakeTransport};
    use crate::cimd::transport::{FetchError, Validators};
    use crate::clock::{Clock, ManualClock};

    const ID: &str = "https://client.example/app";

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    struct Rig {
        fake: Arc<FakeTransport>,
        clock: Arc<ManualClock>,
        resolver: Arc<Resolver>,
    }

    fn rig(settings: Settings) -> Rig {
        let fake = FakeTransport::new();
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let resolver = Arc::new(Resolver::new(fake.clone(), dyn_clock, settings));
        Rig {
            fake,
            clock,
            resolver,
        }
    }

    fn serve(r: &Rig, id: &str, name: &str, cache_control: Option<&str>) {
        r.fake.serve(
            id,
            document(id, name, &["https://client.example/cb"]),
            cache_control,
        );
    }

    /// Waits, without sleeping, until `n` fetches have started.
    async fn started(fake: &FakeTransport, n: usize) {
        for _ in 0..10_000 {
            if fake.all_calls() >= n {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{} fetches started, not {n}", fake.all_calls());
    }

    #[test]
    fn lifetimes_from_cache_control() {
        let s = Settings::default();
        let never = Reuse::Never;
        let ask = Reuse::Revalidate;
        let f = |n| Reuse::For(secs(n));
        for (cc, want) in [
            (None, f(300)),
            (Some("max-age=120"), f(120)),
            (Some("public, max-age=900"), f(900)),
            (Some("MAX-AGE=120"), f(120)),
            (Some("s-maxage=200, max-age=120"), f(200)),
            (Some("max-age=120, s-maxage=200"), f(200)),
            // A shared cache never keeps these (D72).
            (Some("no-store"), never),
            (Some("max-age=600, no-store"), never),
            (Some("private, max-age=600"), never),
            (Some("PRIVATE"), never),
            (Some("private=\"set-cookie\""), never),
            // Either wins over no-cache, in either order.
            (Some("no-cache, no-store"), never),
            (Some("no-store, no-cache"), never),
            (Some("no-cache, private"), never),
            // Kept, and asked about before each reuse (D72).
            (Some("no-cache"), ask),
            (Some("No-Cache"), ask),
            (Some("no-cache, max-age=600"), ask),
            (Some("max-age=600, no-cache"), ask),
            (Some("no-cache=\"set-cookie\""), ask),
            // must-revalidate changes nothing: nothing expired is used
            // without asking.
            (Some("max-age=120, must-revalidate"), f(120)),
            // The floor and the ceiling (D61).
            (Some("max-age=0"), f(60)),
            (Some("max-age=59"), f(60)),
            (Some("max-age=60"), f(60)),
            (Some("max-age=3600"), f(3600)),
            (Some("max-age=3601"), f(3600)),
            (Some("max-age=99999999999999999999"), f(3600)),
            // Nothing usable: the default.
            (Some("max-age=soon"), f(300)),
            (Some("public"), f(300)),
            // An empty value is no number, not the largest one.
            (Some("max-age="), f(300)),
            (Some("max-age=\"\""), f(300)),
            (Some("s-maxage=, max-age=120"), f(120)),
        ] {
            assert_eq!(reuse_from(cc, &s), want, "{cc:?}");
        }
    }

    #[tokio::test]
    async fn max_age_and_s_maxage() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=120"));
        assert!(r.resolver.resolve(ID).await.is_ok());
        r.clock.advance(secs(119));
        assert!(r.resolver.resolve(ID).await.is_ok());
        assert_eq!(r.fake.calls(ID), 1, "reused while younger than max-age");
        r.clock.advance(secs(1));
        assert!(r.resolver.resolve(ID).await.is_ok());
        assert_eq!(r.fake.calls(ID), 2, "expired at max-age exactly");

        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("s-maxage=200, max-age=120"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(199));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1, "s-maxage wins over max-age");
    }

    #[tokio::test]
    async fn an_uncacheable_document_does_not_lock_its_client_out() {
        for cc in ["no-store", "private, max-age=600", "no-cache"] {
            let r = rig(Settings::default());
            serve(&r, ID, "Notes", Some(cc));
            r.resolver.resolve(ID).await.unwrap();
            // A success does not hold the id for the interval, so a
            // sign-in a second later fetches again and succeeds; only the
            // fetch cap limits how often.
            r.clock.advance(secs(1));
            r.resolver.resolve(ID).await.unwrap();
            assert_eq!(r.fake.calls(ID), 2, "{cc}: not reused, not throttled");
            assert_eq!(r.resolver.cached(), 0, "{cc}: never cached");
            assert_eq!(r.resolver.stamps().0, 1, "{cc}: counted, not held");
        }
    }

    fn etag(v: &str) -> Validators {
        Validators {
            etag: Some(v.into()),
            last_modified: None,
        }
    }

    fn serve_with(r: &Rig, name: &str, cache_control: &str, validators: Validators) {
        r.fake.serve_with(
            ID,
            document(ID, name, &["https://client.example/cb"]),
            Some(cache_control),
            validators,
        );
    }

    #[tokio::test]
    async fn a_no_store_or_private_document_is_fetched_whole_every_time() {
        // A shared cache keeps neither, validator or not (D72): the second
        // sign-in asks nothing and gets the second body.
        for cc in [
            "no-store",
            "private",
            "private, no-cache",
            "no-cache, no-store",
        ] {
            let r = rig(Settings::default());
            serve_with(&r, "First", cc, etag("\"v1\""));
            assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "First");
            serve_with(&r, "Second", cc, etag("\"v2\""));
            assert_eq!(
                r.resolver.resolve(ID).await.unwrap().client_name,
                "Second",
                "{cc}"
            );
            assert_eq!(
                r.fake.sent(ID),
                [Validators::default(), Validators::default()],
                "{cc}"
            );
            assert_eq!(r.resolver.cached(), 0, "{cc}");
        }
    }

    #[tokio::test]
    async fn a_no_cache_document_is_revalidated_with_its_etag() {
        let r = rig(Settings::default());
        serve_with(&r, "Notes", "no-cache", etag("\"v1\""));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.resolver.cached(), 1, "kept, to be asked about");
        // Asked about even at once: never reused without asking.
        r.fake.not_modified(ID, None);
        let doc = r.resolver.resolve(ID).await.unwrap();
        assert_eq!(doc.client_name, "Notes", "the stored document");
        assert_eq!(r.fake.sent(ID)[1], etag("\"v1\""), "If-None-Match");
        assert_eq!(r.fake.calls(ID), 2, "a 304 saves the body, not the request");
        // A 200 replaces it, and its own validator is sent next.
        r.clock.advance(secs(1));
        serve_with(&r, "Renamed", "no-cache", etag("\"v2\""));
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Renamed");
        assert_eq!(r.fake.sent(ID)[2], etag("\"v1\""));
        r.fake.not_modified(ID, None);
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Renamed");
        assert_eq!(r.fake.sent(ID)[3], etag("\"v2\""));
        // A 200 is validated as any fetch is: a refused one is the
        // answer, and nothing stored is used after it.
        r.fake.serve_with(
            ID,
            document(
                "https://client.example/other",
                "X",
                &["https://client.example/cb"],
            ),
            Some("no-cache"),
            etag("\"v3\""),
        );
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Document(DocRefusal::ClientId))
        );
        assert_eq!(r.resolver.cached(), 0);
    }

    #[tokio::test]
    async fn a_no_cache_document_is_revalidated_with_its_last_modified() {
        const LM: &str = "Wed, 21 Oct 2026 07:28:00 GMT";
        let date = Validators {
            etag: None,
            last_modified: Some(LM.into()),
        };
        let r = rig(Settings::default());
        serve_with(&r, "Notes", "no-cache", date.clone());
        r.resolver.resolve(ID).await.unwrap();
        r.fake.not_modified(ID, None);
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Notes");
        assert_eq!(r.fake.sent(ID)[1], date, "If-Modified-Since");
        // Both held: both sent (RFC 9111, section 4.3.1).
        let both = Validators {
            etag: Some("\"v1\"".into()),
            last_modified: Some(LM.into()),
        };
        let r = rig(Settings::default());
        serve_with(&r, "Notes", "no-cache", both.clone());
        r.resolver.resolve(ID).await.unwrap();
        r.fake.not_modified(ID, None);
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.sent(ID)[1], both);
    }

    #[tokio::test]
    async fn a_304_replaces_the_validators_it_gives_and_keeps_the_rest() {
        // RFC 9111, section 4.3.4: a validator the 304 gives replaces the
        // stored one, and one it does not give is kept, so the next
        // conditional request sends the newest of each.
        let v = |etag: Option<&str>, lm: Option<&str>| Validators {
            etag: etag.map(str::to_string),
            last_modified: lm.map(str::to_string),
        };
        const L1: &str = "Wed, 21 Oct 2026 07:28:00 GMT";
        const L2: &str = "Thu, 22 Oct 2026 07:28:00 GMT";
        let r = rig(Settings::default());
        serve_with(&r, "Notes", "no-cache", v(Some("\"v1\""), Some(L1)));
        r.resolver.resolve(ID).await.unwrap();
        // A new ETag, no Last-Modified.
        r.fake.not_modified_with(ID, None, v(Some("\"v2\""), None));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.sent(ID)[1], v(Some("\"v1\""), Some(L1)));
        // A new Last-Modified, no ETag.
        r.fake.not_modified_with(ID, None, v(None, Some(L2)));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(
            r.fake.sent(ID)[2],
            v(Some("\"v2\""), Some(L1)),
            "the 304's ETag, the stored Last-Modified"
        );
        r.fake.not_modified(ID, None);
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Notes");
        assert_eq!(
            r.fake.sent(ID)[3],
            v(Some("\"v2\""), Some(L2)),
            "the 304's Last-Modified, the stored ETag"
        );
    }

    #[tokio::test]
    async fn an_expired_document_with_no_validator_is_never_revived_by_a_304() {
        // Defence in depth behind the transport, which refuses a 304 to a
        // request with no condition: the resolver itself drops an expired
        // entry it cannot ask about, so even a 304 reaching it never
        // revives the expired document (the draft, section 6.1).
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=120"));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.resolver.cached(), 1);
        r.clock.advance(secs(120));
        r.fake.not_modified(ID, None);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Status(304)))
        );
        assert_eq!(r.fake.sent(ID)[1], Validators::default());
        assert_eq!(r.resolver.cached(), 0);
    }

    #[tokio::test]
    async fn a_no_cache_document_with_no_validator_is_fetched_whole() {
        let r = rig(Settings::default());
        serve(&r, ID, "First", Some("no-cache"));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.resolver.cached(), 0, "nothing to ask with, so not kept");
        serve(&r, ID, "Second", Some("no-cache"));
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Second");
        assert_eq!(
            r.fake.sent(ID),
            [Validators::default(), Validators::default()]
        );
        // A 304 to that plain request is an error, not the first body.
        r.fake.not_modified(ID, None);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Status(304)))
        );
    }

    #[tokio::test]
    async fn an_expired_document_with_an_etag_is_revalidated() {
        // Stale, so revalidated (RFC 9111, section 4.3); a 304 with no
        // Cache-Control keeps the stored lifetime, one with its own
        // takes that.
        let r = rig(Settings::default());
        serve_with(&r, "Notes", "max-age=120", etag("\"v1\""));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(120));
        r.fake.not_modified(ID, None);
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Notes");
        assert_eq!(r.fake.sent(ID)[1], etag("\"v1\""));
        r.clock.advance(secs(119));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2, "fresh again for the stored 120 s");
        r.clock.advance(secs(1));
        r.fake.not_modified(ID, Some("max-age=600"));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 3);
        r.clock.advance(secs(599));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 3, "the 304's own max-age");
        // A 304 that says no-cache makes it asked about each time.
        r.clock.advance(secs(1));
        r.fake.not_modified(ID, Some("no-cache"));
        r.resolver.resolve(ID).await.unwrap();
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 5);
    }

    #[tokio::test]
    async fn a_304_that_says_no_store_or_private_is_not_a_reuse() {
        for cc in ["no-store", "private"] {
            let r = rig(Settings::default());
            serve_with(&r, "Notes", "no-cache", etag("\"v1\""));
            r.resolver.resolve(ID).await.unwrap();
            r.fake.not_modified(ID, Some(cc));
            let got = r.resolver.resolve(ID).await;
            assert_eq!(
                got,
                Err(ResolveError::Fetch(FetchError::NotModifiedNoStore)),
                "{cc}"
            );
            // The next whole fetch may succeed, so the person is told to
            // try again, 503, not that the client is broken (invariant 36).
            assert_eq!(
                got.unwrap_err().status(),
                http::StatusCode::SERVICE_UNAVAILABLE,
                "{cc}"
            );
            assert_eq!(r.resolver.cached(), 0, "{cc}: the entry is gone");
            // Past the failure's interval, the next fetch asks nothing.
            r.clock.advance(secs(10));
            serve(&r, ID, "Notes", Some(cc));
            r.resolver.resolve(ID).await.unwrap();
            assert_eq!(r.fake.sent(ID)[2], Validators::default(), "{cc}");
        }
    }

    #[tokio::test]
    async fn a_failed_revalidation_never_uses_the_stored_document() {
        // The draft, section 6.1, as for any expired entry.
        let r = rig(Settings::default());
        serve_with(&r, "Notes", "no-cache", etag("\"v1\""));
        r.resolver.resolve(ID).await.unwrap();
        r.fake.fail(ID, FetchError::Connect);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Connect))
        );
        assert_eq!(r.resolver.cached(), 0);
        r.clock.advance(secs(10));
        r.fake.not_modified(ID, None);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Status(304))),
            "nothing is left to ask about"
        );
        assert_eq!(r.fake.sent(ID)[2], Validators::default());
    }

    #[tokio::test]
    async fn floor_and_ceiling() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=5"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(59));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1, "held to the floor");
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2);

        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=86400"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(3599));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1);
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2, "cut to the ceiling");

        // No header: the default.
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", None);
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(299));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1);
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2);
    }

    #[tokio::test]
    async fn errors_are_not_cached_and_do_not_evict() {
        // A failure is not cached: once the interval has passed, the next
        // request fetches again, and gets the now-valid document.
        let r = rig(Settings::default());
        r.fake.fail(ID, FetchError::Timeout);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Timeout))
        );
        assert_eq!(r.resolver.cached(), 0);
        r.clock.advance(secs(5));
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Throttled),
            "a failure stamps the interval"
        );
        assert_eq!(r.fake.calls(ID), 1);
        r.clock.advance(secs(5));
        serve(&r, ID, "Notes", None);
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Notes");
        assert_eq!(r.fake.calls(ID), 2);

        // An invalid document is refused and not cached either.
        let r = rig(Settings::default());
        r.fake.serve(
            ID,
            document(
                "https://client.example/other",
                "Notes",
                &["https://client.example/cb"],
            ),
            None,
        );
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Document(DocRefusal::ClientId))
        );
        assert_eq!(r.resolver.cached(), 0);

        // Another id's failure does not evict a valid entry.
        let other = "https://client.example/other";
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", None);
        r.resolver.resolve(ID).await.unwrap();
        r.fake.fail(other, FetchError::Status(500));
        assert!(r.resolver.resolve(other).await.is_err());
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1);

        // An expired entry is not used when its refetch fails (the draft,
        // section 6.1): the failure is the answer.
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=60"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(60));
        r.fake.fail(ID, FetchError::Connect);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Connect))
        );
        assert_eq!(
            ResolveError::Fetch(FetchError::Connect).status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn a_304_to_a_fetch_that_sent_no_validator_is_a_fetch_error() {
        // Nothing stored, so nothing asked: a 304 refers to no document,
        // and nothing is reused or cached.
        let r = rig(Settings::default());
        r.fake.not_modified(ID, Some("max-age=600"));
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Status(304)))
        );
        assert_eq!(r.fake.sent(ID), [Validators::default()]);
        assert_eq!(r.resolver.cached(), 0);
        assert_eq!(
            ResolveError::Fetch(FetchError::Status(304)).status(),
            http::StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn a_changed_redirect_uris_is_seen_after_expiry_and_not_before() {
        let r = rig(Settings::default());
        r.fake.serve(
            ID,
            document(ID, "Notes", &["https://client.example/old"]),
            Some("max-age=120"),
        );
        r.resolver.resolve(ID).await.unwrap();
        r.fake.serve(
            ID,
            document(ID, "Notes", &["https://client.example/new"]),
            Some("max-age=120"),
        );
        r.clock.advance(secs(119));
        assert_eq!(
            r.resolver.resolve(ID).await.unwrap().redirect_uris,
            ["https://client.example/old"]
        );
        r.clock.advance(secs(1));
        assert_eq!(
            r.resolver.resolve(ID).await.unwrap().redirect_uris,
            ["https://client.example/new"]
        );
    }

    #[tokio::test]
    async fn capacity_bound() {
        let r = rig(Settings {
            capacity: 3,
            ..Settings::default()
        });
        for i in 0..5 {
            let id = format!("https://client.example/app{i}");
            serve(&r, &id, "Notes", None);
            assert!(r.resolver.resolve(&id).await.is_ok(), "{id}");
            assert!(
                r.resolver.cached() <= 3,
                "after {id}: {}",
                r.resolver.cached()
            );
        }
        assert_eq!(r.resolver.cached(), 3);
    }

    #[tokio::test]
    async fn a_full_cache_evicts_the_entry_that_expires_soonest() {
        // Lifetimes that differ, so the choice shows: the long-lived entry
        // stays and the short-lived one goes, whatever their order in.
        for (first, second) in [
            ("max-age=600", "max-age=120"),
            ("max-age=120", "max-age=600"),
        ] {
            let r = rig(Settings {
                capacity: 2,
                ..Settings::default()
            });
            let (a, b, c) = (
                "https://client.example/a",
                "https://client.example/b",
                "https://client.example/c",
            );
            serve(&r, a, "A", Some(first));
            serve(&r, b, "B", Some(second));
            serve(&r, c, "C", None);
            for id in [a, b, c] {
                r.resolver.resolve(id).await.unwrap();
            }
            assert_eq!(r.resolver.cached(), 2);
            let (long, short) = if first == "max-age=600" {
                (a, b)
            } else {
                (b, a)
            };
            r.resolver.resolve(long).await.unwrap();
            assert_eq!(
                r.fake.calls(long),
                1,
                "{first}, {second}: the long-lived one kept"
            );
            r.resolver.resolve(short).await.unwrap();
            assert_eq!(
                r.fake.calls(short),
                2,
                "{first}, {second}: the soonest evicted"
            );
        }
    }

    #[tokio::test]
    async fn the_attempt_map_holds_its_cap_under_many_distinct_ids() {
        // Distinct failing ids at one instant, so none expires: the worst
        // case for the map. It never holds more than the cap, and the
        // newest stamp still throttles.
        let cap = super::super::ATTEMPT_CAPACITY;
        let r = rig(Settings::default());
        let id = |i: usize| format!("https://client.example/app{i}");
        for i in 0..cap * 5 {
            assert!(matches!(
                r.resolver.resolve(&id(i)).await,
                Err(ResolveError::Fetch(_))
            ));
            let (last, order) = r.resolver.stamps();
            assert!(last <= cap && order <= cap, "after {i}: {last}, {order}");
        }
        assert_eq!(r.resolver.stamps(), (cap, cap));
        let newest = id(cap * 5 - 1);
        assert_eq!(
            r.resolver.resolve(&newest).await,
            Err(ResolveError::Throttled)
        );
        // The oldest was forgotten: fetched again, inside the interval.
        assert!(matches!(
            r.resolver.resolve(&id(0)).await,
            Err(ResolveError::Fetch(_))
        ));
        assert_eq!(r.fake.calls(&id(0)), 2);
    }

    #[tokio::test]
    async fn n_concurrent_requests_make_one_fetch() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("no-store"));
        r.fake.hold();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let resolver = r.resolver.clone();
                tokio::spawn(async move { resolver.resolve(ID).await })
            })
            .collect();
        started(&r.fake, 1).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        r.fake.release();
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap().client_name, "Notes");
        }
        assert_eq!(r.fake.calls(ID), 1, "one fetch shared, even for no-store");
    }

    #[tokio::test]
    async fn a_dropped_fetch_still_uses_the_interval() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", None);
        r.fake.hold();
        let resolver = r.resolver.clone();
        let task = tokio::spawn(async move { resolver.resolve(ID).await });
        started(&r.fake, 1).await;
        task.abort();
        let _ = task.await;
        r.fake.release();
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        assert_eq!(r.fake.calls(ID), 1, "stamped before the await");
        r.clock.advance(secs(10));
        assert!(r.resolver.resolve(ID).await.is_ok());
        assert_eq!(r.fake.calls(ID), 2);
    }

    #[tokio::test]
    async fn in_flight_cap_answers_503() {
        let r = rig(Settings::default());
        let ids: Vec<String> = (0..=16)
            .map(|i| format!("https://client.example/app{i}"))
            .collect();
        for id in &ids {
            serve(&r, id, "Notes", None);
        }
        r.fake.hold();
        let tasks: Vec<_> = ids[..16]
            .iter()
            .cloned()
            .map(|id| {
                let resolver = r.resolver.clone();
                tokio::spawn(async move { resolver.resolve(&id).await })
            })
            .collect();
        started(&r.fake, 16).await;
        let over = r.resolver.resolve(&ids[16]).await;
        assert_eq!(over, Err(ResolveError::Overloaded));
        assert_eq!(
            ResolveError::Overloaded.status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(r.fake.all_calls(), 16, "no seventeenth fetch");
        r.fake.release();
        for t in tasks {
            assert!(t.await.unwrap().is_ok());
        }
        // Over the cap took no attempt: the same id fetches at once.
        assert!(r.resolver.resolve(&ids[16]).await.is_ok());
        assert_eq!(r.fake.all_calls(), 17);
    }

    #[tokio::test]
    async fn an_attempt_cap_of_one_remembers_one_attempt() {
        // The cap is held exactly at its smallest: a second failing id
        // forgets the first, which is fetched again inside its interval.
        let r = rig(Settings {
            attempt_capacity: 1,
            ..Settings::default()
        });
        let (a, b) = ("https://client.example/a", "https://client.example/b");
        for id in [a, b] {
            assert!(matches!(
                r.resolver.resolve(id).await,
                Err(ResolveError::Fetch(_))
            ));
            assert_eq!(r.resolver.stamps(), (1, 1), "after {id}");
        }
        assert_eq!(r.resolver.resolve(b).await, Err(ResolveError::Throttled));
        assert!(matches!(
            r.resolver.resolve(a).await,
            Err(ResolveError::Fetch(_))
        ));
        assert_eq!((r.fake.calls(a), r.fake.calls(b)), (2, 1));
    }

    #[tokio::test]
    async fn the_fetch_cap_allows_cap_fetches_of_one_id_per_window() {
        // The default, written out as D72 states it rather than read from
        // the constants, so changing either changes this test: 50 fetches
        // of an uncacheable document pass, each a success, and the next is
        // 503 with no fetch, until 10 s after the first.
        let cap = 50;
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("no-store"));
        for i in 0..cap {
            assert!(r.resolver.resolve(ID).await.is_ok(), "fetch {i}");
        }
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        assert_eq!(r.fake.calls(ID), cap);
        r.clock.advance(Duration::from_millis(9_999));
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        r.clock.advance(Duration::from_millis(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), cap + 1, "a new window at 10 s");

        // cap - 1, cap, cap + 1, at a cap of 3.
        let r = rig(Settings {
            fetch_cap: 3,
            ..Settings::default()
        });
        serve(&r, ID, "Notes", Some("no-store"));
        for _ in 0..2 {
            r.resolver.resolve(ID).await.unwrap();
        }
        r.clock.advance(secs(5));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 3);
        let over = r.resolver.resolve(ID).await;
        assert_eq!(over, Err(ResolveError::Throttled));
        assert_eq!(
            ResolveError::Throttled.status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(r.fake.calls(ID), 3, "no fourth fetch");
        // Another id has its own allowance.
        let other = "https://client.example/other";
        serve(&r, other, "Other", Some("no-store"));
        assert_eq!(
            r.resolver.resolve(other).await.unwrap().client_name,
            "Other"
        );
        // The window is the interval from its first fetch: just before
        // its end, still spent; at its end, a new one.
        r.clock.advance(secs(4));
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 4);
    }

    #[tokio::test]
    async fn a_fetch_cap_of_zero_allows_one_fetch_per_window() {
        // The fetch that opens a window is never refused by the cap, and
        // every stamp counts it, so zero behaves as one.
        let r = rig(Settings {
            fetch_cap: 0,
            ..Settings::default()
        });
        serve(&r, ID, "Notes", Some("no-store"));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        r.clock.advance(secs(10));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2);
    }

    #[tokio::test]
    async fn a_fetch_exactly_one_interval_after_the_first_opens_a_new_window() {
        // The window is half-open, [first, first + interval): a fetch at
        // its end starts a new window and a new count, so the cap holds
        // in the new window rather than being read against the old one.
        let r = rig(Settings {
            fetch_cap: 2,
            ..Settings::default()
        });
        serve(&r, ID, "Notes", Some("no-store"));
        for _ in 0..2 {
            r.resolver.resolve(ID).await.unwrap();
        }
        r.clock.advance(secs(10));
        for _ in 0..2 {
            r.resolver.resolve(ID).await.unwrap();
        }
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        assert_eq!(r.fake.calls(ID), 4);
    }

    #[tokio::test]
    async fn over_the_fetch_cap_a_no_cache_document_is_not_reused() {
        // A revalidation is a fetch: it counts, and past the cap the stored
        // document, which may not be reused without asking, is not.
        let r = rig(Settings {
            fetch_cap: 2,
            ..Settings::default()
        });
        serve_with(&r, "Notes", "no-cache", etag("\"v1\""));
        r.resolver.resolve(ID).await.unwrap();
        r.fake.not_modified(ID, None);
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        assert_eq!(r.fake.calls(ID), 2);
        // Kept, unused, and asked about once the window has passed.
        assert_eq!(r.resolver.cached(), 1);
        r.clock.advance(secs(10));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.sent(ID)[2], etag("\"v1\""));
    }

    #[tokio::test]
    async fn requests_that_share_a_fetch_count_once_toward_the_fetch_cap() {
        let r = rig(Settings {
            fetch_cap: 1,
            ..Settings::default()
        });
        serve(&r, ID, "Notes", Some("no-store"));
        r.fake.hold();
        let tasks: Vec<_> = (0..4)
            .map(|_| {
                let resolver = r.resolver.clone();
                tokio::spawn(async move { resolver.resolve(ID).await })
            })
            .collect();
        started(&r.fake, 1).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        r.fake.release();
        for t in tasks {
            assert!(t.await.unwrap().is_ok());
        }
        assert_eq!(r.fake.calls(ID), 1);
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
    }

    #[tokio::test]
    async fn the_fetch_cap_state_stays_bounded_under_many_distinct_ids() {
        // The cap's counts live in the attempt stamps, so many distinct
        // ids, each fetched to its cap, never hold more than the attempt
        // capacity. The price: a forgotten id's count starts again.
        let r = rig(Settings {
            attempt_capacity: 3,
            fetch_cap: 2,
            ..Settings::default()
        });
        let id = |i: usize| format!("https://client.example/app{i}");
        for i in 0..50 {
            serve(&r, &id(i), "Notes", Some("no-store"));
            for _ in 0..2 {
                r.resolver.resolve(&id(i)).await.unwrap();
            }
            assert_eq!(
                r.resolver.resolve(&id(i)).await,
                Err(ResolveError::Throttled)
            );
            let (last, order) = r.resolver.stamps();
            assert!(last <= 3 && order <= 3, "after {i}: {last}, {order}");
        }
        assert_eq!(
            r.resolver.resolve(&id(49)).await,
            Err(ResolveError::Throttled)
        );
        r.resolver.resolve(&id(0)).await.unwrap();
        assert_eq!(r.fake.calls(&id(0)), 3, "forgotten, so fetched again");

        // An id's own count survives its stamp being the oldest at the
        // capacity: with room for one stamp, the cap still holds.
        let r = rig(Settings {
            attempt_capacity: 1,
            fetch_cap: 2,
            ..Settings::default()
        });
        serve(&r, ID, "Notes", Some("no-store"));
        for _ in 0..2 {
            r.resolver.resolve(ID).await.unwrap();
        }
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        assert_eq!(r.resolver.stamps(), (1, 1));
    }

    #[tokio::test]
    async fn a_stale_attempt_never_clears_a_newer_one() {
        // `x` succeeds (its hold released), then fails (a newer stamp,
        // which leaves the first one's queue entry stale). When it reaches the
        // front and is dropped, the newer stamp must stay: `x` is still
        // throttled. Kills the seq left unchanged, the stamp popped
        // whatever its seq, and the front check ignoring the seq.
        let r = rig(Settings::default());
        let (x, y, z) = (
            "https://client.example/x",
            "https://client.example/y",
            "https://client.example/z",
        );
        assert!(matches!(
            r.resolver.resolve(y).await,
            Err(ResolveError::Fetch(_))
        ));
        r.clock.advance(secs(1));
        serve(&r, x, "X", Some("no-store"));
        r.resolver.resolve(x).await.unwrap();
        r.fake.fail(x, FetchError::Connect);
        assert!(matches!(
            r.resolver.resolve(x).await,
            Err(ResolveError::Fetch(_))
        ));
        assert_eq!(r.resolver.stamps(), (2, 3), "y, x; y, x stale, x");
        // `y` expires; `z`'s stamp drops it and the stale `x` behind it.
        r.clock.advance(secs(9));
        assert!(matches!(
            r.resolver.resolve(z).await,
            Err(ResolveError::Fetch(_))
        ));
        assert_eq!(r.resolver.stamps(), (2, 2), "x, z");
        assert_eq!(r.resolver.resolve(x).await, Err(ResolveError::Throttled));
        assert_eq!(r.fake.calls(x), 2);
    }
}
