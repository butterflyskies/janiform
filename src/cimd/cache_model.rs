//! Invariants 33 and 35 as a model test: random sequences of clock steps,
//! changes to what each document URL answers, and resolutions, against
//! the real [`Resolver`] over the fake transport, compared after every
//! step with a small model of the cache and the attempt interval.
//!
//! The model's rules, each with its source:
//! - a valid document is reused while `now < fetched + lifetime`, the
//!   lifetime from D61 (`s-maxage`, then `max-age`, else 300 s, held
//!   between 60 s and 3,600 s); `no-store` and `private` are never reused
//!   (D72; RFC 9111 sections 5.2.2.5 and 5.2.2.7, read for a shared
//!   cache), and neither is `no-cache` here, since the fake serves no
//!   validator to revalidate with (D72; the example tests in `cache.rs`
//!   hold revalidation);
//! - with nothing reusable, a fetch is made only if no failed attempt
//!   (a fetch error or an invalid document) was made for the id in the
//!   last 10 s; otherwise `Throttled` (D60, ADR-0008's
//!   stamp-before-await); a valid document, cacheable or not, leaves no
//!   hold behind;
//! - nor if 50 fetches of the id started in its window, which opens at
//!   the first fetch after the last one closed and lasts 10 s (D72);
//! - a failure and an invalid document are answered, never cached, and an
//!   expired entry is never used (the draft, sections 6.1 and 6.2);
//! - the document answered is the one fetched last, so a changed one is
//!   seen after expiry and not before (invariant 35).
//!
//! Four ids, under the capacity, so eviction never enters the model; the
//! example test `capacity_bound` holds that.
//!
//! Mutants to record once the resolver is built (ADR-0003, tier 1,
//! invariant 33): a failed fetch not stamping the interval, so a failing
//! id is fetched on every request; a valid `no-store` document leaving
//! its stamp, so the next request within 10 s is `Throttled`; and, for
//! invariant 35, a `no-store` document cached as if it had no header.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use proptest::prelude::*;

use super::cache::{ResolveError, Resolver, Settings};
use super::document::DocRefusal;
use super::fake::{document, FakeTransport};
use super::transport::FetchError;
use crate::clock::{Clock, ManualClock};

const IDS: [&str; 4] = [
    "https://a.example/app",
    "https://b.example/app",
    "https://c.example/app",
    "https://c.example/app/2",
];

/// What a URL answers.
#[derive(Debug, Clone)]
enum Answer {
    /// A valid document, with this `Cache-Control`.
    Valid(Option<&'static str>),
    /// A fetch failure.
    Fails,
    /// A document for another id.
    Invalid,
}

#[derive(Debug, Clone)]
enum Op {
    Advance(u64),
    Set(usize, Answer),
    Resolve(usize),
}

fn answer() -> impl Strategy<Value = Answer> {
    prop_oneof![
        3 => prop_oneof![
            Just(None),
            Just(Some("max-age=30")),
            Just(Some("max-age=120")),
            Just(Some("s-maxage=90, max-age=600")),
            Just(Some("max-age=7200")),
            Just(Some("no-store")),
            Just(Some("private, max-age=600")),
            Just(Some("no-cache")),
        ]
        .prop_map(Answer::Valid),
        1 => Just(Answer::Fails),
        1 => Just(Answer::Invalid),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => prop_oneof![0u64..=12, 50u64..=130, 280u64..=320, 3_590u64..=3_610].prop_map(Op::Advance),
        1 => (0..IDS.len(), answer()).prop_map(|(i, a)| Op::Set(i, a)),
        4 => (0..IDS.len()).prop_map(Op::Resolve),
    ]
}

/// The model's lifetime for a `Cache-Control`, written out apart from
/// `cache::reuse_from`: `None` for never reused.
fn model_lifetime(cc: Option<&str>) -> Option<u64> {
    match cc {
        None => Some(300),
        Some("max-age=30") => Some(60),
        Some("max-age=120") => Some(120),
        Some("s-maxage=90, max-age=600") => Some(90),
        Some("max-age=7200") => Some(3_600),
        Some("no-store" | "private, max-age=600" | "no-cache") => None,
        Some(other) => unreachable!("{other}"),
    }
}

#[derive(Default, Clone)]
struct IdModel {
    /// What the URL answers now, and the name a valid document carries.
    answer: Option<(Answer, u32)>,
    /// A cached document: its name and its expiry, in seconds from t0.
    entry: Option<(u32, u64)>,
    /// The last attempt, in seconds from t0, while it holds the id.
    attempted: Option<u64>,
    /// The fetch window's start, in seconds from t0, and its fetches.
    window: Option<(u64, usize)>,
}

/// The fetch cap per window (D72), written out apart from `FETCH_CAP`.
const MODEL_FETCH_CAP: usize = 50;

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Doc(String),
    Throttled,
    FetchFailed,
    Refused,
}

fn seen(r: Result<Arc<super::document::Document>, ResolveError>) -> Seen {
    match r {
        Ok(d) => Seen::Doc(d.client_name.clone()),
        Err(ResolveError::Throttled) => Seen::Throttled,
        Err(ResolveError::Fetch(_)) => Seen::FetchFailed,
        Err(ResolveError::Document(DocRefusal::ClientId)) => Seen::Refused,
        Err(other) => panic!("unexpected {other:?}"),
    }
}

fn run(ops: Vec<Op>) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let fake = FakeTransport::new();
        let clock = Arc::new(ManualClock::new(t0));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let resolver = Resolver::new(fake.clone(), dyn_clock, Settings::default());
        let mut model = vec![IdModel::default(); IDS.len()];
        let mut now = 0u64;
        let mut version = 0u32;
        let mut fetches = 0usize;
        for (step, op) in ops.into_iter().enumerate() {
            match op {
                Op::Advance(s) => {
                    clock.advance(Duration::from_secs(s));
                    now += s;
                }
                Op::Set(i, a) => {
                    version += 1;
                    let id = IDS[i];
                    match &a {
                        Answer::Valid(cc) => fake.serve(
                            id,
                            document(id, &format!("v{version}"), &["https://client.example/cb"]),
                            *cc,
                        ),
                        Answer::Fails => fake.fail(id, FetchError::Status(503)),
                        Answer::Invalid => fake.serve(
                            id,
                            document(
                                "https://elsewhere.example/app",
                                "x",
                                &["https://client.example/cb"],
                            ),
                            None,
                        ),
                    }
                    model[i].answer = Some((a, version));
                }
                Op::Resolve(i) => {
                    let m = &mut model[i];
                    let open = m.window.filter(|&(w, _)| now < w + 10);
                    let want = match m.entry {
                        Some((name, until)) if now < until => Seen::Doc(format!("v{name}")),
                        _ if m.attempted.is_some_and(|t| now < t + 10) => Seen::Throttled,
                        _ if open.is_some_and(|(_, n)| n >= MODEL_FETCH_CAP) => Seen::Throttled,
                        _ => {
                            m.entry = None;
                            m.attempted = Some(now);
                            m.window = Some(open.map_or((now, 1), |(w, n)| (w, n + 1)));
                            fetches += 1;
                            match &m.answer {
                                // Nothing set: the fake's 404.
                                None | Some((Answer::Fails, _)) => Seen::FetchFailed,
                                Some((Answer::Invalid, _)) => Seen::Refused,
                                Some((Answer::Valid(cc), v)) => {
                                    if let Some(life) = model_lifetime(*cc) {
                                        m.entry = Some((*v, now + life));
                                    }
                                    m.attempted = None;
                                    Seen::Doc(format!("v{v}"))
                                }
                            }
                        }
                    };
                    let got = seen(resolver.resolve(IDS[i]).await);
                    prop_assert_eq!(&got, &want, "step {} at {}s, {}", step, now, IDS[i]);
                    prop_assert_eq!(fake.all_calls(), fetches, "fetches after step {}", step);
                }
            }
        }
        Ok(())
    })
}

/// The attempt cap (D60), apart from the cache: more failing ids than the
/// cap, and short clock steps. The model is the attempts in the order
/// made: an attempt older than 10 s is dropped, and at the cap the oldest
/// is forgotten before the new one is kept. The map never holds more than
/// the cap.
const CAP: usize = 3;

#[derive(Debug, Clone)]
enum CapOp {
    Advance(u64),
    Resolve(usize),
}

fn cap_op() -> impl Strategy<Value = CapOp> {
    prop_oneof![
        1 => (0u64..=12).prop_map(CapOp::Advance),
        4 => (0usize..8).prop_map(CapOp::Resolve),
    ]
}

fn run_cap(ops: Vec<CapOp>) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let fake = FakeTransport::new();
        let clock = Arc::new(ManualClock::new(t0));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let settings = Settings {
            attempt_capacity: CAP,
            ..Settings::default()
        };
        let resolver = Resolver::new(fake.clone(), dyn_clock, settings);
        // (id, seconds from t0), oldest first.
        let mut model: std::collections::VecDeque<(usize, u64)> = Default::default();
        let mut now = 0u64;
        let mut fetches = 0usize;
        for (step, op) in ops.into_iter().enumerate() {
            match op {
                CapOp::Advance(s) => {
                    clock.advance(Duration::from_secs(s));
                    now += s;
                }
                CapOp::Resolve(i) => {
                    let id = format!("https://cap.example/app{i}");
                    let want = if model.iter().any(|&(j, t)| j == i && now < t + 10) {
                        Seen::Throttled
                    } else {
                        while model.front().is_some_and(|&(_, t)| now >= t + 10) {
                            model.pop_front();
                        }
                        while model.len() >= CAP {
                            model.pop_front();
                        }
                        model.push_back((i, now));
                        fetches += 1;
                        // Nothing served: the fake's 404.
                        Seen::FetchFailed
                    };
                    let got = seen(resolver.resolve(&id).await);
                    prop_assert_eq!(&got, &want, "step {} at {}s, {}", step, now, id);
                    prop_assert_eq!(fake.all_calls(), fetches, "fetches after step {}", step);
                    let (last, order) = resolver.stamps();
                    prop_assert!(
                        last <= CAP && order <= CAP,
                        "step {}: {}, {}",
                        step,
                        last,
                        order
                    );
                    prop_assert_eq!(last, model.len(), "stamps after step {}", step);
                }
            }
        }
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn the_resolver_matches_the_model(ops in proptest::collection::vec(op(), 1..60)) {
        run(ops)?;
    }

    #[test]
    fn the_attempt_map_never_exceeds_its_cap(ops in proptest::collection::vec(cap_op(), 1..80)) {
        run_cap(ops)?;
    }
}
