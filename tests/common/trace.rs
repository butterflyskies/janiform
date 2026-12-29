//! Host `tracing` subscribers for tests: one keeps every `janiform::audit`
//! event's fields, the other every event of every target.

#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use janiform::{AuditPoint, AuditRecord};
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::Layer;

pub type Event = BTreeMap<String, String>;

/// The host's subscriber: keeps every `janiform::audit` event's fields.
#[derive(Clone, Default)]
pub struct Collect(pub Arc<Mutex<Vec<Event>>>);

struct Fields<'a>(&'a mut Event);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

impl<S: tracing::Subscriber> Layer<S> for Collect {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "janiform::audit" {
            return;
        }
        let mut fields = Event::new();
        event.record(&mut Fields(&mut fields));
        self.0.lock().unwrap().push(fields);
    }
}

/// A subscriber that keeps every event of every target: its fields, its
/// message under `message`, its target under `target` and its level
/// under `level` (`WARN`, `DEBUG`, ...). It records events only, never
/// the fields of a span an event is in: janiform opens no spans today,
/// and a check of what reached the logs through this sees nothing a span
/// would carry.
#[derive(Clone, Default)]
pub struct CollectAll(pub Arc<Mutex<Vec<Event>>>);

impl<S: tracing::Subscriber> Layer<S> for CollectAll {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut fields = Event::new();
        event.record(&mut Fields(&mut fields));
        fields.insert("target".to_string(), event.metadata().target().to_string());
        fields.insert("level".to_string(), event.metadata().level().to_string());
        self.0.lock().unwrap().push(fields);
    }
}

impl CollectAll {
    /// The events whose message is `message`.
    pub fn with_message(&self, message: &str) -> Vec<Event> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.get("message").is_some_and(|m| m == message))
            .cloned()
            .collect()
    }

    /// The `reason` field of the most recent event whose message is
    /// `message`, if any such event was recorded.
    pub fn last_reason(&self, message: &str) -> Option<String> {
        self.with_message(message)
            .last()
            .and_then(|e| e.get("reason").cloned())
    }
}

impl Collect {
    /// (point, outcome, reason) for each event, in order.
    pub fn summary(&self) -> Vec<(String, String, Option<String>)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["point"].clone(),
                    e["outcome"].clone(),
                    e.get("reason").cloned(),
                )
            })
            .collect()
    }
}

/// Each token or revocation event names the same subject and issuer as the
/// record of the same request, in order (invariant 22).
pub fn assert_events_name_whom_the_records_do(collect: &Collect, records: &[AuditRecord]) {
    let recorded: Vec<_> = records
        .iter()
        .filter_map(|r| {
            let point = match r.point {
                AuditPoint::Token => "token",
                AuditPoint::Revoke => "revoke",
                _ => return None,
            };
            let subject = r.subject.as_ref().map(|s| s.as_str().to_string());
            let issuer = r.issuer.as_ref().map(|i| i.as_str().to_string());
            Some((
                point.to_string(),
                r.reason.map(str::to_string),
                subject,
                issuer,
            ))
        })
        .collect();
    let traced: Vec<_> = collect
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e["point"].as_str(), "token" | "revoke"))
        .map(|e| {
            let field = |k: &str| e.get(k).cloned();
            (
                e["point"].clone(),
                field("reason"),
                field("subject"),
                field("issuer"),
            )
        })
        .collect();
    assert_eq!(traced, recorded);
}

pub fn ev(point: &str, outcome: &str, reason: Option<&str>) -> (String, String, Option<String>) {
    (point.into(), outcome.into(), reason.map(Into::into))
}

/// Installs `collect` as the default subscriber for the current thread until
/// the guard drops.
pub fn install(collect: &Collect) -> tracing::subscriber::DefaultGuard {
    install_layer(collect.clone())
}

/// Installs `collect` as the default subscriber for the current thread until
/// the guard drops.
pub fn install_all(collect: &CollectAll) -> tracing::subscriber::DefaultGuard {
    install_layer(collect.clone())
}

/// Installs `layer` for the current thread, with a global subscriber
/// beneath it so that no event is lost to a test running beside this one.
///
/// Why the global one (tracing-core 0.1.36, `callsite.rs`): a callsite's
/// interest is cached process-wide the first time any thread reaches it.
/// While exactly one dispatcher is live (this test's, with no other test's
/// subscriber alive), `Dispatchers::rebuilder` takes its `JustOne` path,
/// which asks only the registering thread's own default. Another test's
/// thread has none, so it gets `NoSubscriber`, whose `register_callsite`
/// is `never`, and the callsite is cached `never` for every thread: this
/// thread's events there are then dropped before any subscriber sees them.
/// Which lines a test saw then depended on scheduling (#221).
///
/// A global `Registry`, registered for good (its leaked `Arc` keeps its
/// weak registration alive), answers `always` for every callsite. With it
/// and this thread's subscriber both live, `has_just_one` is false and
/// every rebuild asks every live dispatcher, this thread's included; on a
/// `JustOne` rebuild (only the global live) a thread with no default of its
/// own gets the global one. Either way no rebuild can answer `never`, and
/// `sometimes` is then decided per event by this thread's subscriber, which
/// takes everything. On other threads the global one drops what it gets.
fn install_layer(
    layer: impl Layer<tracing_subscriber::Registry> + Send + Sync,
) -> tracing::subscriber::DefaultGuard {
    static GLOBAL: std::sync::Once = std::sync::Once::new();
    GLOBAL.call_once(|| {
        // A binary that has set a global subscriber of its own keeps it: it
        // is live as well, and the argument above holds if it too answers
        // `always`.
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    });
    tracing::subscriber::set_default(tracing_subscriber::registry().with(layer))
}
