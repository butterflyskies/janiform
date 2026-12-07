//! Host `tracing` subscribers for tests: one keeps every `janiform::audit`
//! event's fields, the other every event of every target.

#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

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

pub fn ev(point: &str, outcome: &str, reason: Option<&str>) -> (String, String, Option<String>) {
    (point.into(), outcome.into(), reason.map(Into::into))
}

/// Installs `collect` as the default subscriber for the current thread until
/// the guard drops.
pub fn install(collect: &Collect) -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(tracing_subscriber::registry().with(collect.clone()))
}

/// Installs `collect` as the default subscriber for the current thread until
/// the guard drops.
pub fn install_all(collect: &CollectAll) -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(tracing_subscriber::registry().with(collect.clone()))
}
