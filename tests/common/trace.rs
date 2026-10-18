//! A host `tracing` subscriber for tests: keeps every `janiform::audit`
//! event's fields.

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
