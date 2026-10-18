//! Janiform's audit events reach a `tracing` subscriber the host installs,
//! one structured event per login, callback and logout, with the reason when
//! a callback is refused.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use common::dex::{subject, Dex, USERS};
use common::{app, Browser};
use http::StatusCode;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::Layer;

type Event = BTreeMap<String, String>;

/// The host's subscriber: keeps every `janiform::audit` event's fields.
#[derive(Clone, Default)]
struct Collect(Arc<Mutex<Vec<Event>>>);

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
    fn summary(&self) -> Vec<(String, String, Option<String>)> {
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

fn ev(point: &str, outcome: &str, reason: Option<&str>) -> (String, String, Option<String>) {
    (point.into(), outcome.into(), reason.map(Into::into))
}

#[tokio::test]
async fn login_callback_and_logout_are_audited() {
    let collect = Collect::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(collect.clone()));

    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;
    let callback = dex.sign_in(&authorize, USERS[0]).await;
    let mut replayer = browser.clone();
    assert_eq!(
        browser.get(&app, &callback).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(browser.whoami(&app).await, Ok(subject(USERS[0])));
    assert_eq!(
        replayer.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(browser.logout(&app).await, StatusCode::SEE_OTHER);

    assert_eq!(
        collect.summary(),
        vec![
            ev("login", "ok", None),
            ev("callback", "ok", None),
            ev("callback", "rejected", Some("unknown_state")),
            ev("logout", "ok", None),
        ]
    );
    // The successful callback and the logout say who.
    let events = collect.0.lock().unwrap().clone();
    assert_eq!(events[1]["subject"], subject(USERS[0]));
    assert_eq!(events[1]["issuer"], dex.issuer);
    assert_eq!(events[3]["subject"], subject(USERS[0]));
}

#[tokio::test]
async fn each_refused_callback_names_its_reason() {
    let collect = Collect::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(collect.clone()));
    let dex = Dex::start().await;
    let app = app(&dex).await;

    // No state at all.
    let mut b = Browser::default();
    b.get(&app, "/auth/callback?code=x").await;
    // State that is not this browser's.
    let mut b = Browser::default();
    let cb = dex
        .sign_in(&b.clone().start_login(&app).await, USERS[0])
        .await;
    b.get(&app, &cb).await;
    // The provider refused.
    let mut b = Browser::default();
    let authorize = b.start_login(&app).await;
    let state = authorize
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    b.get(
        &app,
        &format!("/auth/callback?error=access_denied&state={state}"),
    )
    .await;
    // A code issued for another login's PKCE challenge.
    let mut other = Browser::default();
    let other_cb = dex.sign_in(&other.start_login(&app).await, USERS[1]).await;
    let other_code = other_cb
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let mut b = Browser::default();
    let cb = dex.sign_in(&b.start_login(&app).await, USERS[0]).await;
    let code = cb.split("code=").nth(1).unwrap().split('&').next().unwrap();
    b.get(&app, &cb.replace(code, other_code)).await;
    // A login left past its lifetime.
    let mut b = Browser::default();
    let cb = dex.sign_in(&b.start_login(&app).await, USERS[0]).await;
    app.clock.advance(janiform::LOGIN_TTL);
    b.get(&app, &cb).await;

    let rejected: Vec<_> = collect
        .summary()
        .into_iter()
        .filter(|(p, o, _)| p == "callback" && o == "rejected")
        .map(|(_, _, r)| r.unwrap())
        .collect();
    assert_eq!(
        rejected,
        [
            "missing_state",
            "state_mismatch",
            "provider_error",
            "code_rejected",
            "login_expired"
        ]
    );
}

#[tokio::test]
async fn required_audit_keeps_the_tracing_events() {
    use common::audit::{required, Decide, Sink};
    use janiform::{OnFail, ProviderConfig};

    let collect = Collect::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(collect.clone()));
    let dex = Dex::start().await;
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let provider = ProviderConfig::new(
        &dex.issuer,
        common::dex::CLIENT_ID,
        common::dex::REDIRECT_URL,
    )
    .with_secret(common::dex::APP_SECRET);
    let app = common::app_audited(provider, required(&sink, &on_fail)).await;

    let mut browser = Browser::default();
    let callback = dex
        .sign_in(&browser.start_login(&app).await, USERS[0])
        .await;
    let mut replayer = browser.clone();
    assert_eq!(
        browser.get(&app, &callback).await.status(),
        StatusCode::SEE_OTHER
    );
    replayer.get(&app, &callback).await;
    assert_eq!(browser.logout(&app).await, StatusCode::SEE_OTHER);

    assert_eq!(
        collect.summary(),
        vec![
            ev("login", "ok", None),
            ev("callback", "ok", None),
            ev("callback", "rejected", Some("unknown_state")),
            ev("logout", "ok", None),
        ]
    );
    assert_eq!(sink.records().len(), 4);
}
