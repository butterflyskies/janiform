//! With required audit, the `janiform::audit` tracing stream agrees with
//! the sink: an outcome the host rejects is traced as rejected.
//!
//! Every test here installs a subscriber, so `tracing`'s per-callsite
//! interest is never cached as "off" by a test that runs without one.

mod common;

use common::audit::{required, Decide, Sink};
use common::fake_idp::{FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL, SUBJECT};
use common::trace::{ev, install, Collect};
use common::{app_audited, App, Browser};
use http::StatusCode;
use janiform::{AuditMode, AuditPoint, OnFail, ProviderConfig};

use AuditPoint::{Callback, Login};

async fn setup(audit: AuditMode) -> (FakeIdp, App) {
    let idp = FakeIdp::start().await;
    let provider =
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET);
    let app = app_audited(provider, audit).await;
    (idp, app)
}

async fn to_callback(idp: &FakeIdp, app: &App, b: &mut Browser) -> String {
    let authorize = b.start_login(app).await;
    idp.sign_in(&authorize).await
}

#[tokio::test]
async fn a_rejected_login_write_is_traced_as_rejected() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let sink = Sink::failing_at(&[Login]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (_idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    b.get(&app, "/auth/login").await;
    assert_eq!(
        collect.summary(),
        vec![ev("login", "rejected", Some("audit_write"))]
    );
}

#[tokio::test]
async fn a_rejected_callback_write_is_traced_as_rejected() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let sink = Sink::failing_at(&[Callback]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    b.get(&app, &callback).await;
    assert_eq!(
        collect.summary(),
        vec![
            ev("login", "ok", None),
            ev("callback", "rejected", Some("audit_write")),
        ]
    );
    // The event says who the provider vouched for.
    let events = collect.0.lock().unwrap().clone();
    assert_eq!(events[1]["subject"], SUBJECT);
}
