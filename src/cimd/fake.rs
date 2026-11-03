//! A scripted [`Transport`] for the resolver's and the whole flow's tests
//! (D70): each URL answers what the test set, every call is counted when
//! it starts, and the test can hold fetches open until it releases them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use openidconnect::url::Url;
use tokio::sync::watch;

use super::transport::{FetchError, Fetched, Transport};
use crate::BoxFut;

#[derive(Default)]
struct State {
    answers: HashMap<String, Result<Fetched, FetchError>>,
    calls: Vec<String>,
}

/// The fake. A URL with no answer set gets a 404.
pub(crate) struct FakeTransport {
    state: Mutex<State>,
    /// `true` while fetches are held.
    held: watch::Sender<bool>,
}

impl FakeTransport {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            held: watch::Sender::new(false),
        })
    }

    // Every critical section below is one map or vector operation, so a
    // poisoned lock holds nothing half-written.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `url` answers `body` with `cache_control`.
    pub(crate) fn serve(&self, url: &str, body: impl Into<Vec<u8>>, cache_control: Option<&str>) {
        self.lock().answers.insert(
            url.to_string(),
            Ok(Fetched {
                cache_control: cache_control.map(str::to_string),
                body: body.into(),
            }),
        );
    }

    /// `url` fails with `err`.
    pub(crate) fn fail(&self, url: &str, err: FetchError) {
        self.lock().answers.insert(url.to_string(), Err(err));
    }

    /// How many fetches of `url` have started.
    pub(crate) fn calls(&self, url: &str) -> usize {
        self.lock().calls.iter().filter(|c| *c == url).count()
    }

    /// How many fetches have started, of any URL.
    pub(crate) fn all_calls(&self) -> usize {
        self.lock().calls.len()
    }

    /// Fetches that start from now wait until [`FakeTransport::release`].
    pub(crate) fn hold(&self) {
        self.held.send_replace(true);
    }

    /// Lets every held fetch answer.
    pub(crate) fn release(&self) {
        self.held.send_replace(false);
    }
}

impl Transport for FakeTransport {
    fn fetch<'a>(&'a self, url: &'a Url) -> BoxFut<'a, Result<Fetched, FetchError>> {
        Box::pin(async move {
            self.lock().calls.push(url.as_str().to_string());
            let mut rx = self.held.subscribe();
            while *rx.borrow_and_update() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            self.lock()
                .answers
                .get(url.as_str())
                .cloned()
                .unwrap_or(Err(FetchError::Status(404)))
        })
    }
}

/// A valid document for `id`, written out by the test.
pub(crate) fn document(id: &str, name: &str, redirect_uris: &[&str]) -> String {
    serde_json::json!({
        "client_id": id,
        "client_name": name,
        "redirect_uris": redirect_uris,
    })
    .to_string()
}
