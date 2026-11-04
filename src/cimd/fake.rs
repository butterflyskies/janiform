//! A scripted [`Transport`] for the resolver's and the whole flow's tests
//! (D70): each URL answers what the test set, every call is counted when
//! it starts, with the validators it sent, and the test can hold fetches
//! open until it releases them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use openidconnect::url::Url;
use tokio::sync::watch;

use super::transport::{Answer, FetchError, Fetched, Transport, Validators};
use crate::BoxFut;

#[derive(Default)]
struct State {
    answers: HashMap<String, Result<Answer, FetchError>>,
    /// Each call's URL and the validators it sent, in order.
    calls: Vec<(String, Validators)>,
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

    /// `url` answers `body` with `cache_control`, and no validator.
    pub(crate) fn serve(&self, url: &str, body: impl Into<Vec<u8>>, cache_control: Option<&str>) {
        self.serve_with(url, body, cache_control, Validators::default());
    }

    /// `url` answers `body` with `cache_control` and `validators`.
    pub(crate) fn serve_with(
        &self,
        url: &str,
        body: impl Into<Vec<u8>>,
        cache_control: Option<&str>,
        validators: Validators,
    ) {
        self.lock().answers.insert(
            url.to_string(),
            Ok(Answer::Document(Fetched {
                cache_control: cache_control.map(str::to_string),
                validators,
                body: body.into(),
            })),
        );
    }

    /// `url` answers `304 Not Modified` with `cache_control` and no
    /// validator, to every request, conditional or not: the resolver
    /// must refuse one it did not ask for.
    pub(crate) fn not_modified(&self, url: &str, cache_control: Option<&str>) {
        self.not_modified_with(url, cache_control, Validators::default());
    }

    /// `url` answers `304 Not Modified` with `cache_control` and
    /// `validators`, as [`FakeTransport::not_modified`] does otherwise.
    pub(crate) fn not_modified_with(
        &self,
        url: &str,
        cache_control: Option<&str>,
        validators: Validators,
    ) {
        self.lock().answers.insert(
            url.to_string(),
            Ok(Answer::NotModified {
                cache_control: cache_control.map(str::to_string),
                validators,
            }),
        );
    }

    /// `url` fails with `err`.
    pub(crate) fn fail(&self, url: &str, err: FetchError) {
        self.lock().answers.insert(url.to_string(), Err(err));
    }

    /// How many fetches of `url` have started.
    pub(crate) fn calls(&self, url: &str) -> usize {
        self.lock().calls.iter().filter(|(c, _)| c == url).count()
    }

    /// The validators each fetch of `url` sent, in order.
    pub(crate) fn sent(&self, url: &str) -> Vec<Validators> {
        self.lock()
            .calls
            .iter()
            .filter(|(c, _)| c == url)
            .map(|(_, v)| v.clone())
            .collect()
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
    fn fetch_if<'a>(
        &'a self,
        url: &'a Url,
        validators: &'a Validators,
    ) -> BoxFut<'a, Result<Answer, FetchError>> {
        Box::pin(async move {
            self.lock()
                .calls
                .push((url.as_str().to_string(), validators.clone()));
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
