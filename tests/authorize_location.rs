//! Every `Location` janiform sends from `/authorize` and the consent route
//! is a registered redirect URI of the request's client, or janiform's own
//! sign-in or consent route (#25 increment 3, the increment plan's
//! property; design invariants 14 and 15): random requests, hostile
//! redirect URIs among them, with and without a session, then the consent
//! page and an answer.
//!
//! The oracle decides "registered" from the registrations written out in
//! `common::authorize`, as strings: exact, except the port of a loopback
//! IP literal (D16). A redirect to a client must carry `iss`, the issuer,
//! and the request's `state` verbatim when it had one.
//!
//! A third kind (D39): when there is no session, /authorize starts the
//! upstream login "through the same `Oidc` code path as `/login`", and
//! redirects to the provider's authorization endpoint at once rather than
//! to janiform's login route. That `Location` is neither of the plan's two
//! kinds, so this test also accepts a URL on the configured upstream
//! issuer, a value the host configured and never one from the request.
//!
//! Mutants (ADR-0003; tier 1, invariant 14), applied and seen to fail at
//! `68f6198`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `14-*`): the redirect URI
//! compared by prefix (`starts_with`); the loopback rule applied to
//! `localhost` or to any host; an error redirect sent before the client
//! is known.

mod common;

use common::authorize::{
    host, is_consent_route, location, session, verifier, AsHost, Browser, Opts, Req, Upstream,
    BARE, CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, CONSENT_PATH, DESKTOP, LOGIN_PATH, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{Answer, FILES, ISSUER, MCP, UNCONFIGURED};
use openidconnect::url::Url;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

/// Each client's registered redirect URIs, as the host registered them.
fn registrations(client: &str) -> Option<&'static [&'static str]> {
    match client {
        c if c == WEB.id => Some(WEB.redirect_uris),
        c if c == DESKTOP.id => Some(DESKTOP.redirect_uris),
        c if c == BARE.id => Some(BARE.redirect_uris),
        CONFIDENTIAL_ID => Some(&[CONFIDENTIAL_REDIRECT]),
        _ => None,
    }
}

/// Whether `uri` is registered for `client`: equal as a string, or, for a
/// registered loopback IP literal with no port, the same URI with a port
/// (RFC 8252, section 7.3; D16).
fn registered(client: &str, uri: &str) -> bool {
    let Some(regs) = registrations(client) else {
        return false;
    };
    regs.iter().any(|r| {
        if r == &uri {
            return true;
        }
        for host in ["http://127.0.0.1", "http://[::1]"] {
            if let Some(path) = r.strip_prefix(host) {
                if let Some(rest) = uri.strip_prefix(host) {
                    if let Some(port_and_path) = rest.strip_prefix(':') {
                        let digits = port_and_path.bytes().take_while(u8::is_ascii_digit).count();
                        if digits > 0 && &port_and_path[digits..] == path {
                            return true;
                        }
                    }
                }
            }
        }
        false
    })
}

const CLIENTS: [Option<&str>; 6] = [
    Some("web"),
    Some("desktop"),
    Some("bare"),
    Some(CONFIDENTIAL_ID),
    Some("nobody"),
    None,
];

const REDIRECTS: [Option<&str>; 18] = [
    Some("https://client.test/cb"),
    Some("http://localhost:8080/cb"),
    Some("http://127.0.0.1/callback"),
    Some("http://127.0.0.1:61000/callback"),
    Some("http://[::1]:8/callback"),
    Some("https://bare.test/cb"),
    Some(CONFIDENTIAL_REDIRECT),
    Some("https://client.test/cb/"),
    Some("https://client.test/cb?next=https://evil.test"),
    Some("https://client.test/cb#x"),
    Some("https://client.test.evil.test/cb"),
    Some("https://evil.test/cb"),
    Some("http://localhost:9999/cb"),
    Some("http://127.0.0.1:61000/callback/../evil"),
    Some("http://127.0.0.2/callback"),
    Some("javascript:alert(1)"),
    Some("//evil.test/cb"),
    None,
];

#[derive(Debug, Clone)]
struct Case {
    client: Option<&'static str>,
    redirect: Option<&'static str>,
    response_type: Option<&'static str>,
    challenge_ok: bool,
    method: Option<&'static str>,
    resources: Vec<&'static str>,
    scope: Option<&'static str>,
    state: Option<String>,
    signed_in: bool,
    /// After /authorize: show the page, then answer it.
    answer: Option<&'static str>,
}

fn case() -> impl Strategy<Value = Case> {
    (
        (
            prop::sample::select(CLIENTS.to_vec()),
            prop::sample::select(REDIRECTS.to_vec()),
            prop::sample::select(vec![Some("code"), Some("token"), None]),
            any::<bool>(),
            prop::sample::select(vec![Some("S256"), Some("plain"), None]),
        ),
        (
            prop::sample::select(vec![
                vec![MCP],
                vec![],
                vec![MCP, FILES],
                vec![UNCONFIGURED],
            ]),
            prop::sample::select(vec![None, Some("notes:read"), Some("undeclared")]),
            prop::option::of("[ -~]{0,12}"),
            any::<bool>(),
            prop::sample::select(vec![None, Some("allow"), Some("deny")]),
        ),
    )
        .prop_map(
            |(
                (client, redirect, response_type, challenge_ok, method),
                (resources, scope, state, signed_in, answer),
            )| Case {
                client,
                redirect,
                response_type,
                challenge_ok,
                method,
                resources,
                scope,
                state,
                signed_in,
                answer,
            },
        )
}

/// The property for one `Location`, `loc`, sent in answer to `c`.
fn allowed(h: &AsHost, c: &Case, loc: &str) -> Result<(), String> {
    if is_consent_route(loc) || loc == LOGIN_PATH || loc.starts_with(&format!("{LOGIN_PATH}?")) {
        return Ok(());
    }
    if loc.starts_with(&h.upstream) {
        return Ok(()); // the third kind, D39, in the module doc
    }
    let (Some(client), Some(redirect)) = (c.client, c.redirect) else {
        return Err(format!(
            "a redirect for a request with no client or URI: {loc}"
        ));
    };
    if !registered(client, redirect) {
        return Err(format!("a redirect for an unregistered URI: {loc}"));
    }
    let Some(query) = loc.strip_prefix(&format!("{redirect}?")) else {
        return Err(format!("{loc} is not {redirect} with a query"));
    };
    if query.contains('#') {
        return Err(format!("a fragment in {loc}"));
    }
    let url = Url::parse(loc).map_err(|e| e.to_string())?;
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
    let one = |name: &str| {
        let v: Vec<&String> = pairs
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v)
            .collect();
        (v.len() == 1).then(|| v[0].clone())
    };
    if one("iss").as_deref() != Some(ISSUER) {
        return Err(format!("no iss in {loc}"));
    }
    if let Some(state) = &c.state {
        if !state.is_empty() && one("state").as_deref() != Some(state.as_str()) {
            return Err(format!("state not verbatim in {loc}"));
        }
    }
    Ok(())
}

fn check(h: &AsHost, c: &Case, a: &Answer, step: &str) -> Result<(), String> {
    match location(a) {
        Some(loc) => allowed(h, c, &loc).map_err(|e| format!("{step}: {e}")),
        None => Ok(()),
    }
}

#[test]
fn every_location_is_a_registered_redirect_uri_or_janiforms_own_route() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (_idp, h) = rt.block_on(async {
        let idp = FakeIdp::start().await;
        let h = host(Upstream::Fake(&idp), Opts::default()).await;
        (idp, h)
    });
    let mut runner = TestRunner::new(Config {
        cases: 256,
        ..Config::default()
    });
    runner
        .run(&case(), |c| {
            rt.block_on(async {
                let mut b = if c.signed_in {
                    let who = format!("loc-{}", rand::random::<u64>());
                    Browser::with_session(&session(&h, &who, None).await)
                } else {
                    Browser::default()
                };
                let v = verifier(1);
                let mut r = Req::new("x", "x", &v);
                r.client_id = c.client.map(Into::into);
                r.redirect_uri = c.redirect.map(Into::into);
                r.response_type = c.response_type.map(Into::into);
                if !c.challenge_ok {
                    r.code_challenge = Some("short".into());
                }
                r.code_challenge_method = c.method.map(Into::into);
                r.resources = c.resources.iter().map(|s| s.to_string()).collect();
                r.scope = c.scope.map(Into::into);
                r.state = c.state.clone();
                let a = b.get(&h.router, &r.path()).await;
                let trusted = c
                    .client
                    .zip(c.redirect)
                    .is_some_and(|(cl, re)| registered(cl, re));
                if trusted {
                    prop_assert!(
                        a.status.is_redirection(),
                        "{c:?}: /authorize answered {}",
                        a.status
                    );
                } else {
                    prop_assert!(
                        a.status == 400 && location(&a).is_none(),
                        "{c:?}: an untrusted redirect URI gets the error page, got {} {:?}",
                        a.status,
                        location(&a)
                    );
                }
                check(&h, &c, &a, "/authorize").map_err(TestCaseError::fail)?;
                if let Some(decision) = c.answer {
                    let page = b.get(&h.router, CONSENT_PATH).await;
                    check(&h, &c, &page, "GET /consent").map_err(TestCaseError::fail)?;
                    let a = b.consent(&h.router, decision).await;
                    check(&h, &c, &a, "POST /consent").map_err(TestCaseError::fail)?;
                }
                Ok(())
            })
        })
        .unwrap();
}
