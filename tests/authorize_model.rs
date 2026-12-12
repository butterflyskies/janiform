//! The authorization code flow (#25 increment 3) as a model test
//! (ADR-0003): random sequences of authorization requests, consent pages
//! and answers, session switches, clock steps and code redemptions, one
//! browser against one host, each answer compared with a small model
//! computed from the registrations in `common::authorize`, never from
//! janiform.
//!
//! The increment's invariants (design page, "Security invariants"), one
//! line each; tier 1 (ADR-0003) where marked, with the mutant the suite is
//! to fail under. Mutants (ADR-0003), applied and seen to fail at
//! `68f6198`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`:
//! every mutant named below but one, each a line of
//! `scripts/mutants-authorize.sh`, which names the test that failed. The
//! one that survived there, under 17, the pending entry not removed on
//! use (`17-pending-kept`), is now killed by
//! `tests/consent.rs`'s `a_replay_with_the_original_cookie_is_refused_at_single_use`,
//! in runner job
//! `20261031T184500Z-taliesin-janiform-57-survivors-946f3267`.
//!
//! When pending authorizations moved into the pending store (janiform#156,
//! ADR-0024), three of those mutants named code that is gone, and were
//! pointed at the code that now holds each property: the memory pending
//! store's `take_now` and `bind_now` (`src/pending.rs`). They were applied
//! again and seen to fail, run locally with `ONLY=` on that tree. None of
//! the three was caught by this model test: each was killed by an example
//! test in `tests/consent.rs`, the first target listed after this one,
//! named under its invariant below:
//!
//! - **11** (tier 1, replay): a code is redeemed at most once under any
//!   concurrency; a second redemption revokes the grant the first
//!   reserved, and if that is before activation neither gets a token.
//!   Mutant: `Redeemed { grant }` answered without `revoke_grant`
//!   (here, `Redeem` twice then the pair; `tests/code_replay.rs`).
//! - **12** (tier 1, expiry and validation): a code is redeemed only by
//!   its client, with its redirect URI, for its resource, with a verifier
//!   whose S256 hash is its challenge, before its expiry on the host
//!   clock, in the listed order. Mutants: the expiry check `now <
//!   expires_at` written `<=`; the redirect URI check skipped; the
//!   verifier compared with the challenge unhashed (`plain`).
//! - **13** (tier 1, token handling): codes, refresh tokens and pending
//!   ids are 256 bits from a CSPRNG; codes reach the store only as
//!   SHA-256 digests; none appears in a log, record, error, other body or
//!   `Debug`. Mutant: `put_code` given the code's bytes as its digest
//!   (`tests/consent.rs`, `tests/authorize_audit.rs`).
//! - **14** (tier 1): the browser is redirected to a client only at a URI
//!   registered for it, exact but a loopback IP literal's port; otherwise
//!   the error page. Mutant: the URI compared by prefix
//!   (`tests/authorize_location.rs`, `tests/authorize_endpoint.rs`).
//! - **15**: every authorization response to a client carries `iss` and
//!   the request's `state` verbatim. Example-tested; mutant for the record:
//!   `iss` left off error redirects.
//! - **16** (tier 1, PKCE): no `code_challenge`, a method other than
//!   `S256`, or none, is refused; no setting changes it. Mutant: a missing
//!   method read as `S256`.
//! - **17** (tier 1, replay and authorization): a code is issued only by
//!   a `POST` to consent from the issuer's origin or none, with the form
//!   token equal to the cookie, for an unused, unexpired pending
//!   authorization, from a live session of the principal shown. Mutants:
//!   the `Origin` check skipped; the pending entry not removed on use
//!   (since janiform#156, the memory pending store's take holding the row
//!   again; killed by `a_replay_with_the_original_cookie_is_refused_at_single_use`
//!   in `tests/consent.rs`, not by this test); `LOGIN_TTL` compared with
//!   `<=` (since janiform#156, the store's take handing out a row at its
//!   `expires_at`; killed by `an_answer_at_the_pending_lifetime_is_refused`
//!   in `tests/consent.rs`, not by this test); the session principal not
//!   compared.
//! - **18**: the consent page is never framed, and the default page
//!   escapes every string from a client. Example-tested
//!   (`tests/consent.rs`); mutant for the record: `X-Frame-Options`
//!   dropped.
//! - **19** (tier 1, identity): the principal in a code is the one the
//!   upstream login or the live session authenticated, never a request
//!   value. Mutant: the code's subject taken from the session at the
//!   `GET` of the page instead of the pending authorization's
//!   (`SwitchSession` between the page and the answer); since
//!   janiform#156, the memory pending store's bind rebinding a bound row
//!   to whoever views the page (`19-page-session`), killed by
//!   `the_page_under_another_principal_is_400_and_discards_the_request` in
//!   `tests/consent.rs`, not by this test.
//! - **27**, increment 3's part: `/token` answers a code redemption alike
//!   with and without a session cookie. Mutant: `/token` reading the
//!   session cookie (`tests/token_code.rs`).
//! - **29**, increment 3's part: no CORS on the consent routes, whatever
//!   the origin and method; a cross-origin consent `POST` is 403; no
//!   response carries `Access-Control-Allow-Credentials`. Mutants: CORS on
//!   the consent routes; allow-credentials on (`tests/authorize_cors.rs`).
//! - **30** (tier 1, atomicity): once a principal holds its cap of live
//!   codes, or a client its own, larger, one, or either the cap of live
//!   grants, no further one is created, across instances. Mutant: the cap compared with `>` (`tests/grant_store_codes.rs`).
//!
//! The model's rules, and where each comes from: the `/authorize` checks
//! in the design's numbered order (design page; RFC 6749, section
//! 4.1.2.1, for the first two); the consent checks in their order, with
//! check 3 removing the entry before checks 4 and 5 run (design page,
//! "removed on first use"); remembered consent (D13), never for a public
//! client (D50), so never for the model's two clients, skipping the page when
//! the requested scopes are within the remembered ones, with a page that
//! posts the consent answer, never a code from the `GET` (D42); the token
//! checks in order, with the take first (design page; RFC 6749, section
//! 4.1.3; RFC 7636, section 4.6). The implementation's interpretation,
//! marked: a code is dead at `issued + 120 s` (D6, D51), a pending authorization
//! at `created + 600 s` (`LOGIN_TTL`); a consent answer while signed in as
//! another principal, or signed out, spends the pending authorization
//! (check 3 runs first; `tests/consent.rs`); the page under another
//! principal's session discards it (D44).

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::authorize::{
    host, is_consent_route, location, param, redeem_form, session, split, verifier, AsHost,
    Browser, Opts, Req, Upstream, ALICE, BOB, CODE_TTL, CONSENT_PATH, DESKTOP, ORIGIN, PENDING_TTL,
    WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{parts, post_token, Answer, FILES, ISSUER, MCP, UNCONFIGURED};
use janiform::SESSION_COOKIE;
use proptest::prelude::*;

const DEFAULT: &str = "notes:read calendar:read";

/// The two clients the model drives, with a redirect URI each.
const CLIENTS: [(&str, &str); 2] = [
    (WEB.id, "https://client.test/cb"),
    (DESKTOP.id, "http://127.0.0.1:5000/callback"),
];

/// Whether each of [`CLIENTS`] is public: both are, so the model never
/// remembers a consent (D50) and expects the page every time. Remembered
/// consent for a confidential client is example-tested in
/// `tests/consent.rs`.
const PUBLIC: [bool; 2] = [true, true];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Ok,
    Bad,
}

#[derive(Debug, Clone)]
enum Op {
    Authorize {
        client: usize,
        redirect: Field,
        challenge: Field,
        resource: Field,
        /// `None`: no scope; `Some(true)`: `notes:read`; `Some(false)`: an
        /// undeclared name.
        scope: Option<bool>,
        seed: u64,
    },
    ShowPage,
    Answer {
        allow: bool,
        forge: Forge,
    },
    SwitchSession(Who),
    Advance(u64),
    Redeem {
        /// Which code, counting back from the latest; past the count, an
        /// unknown code.
        pick: usize,
        client: Party,
        redirect: Field,
        verifier: Field,
        resource: Option<Field>,
    },
    RedeemTwiceAtOnce {
        pick: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forge {
    None,
    WrongToken,
    CrossOrigin,
    NoOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Alice,
    Bob,
    Nobody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Party {
    Own,
    Other,
    Unknown,
}

fn field() -> impl Strategy<Value = Field> {
    prop_oneof![4 => Just(Field::Ok), 1 => Just(Field::Bad)]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..2usize, field(), field(), field(), prop::option::of(prop_oneof![4 => Just(true), 1 => Just(false)]), 0..1000u64)
            .prop_map(|(client, redirect, challenge, resource, scope, seed)| Op::Authorize { client, redirect, challenge, resource, scope, seed }),
        2 => Just(Op::ShowPage),
        4 => (any::<bool>(), prop_oneof![5 => Just(Forge::None), 1 => Just(Forge::WrongToken), 1 => Just(Forge::CrossOrigin), 1 => Just(Forge::NoOrigin)])
            .prop_map(|(allow, forge)| Op::Answer { allow, forge }),
        1 => prop_oneof![4 => Just(Who::Alice), 1 => Just(Who::Bob), 1 => Just(Who::Nobody)].prop_map(Op::SwitchSession),
        2 => prop::sample::select(vec![1u64, 30, 59, 60, 61, 119, 120, 121, 300, 599, 600]).prop_map(Op::Advance),
        4 => (0..3usize, prop_oneof![5 => Just(Party::Own), 1 => Just(Party::Other), 1 => Just(Party::Unknown)], field(), field(), prop::option::of(field()))
            .prop_map(|(pick, client, redirect, verifier, resource)| Op::Redeem { pick, client, redirect, verifier, resource }),
        1 => (0..2usize).prop_map(|pick| Op::RedeemTwiceAtOnce { pick }),
    ]
}

/// A pending authorization, as the model holds it.
#[derive(Debug, Clone)]
struct Pending {
    created: u64,
    client: usize,
    verifier: String,
    resource: &'static str,
    scope: String,
    state: String,
    shown_to: &'static str,
    used: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CodeState {
    Live,
    Redeemed,
}

#[derive(Debug, Clone)]
struct Code {
    value: String,
    subject: &'static str,
    issued: u64,
    client: usize,
    verifier: String,
    resource: &'static str,
    scope: String,
    state: CodeState,
}

#[derive(Default)]
struct Model {
    now: u64,
    who: Option<&'static str>,
    /// The pending authorization the browser's cookie names.
    current: Option<Pending>,
    codes: Vec<Code>,
    /// Remembered consent: (principal, client, resource) to scopes.
    remembered: Vec<(&'static str, usize, &'static str, BTreeSet<String>)>,
    /// The browser's pending authorization was started signed out: what
    /// it becomes after an upstream sign-in the model does not drive is
    /// left alone, so the page and its answer are not sent.
    unclear: bool,
}

impl Model {
    fn remembered_covers(&self, who: &str, client: usize, resource: &str, scope: &str) -> bool {
        if PUBLIC[client] {
            return false;
        }
        let want: BTreeSet<String> = scope.split(' ').map(str::to_string).collect();
        self.remembered
            .iter()
            .any(|(w, c, r, s)| *w == who && *c == client && *r == resource && want.is_subset(s))
    }

    fn remember(&mut self, who: &'static str, client: usize, resource: &'static str, scope: &str) {
        if PUBLIC[client] {
            return;
        }
        self.remembered
            .retain(|(w, c, r, _)| !(*w == who && *c == client && *r == resource));
        self.remembered.push((
            who,
            client,
            resource,
            scope.split(' ').map(str::to_string).collect(),
        ));
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A redirect to `redirect` with `code`, `state` and `iss`: its code.
fn code_redirect(a: &Answer, redirect: &str, state: &str) -> Result<String, String> {
    let loc = location(a).ok_or(format!("no redirect: {} {}", a.status, a.text()))?;
    let (base, params) = split(&loc);
    if base != redirect
        || param(&params, "iss") != Some(ISSUER)
        || param(&params, "state") != Some(state)
    {
        return Err(format!("not a code redirect to {redirect}: {loc}"));
    }
    param(&params, "code")
        .map(str::to_string)
        .ok_or(format!("no code in {loc}"))
}

fn error_redirect(a: &Answer, redirect: &str, state: &str, error: &str) -> Result<(), String> {
    let loc = location(a).ok_or(format!("no redirect: {} {}", a.status, a.text()))?;
    let (base, params) = split(&loc);
    if base == redirect
        && param(&params, "error") == Some(error)
        && param(&params, "state") == Some(state)
        && param(&params, "iss") == Some(ISSUER)
        && param(&params, "code").is_none()
    {
        Ok(())
    } else {
        Err(format!("want {error} at {redirect}, got {loc}"))
    }
}

async fn step(
    h: &AsHost,
    b: &mut Browser,
    sessions: &[(&'static str, String)],
    m: &mut Model,
    op: &Op,
) -> Result<(), String> {
    match op.clone() {
        Op::Advance(s) => {
            h.clock.advance(Duration::from_secs(s));
            m.now += s;
        }
        Op::SwitchSession(who) => {
            let name = match who {
                Who::Alice => Some(ALICE),
                Who::Bob => Some(BOB),
                Who::Nobody => None,
            };
            match name {
                Some(n) => {
                    let s = &sessions.iter().find(|(w, _)| *w == n).unwrap().1;
                    b.cookies.insert(SESSION_COOKIE.into(), s.clone());
                }
                None => {
                    b.cookies.remove(SESSION_COOKIE);
                }
            }
            m.who = name;
        }
        Op::Authorize {
            client,
            redirect,
            challenge,
            resource,
            scope,
            seed,
        } => {
            let (id, cb) = CLIENTS[client];
            let v = verifier(seed);
            let state = format!("s-{seed}");
            let mut r = Req::new(id, cb, &v);
            r.state = Some(state.clone());
            if redirect == Field::Bad {
                r.redirect_uri = Some("https://evil.test/cb".into());
            }
            if challenge == Field::Bad {
                r.code_challenge_method = Some("plain".into());
            }
            let res = if resource == Field::Bad {
                UNCONFIGURED
            } else {
                MCP
            };
            r.resources = vec![res.into()];
            r.scope = scope.map(|ok| if ok { "notes:read" } else { "notes:delete" }.into());
            let a = b.get(&h.router, &r.path()).await;
            // Checks 1 and 2, then 4, 5 and 6 (3 is always right here).
            if redirect == Field::Bad {
                if a.status != 400 || location(&a).is_some() {
                    return Err(format!("unregistered URI: {} {:?}", a.status, location(&a)));
                }
                return Ok(());
            }
            for (bad, error) in [
                (challenge == Field::Bad, "invalid_request"),
                (resource == Field::Bad, "invalid_target"),
                (scope == Some(false), "invalid_scope"),
            ] {
                if bad {
                    return error_redirect(&a, cb, &state, error);
                }
            }
            let granted = match scope {
                Some(_) => "notes:read".to_string(),
                None => DEFAULT.to_string(),
            };
            match m.who {
                // A live session goes to consent (D18), or, with a
                // remembered consent within it, to a page that posts the
                // consent answer (D13, D42); the browser's post, as the
                // page's script sends it, gets the code.
                Some(who) => {
                    m.unclear = false;
                    if m.remembered_covers(who, client, res, &granted) {
                        if a.status != 200 || location(&a).is_some() {
                            return Err(format!(
                                "remembered: want the posting page, got {} {:?}",
                                a.status,
                                location(&a)
                            ));
                        }
                        let token = b.authorize_cookie().unwrap_or_default();
                        let a = b
                            .consent_with(&h.router, "allow", &token, Some(ORIGIN))
                            .await;
                        // The new pending authorization is spent by the post.
                        m.current = None;
                        let code = code_redirect(&a, cb, &state)?;
                        m.codes.push(Code {
                            value: code,
                            subject: who,
                            issued: m.now,
                            client,
                            verifier: v,
                            resource: res,
                            scope: granted,
                            state: CodeState::Live,
                        });
                        return Ok(());
                    }
                    if !location(&a).is_some_and(|l| is_consent_route(&l)) {
                        return Err(format!("want consent, got {} {:?}", a.status, location(&a)));
                    }
                    m.current = Some(Pending {
                        created: m.now,
                        client,
                        verifier: v,
                        resource: res,
                        scope: granted,
                        state,
                        shown_to: who,
                        used: false,
                    });
                }
                // No session: sign in upstream first; the pending
                // authorization waits, shown to no one yet.
                None => {
                    let loc = location(&a).ok_or("no redirect to sign in")?;
                    if is_consent_route(&loc) || loc.contains("code=") {
                        return Err(format!("signed out, sent to {loc}"));
                    }
                    m.current = None;
                    m.unclear = true;
                }
            }
        }
        Op::ShowPage | Op::Answer { .. } if m.unclear => {}
        Op::ShowPage => {
            let a = b.get(&h.router, CONSENT_PATH).await;
            let unspent = m
                .current
                .as_ref()
                .is_some_and(|p| !p.used && m.now < p.created + PENDING_TTL);
            let live = unspent
                && m.current
                    .as_ref()
                    .is_some_and(|p| m.who == Some(p.shown_to));
            // The page under another principal's session is 400 and
            // discards the pending authorization (D44); with no session it
            // is 400 and discards nothing.
            if unspent && !live && m.who.is_some() {
                if let Some(p) = m.current.as_mut() {
                    p.used = true;
                }
            }
            let want = if live { 200 } else { 400 };
            if a.status != want {
                return Err(format!("consent page: want {want}, got {}", a.status));
            }
        }
        Op::Answer { allow, forge } => {
            let decision = if allow { "allow" } else { "deny" };
            let token = b.authorize_cookie().unwrap_or_default();
            let a = match forge {
                Forge::None => {
                    b.consent_with(&h.router, decision, &token, Some(ORIGIN))
                        .await
                }
                Forge::NoOrigin => b.consent_with(&h.router, decision, &token, None).await,
                Forge::WrongToken => {
                    b.consent_with(&h.router, decision, "forged", Some(ORIGIN))
                        .await
                }
                Forge::CrossOrigin => {
                    b.consent_with(&h.router, decision, &token, Some("https://evil.test"))
                        .await
                }
            };
            // Check 1, then 2: nothing changes.
            if forge == Forge::CrossOrigin {
                return if a.status == 403 {
                    Ok(())
                } else {
                    Err(format!("cross-origin: {}", a.status))
                };
            }
            let refused = |a: &Answer| {
                if a.status == 400 && location(a).is_none() {
                    Ok(())
                } else {
                    Err(format!("want 400, got {} {:?}", a.status, location(a)))
                }
            };
            if forge == Forge::WrongToken {
                return refused(&a);
            }
            // Check 3 removes the entry; 4 and 5 then refuse.
            let Some(p) = m.current.as_mut().filter(|p| !p.used) else {
                return refused(&a);
            };
            p.used = true;
            let p = p.clone();
            if m.now >= p.created + PENDING_TTL || m.who != Some(p.shown_to) {
                return refused(&a);
            }
            let cb = CLIENTS[p.client].1;
            if !allow {
                return error_redirect(&a, cb, &p.state, "access_denied");
            }
            let code = code_redirect(&a, cb, &p.state)?;
            m.remember(p.shown_to, p.client, p.resource, &p.scope);
            m.codes.push(Code {
                value: code,
                subject: p.shown_to,
                issued: m.now,
                client: p.client,
                verifier: p.verifier,
                resource: p.resource,
                scope: p.scope,
                state: CodeState::Live,
            });
        }
        Op::Redeem {
            pick,
            client,
            redirect,
            verifier: vf,
            resource,
        } => {
            let known = m.codes.len().checked_sub(pick + 1);
            let (value, own, verifier_s) = match known {
                Some(i) => {
                    let c = &m.codes[i];
                    (c.value.clone(), c.client, c.verifier.clone())
                }
                None => ("no-such-code".to_string(), 0, verifier(0)),
            };
            let sender = match client {
                Party::Own => CLIENTS[own].0,
                Party::Other => CLIENTS[1 - own].0,
                Party::Unknown => "nobody",
            };
            let cb = if redirect == Field::Ok {
                CLIENTS[own].1
            } else {
                "https://evil.test/cb"
            };
            let v = if vf == Field::Ok {
                verifier_s
            } else {
                verifier(7777)
            };
            let res = resource.map(|f| {
                if f == Field::Ok {
                    known.map(|i| m.codes[i].resource).unwrap_or(MCP)
                } else {
                    FILES
                }
            });
            let a = post_token(
                &h.router,
                &redeem_form(sender, &value, Some(cb), Some(&v), res),
                &[],
            )
            .await;
            let want = |status: u16, error: &str| {
                if a.status == status && a.error().as_deref() == Some(error) {
                    Ok(())
                } else {
                    Err(format!(
                        "want {status} {error}, got {} {}",
                        a.status,
                        a.text()
                    ))
                }
            };
            // Check 1: before the take, nothing is spent.
            if client == Party::Unknown {
                return want(401, "invalid_client");
            }
            // Check 2: the take.
            let Some(i) = known else {
                return want(400, "invalid_grant");
            };
            let c = &mut m.codes[i];
            if c.state == CodeState::Redeemed || m.now >= c.issued + CODE_TTL {
                c.state = CodeState::Redeemed;
                return want(400, "invalid_grant");
            }
            c.state = CodeState::Redeemed;
            let c = c.clone();
            // Checks 3 to 6, then 7.
            if client == Party::Other || redirect == Field::Bad || vf == Field::Bad {
                return want(400, "invalid_grant");
            }
            if resource == Some(Field::Bad) && c.resource != FILES {
                return want(400, "invalid_target");
            }
            if a.status != 200 {
                return Err(format!("want a token, got {} {}", a.status, a.text()));
            }
            let (_, claims) = parts(a.json()["access_token"].as_str().unwrap_or(""));
            let ok = claims["sub"] == c.subject
                && claims["client_id"] == CLIENTS[c.client].0
                && claims["aud"] == c.resource
                && claims["scope"] == c.scope.as_str()
                && claims["jf_idp"] == h.upstream.as_str();
            if !ok {
                return Err(format!("token claims {claims} for {c:?}"));
            }
        }
        Op::RedeemTwiceAtOnce { pick } => {
            let Some(i) = m.codes.len().checked_sub(pick + 1) else {
                return Ok(());
            };
            let c = m.codes[i].clone();
            let form = redeem_form(
                CLIENTS[c.client].0,
                &c.value,
                Some(CLIENTS[c.client].1),
                Some(&c.verifier),
                None,
            );
            let (x, y) = tokio::join!(
                post_token(&h.router, &form, &[]),
                post_token(&h.router, &form, &[])
            );
            let tokens = [&x, &y].iter().filter(|a| a.status == 200).count();
            let live = c.state == CodeState::Live && m.now < c.issued + CODE_TTL;
            m.codes[i].state = CodeState::Redeemed;
            if tokens > usize::from(live) {
                return Err(format!("{tokens} tokens from one code"));
            }
            for a in [&x, &y] {
                if a.status != 200 && a.error().as_deref() != Some("invalid_grant") {
                    return Err(format!(
                        "a racing redemption answered {} {}",
                        a.status,
                        a.text()
                    ));
                }
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn authorization_sequences_match_the_model(ops in proptest::collection::vec(op(), 1..30)) {
        let rt = rt();
        let result: Result<(), String> = rt.block_on(async {
            let idp = FakeIdp::start().await;
            let h = host(Upstream::Fake(&idp), Opts::default()).await;
            let sessions = vec![
                (ALICE, session(&h, ALICE, None).await),
                (BOB, session(&h, BOB, None).await),
            ];
            let mut b = Browser::with_session(&sessions[0].1);
            let mut m = Model { who: Some(ALICE), ..Model::default() };
            for (i, op) in ops.iter().enumerate() {
                step(&h, &mut b, &sessions, &mut m, op)
                    .await
                    .map_err(|e| format!("step {i} {op:?}: {e}"))?;
            }
            drop(idp);
            Ok(())
        });
        prop_assert!(result.is_ok(), "{}", result.unwrap_err());
    }
}
