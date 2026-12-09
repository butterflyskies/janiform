//! A throwaway Dex identity provider, run as a local process for one test.
//!
//! The binary comes from `scripts/fetch-dex.sh` (pinned by digest) and is
//! found through `JANIFORM_DEX_BIN`. Dex runs with in-memory storage, a
//! password database holding two users, and one confidential client, and is
//! killed when the handle drops.

#![allow(dead_code)] // each test binary uses a different part of this

use std::io::Read;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// A hard bound, from spawn, on Dex answering its discovery URL: no poll
/// starts after it, and an answer that arrives after it fails the test.
/// Healthy starts take well under 3 s, but the shared CI runner has paused
/// whole jobs for longer than 5 s (lacuna/janiform#75), so the budget is
/// sized for that; a pause longer than the budget is reported, not absorbed.
/// A Dex that exits fails the wait at once.
const STARTUP_DEADLINE: Duration = Duration::from_secs(30);

/// The longest one startup poll may take, and so the longest between two
/// checks that Dex is still running. Cut shorter as the deadline nears.
const POLL_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait, once Dex is gone, for its output readers to reach the
/// end of its pipes before showing what they hold.
const READER_GRACE: Duration = Duration::from_millis(500);

/// How many times Dex is started before a lost port fails the test (#171).
const PORT_ATTEMPTS: u32 = 3;

/// What Dex writes to stderr when another process holds its port, as in
/// run 556: `listen tcp 127.0.0.1:33717: bind: address already in use`.
const ADDR_IN_USE: &str = "bind: address already in use";

/// The most recent bytes kept from each Dex pipe, so a flood cannot exhaust memory.
const OUTPUT_KEEP: usize = 64 * 1024;

/// The client janiform is registered as.
pub const CLIENT_ID: &str = "janiform-test";
/// That client's secret. Dex is the only party that ever sees it.
pub const APP_SECRET: &str = "janiform-test-secret";
/// The registered redirect URL. The host `app.test` is never resolved: the
/// test reads the redirect Dex issues and hands its path to the router.
pub const REDIRECT_URL: &str = "http://app.test/auth/callback";
const REDIRECT_ORIGIN: &str = "http://app.test";

/// Users in Dex's password database. Every password is `password`.
pub const USERS: [&str; 2] = ["alice@example.com", "bob@example.com"];

/// The `sub` claim Dex issues for a user in its password database: the
/// base64url encoding (no padding) of a protobuf message whose field 1 is the
/// user id (`{name}-id` here) and field 2 the connector id (`local`). Tests
/// compute it here so that they never learn a subject from the code under
/// test.
pub fn subject(email: &str) -> String {
    use base64::Engine as _;
    let user_id = format!("{}-id", email.split('@').next().unwrap());
    let mut msg = vec![0x0a, user_id.len() as u8];
    msg.extend_from_slice(user_id.as_bytes());
    msg.extend_from_slice(&[0x12, 5]);
    msg.extend_from_slice(b"local");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(msg)
}

/// bcrypt("password"), cost 10.
const PASSWORD_HASH: &str = "$2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W";

pub struct Dex {
    child: Child,
    config: PathBuf,
    pub issuer: String,
    http: reqwest::Client,
    /// The origin of the redirect URL Dex was started with.
    redirect_origin: String,
    stdout: Drained,
    stderr: Drained,
    /// Set once a failure message has shown Dex's output, so that `Drop`
    /// does not show it again.
    output_shown: bool,
    /// Shared by every Dex whose output is shown for one failing test only.
    report_once: Option<&'static AtomicBool>,
}

/// The client that plays the browser at Dex: it never follows a redirect.
/// Unpooled, it opens a fresh connection for each request.
fn dex_client(pooled: bool) -> reqwest::Client {
    let builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    let builder = if pooled {
        builder
    } else {
        builder.pool_max_idle_per_host(0)
    };
    builder.build().unwrap()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("no free local port")
}

impl Dex {
    pub async fn start() -> Dex {
        Self::start_for(REDIRECT_URL, REDIRECT_ORIGIN).await
    }

    /// Dex with `redirect_url`, on `redirect_origin`, as its client's one
    /// redirect URL: `https://app.test/auth/callback` for a host that is
    /// its own authorization server, whose issuer must be `https` on the
    /// redirect URL's origin.
    ///
    /// `free_port()` releases its port before Dex binds it, so a test in
    /// another process can take the port in between (#171, run 556). A Dex
    /// that exits saying so is started again on a fresh port, up to
    /// `PORT_ATTEMPTS` starts; any other failure fails at once.
    pub async fn start_for(redirect_url: &str, redirect_origin: &str) -> Dex {
        for attempt in 1..PORT_ATTEMPTS {
            if let Some(dex) = Self::start_once(redirect_url, redirect_origin, false).await {
                return dex;
            }
            eprintln!(
                "Dex lost its port to another process (start {attempt} of {PORT_ATTEMPTS}); \
                 starting again on a fresh port"
            );
        }
        Self::start_once(redirect_url, redirect_origin, true)
            .await
            .expect("the last start panics rather than give up")
    }

    /// One start of Dex. `None` only when Dex exited because its port was
    /// already in use and `last` is false; every other failure panics.
    async fn start_once(redirect_url: &str, redirect_origin: &str, last: bool) -> Option<Dex> {
        let bin = std::env::var("JANIFORM_DEX_BIN").expect(
            "the OIDC tests need a Dex binary: export JANIFORM_DEX_BIN=\"$(scripts/fetch-dex.sh)\"",
        );
        let port = free_port();
        let issuer = format!("http://127.0.0.1:{port}/dex");
        let mut users = String::new();
        for email in USERS {
            let name = email.split('@').next().unwrap();
            users.push_str(&format!(
                "- email: {email}\n  hash: \"{PASSWORD_HASH}\"\n  username: {name}\n  userID: \"{name}-id\"\n"
            ));
        }
        let config = std::env::temp_dir().join(format!("janiform-dex-{port}.yaml"));
        std::fs::write(
            &config,
            format!(
                "issuer: {issuer}\n\
                 storage:\n  type: memory\n\
                 web:\n  http: 127.0.0.1:{port}\n\
                 oauth2:\n  skipApprovalScreen: true\n\
                 logger:\n  level: info\n\
                 enablePasswordDB: true\n\
                 staticPasswords:\n{users}\
                 staticClients:\n\
                 - id: {CLIENT_ID}\n  secret: {APP_SECRET}\n  name: janiform\n  redirectURIs: [\"{redirect_url}\"]\n"
            ),
        )
        .unwrap();
        let spawned = Instant::now();
        let mut child = Command::new(bin)
            .arg("serve")
            .arg(&config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to start Dex");
        let stdout = drain(child.stdout.take().expect("Dex stdout"));
        let stderr = drain(child.stderr.take().expect("Dex stderr"));
        let http = dex_client(true);
        let mut dex = Dex {
            child,
            config,
            issuer,
            http,
            redirect_origin: redirect_origin.to_string(),
            stdout,
            stderr,
            output_shown: false,
            report_once: None,
        };
        let discovery = format!("{}/.well-known/openid-configuration", dex.issuer);
        let mut last_error = String::from("(no poll completed)");
        loop {
            // No poll starts once the budget is spent.
            let left = STARTUP_DEADLINE.saturating_sub(spawned.elapsed());
            if left.is_zero() {
                dex.startup_failed(
                    &format!("Dex did not answer within {STARTUP_DEADLINE:?}"),
                    port,
                    spawned,
                    &last_error,
                );
            }
            // A Dex that accepts the connection and never answers must not
            // hold a poll past the deadline, nor keep the exit check waiting.
            let poll = dex.http.get(&discovery).timeout(POLL_TIMEOUT.min(left));
            last_error = match poll.send().await {
                Ok(r) if r.status().is_success() => {
                    let elapsed = spawned.elapsed();
                    if elapsed <= STARTUP_DEADLINE {
                        return Some(dex);
                    }
                    dex.startup_failed(
                        &format!(
                            "Dex answered only after the {STARTUP_DEADLINE:?} startup budget \
                             (at {elapsed:?})"
                        ),
                        port,
                        spawned,
                        "(none: the last poll succeeded, too late)",
                    );
                }
                Ok(r) => format!("non-success status {}", r.status()),
                Err(e) => format!("{e:?}"),
            };
            if let Ok(Some(_)) = dex.child.try_wait() {
                if !last {
                    // Dex is gone, so its pipes are closed: let the reader
                    // take in the bind error before it is looked for.
                    dex.stderr.settle(READER_GRACE);
                    if dex.stderr.tail().contains(ADDR_IN_USE) {
                        // Dropped without its output shown: the retry is
                        // the report.
                        dex.output_shown = true;
                        return None;
                    }
                }
                dex.startup_failed("Dex exited before it answered", port, spawned, &last_error);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Panics with everything known about a Dex that did not come up: its
    /// process state, the time since spawn, the last poll's error, whether
    /// its port accepts a TCP connection, and the end of its output.
    fn startup_failed(&mut self, why: &str, port: u16, spawned: Instant, last_error: &str) -> ! {
        let elapsed = spawned.elapsed();
        let (child_state, exited) = match self.child.try_wait() {
            Ok(Some(status)) => (format!("exited with {status}"), true),
            Ok(None) => ("still running".to_string(), false),
            Err(e) => (format!("try_wait failed: {e:?}"), false),
        };
        let tcp = match std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_secs(1),
        ) {
            Ok(_) => "accepted".to_string(),
            Err(e) => format!("refused/failed: {e:?}"),
        };
        if exited {
            // Dex's pipes are closed: let the readers catch up with what it
            // wrote last.
            self.stdout.settle(READER_GRACE);
            self.stderr.settle(READER_GRACE);
        }
        self.output_shown = true;
        panic!(
            "{why}, at {}\n\
             --- child: {child_state}\n\
             --- elapsed since spawn: {elapsed:?}\n\
             --- last poll error: {last_error}\n\
             --- TCP connect 127.0.0.1:{port} (1 s): {tcp}\n\
             --- Dex stdout (last 4000 bytes):\n{}\n\
             --- Dex stderr (last 4000 bytes):\n{}\n\
             --- end",
            self.issuer,
            self.stdout.tail(),
            self.stderr.tail(),
        );
    }

    /// The end of Dex's output, under a header that starts with `what`, for a
    /// test that failed while this Dex was up. The caller shows it (or
    /// decides not to): from here on `Drop` does not show it again.
    pub fn take_output_report(&mut self, what: &str) -> String {
        self.output_shown = true;
        let stdout = self.stdout.tail();
        let stdout = if stdout.is_empty() {
            String::new()
        } else {
            format!("--- Dex stdout (last 4000 bytes):\n{stdout}\n")
        };
        format!(
            "--- {what}; Dex at {} said:\n\
             {stdout}\
             --- Dex stderr (last 4000 bytes):\n{}\n\
             --- end",
            self.issuer,
            self.stderr.tail(),
        )
    }

    /// Dex output is shown for at most one failing test across every Dex sharing this flag.
    pub fn report_once_via(&mut self, flag: &'static AtomicBool) {
        self.report_once = Some(flag);
    }

    /// Whether this Dex may show its output: always, unless it shares a
    /// report-once flag that another failing test has already claimed.
    fn claim_report(&self) -> bool {
        self.report_once
            .is_none_or(|flag| !flag.swap(true, Ordering::Relaxed))
    }

    /// Plays the user's browser at Dex: follows `authorize_url` to the
    /// password form, signs in as `email`, and returns the path and query of
    /// the redirect back to the app's callback.
    pub async fn sign_in(&self, authorize_url: &str, email: &str) -> String {
        let origin = self.issuer.trim_end_matches("/dex");
        let mut url = authorize_url.to_string();
        for _ in 0..5 {
            let resp = self.http.get(&url).send().await.unwrap();
            let loc = location(&resp);
            if loc.contains("/auth/local/login") {
                let form = format!("{origin}{loc}");
                let creds = [("login", email), ("password", "password")];
                // Main run 279 failed this POST with hyper `IncompleteMessage`
                // (janiform#79), perhaps on a pooled connection Dex had closed.
                // Pooling stays on so a sighting can show itself (review of
                // PR #80): a send error is retried once on a fresh connection
                // and reported in one line, which is grepped from CI logs. A
                // recovery shows only that a later fresh attempt worked, not
                // the cause. This retry is fixture-only and no evidence for a
                // production POST-retry policy: a failed POST does not show
                // that the first request was not processed.
                let resp = match self.http.post(&form).form(&creds).send().await {
                    Ok(resp) => resp,
                    Err(e) if e.is_request() => {
                        match dex_client(false).post(&form).form(&creds).send().await {
                            Ok(resp) => {
                                eprintln!(
                                    "janiform#79 sighting: pooled POST failed ({e:?}); \
                                     recovered on a fresh connection (not proof of the cause)"
                                );
                                resp
                            }
                            Err(e2) => {
                                eprintln!(
                                    "janiform#79 sighting: pooled POST failed ({e:?}); \
                                     fresh connection failed too ({e2:?})"
                                );
                                panic!(
                                    "sign-in POST failed on a pooled connection ({e:?}) \
                                     and again on a fresh one ({e2:?})"
                                );
                            }
                        }
                    }
                    Err(e) => panic!("sign-in POST failed: {e:?}"),
                };
                let back = location(&resp);
                return back
                    .strip_prefix(self.redirect_origin.as_str())
                    .unwrap_or_else(|| panic!("Dex did not redirect to the app: {back}"))
                    .to_string();
            }
            url = if loc.starts_with('/') {
                format!("{origin}{loc}")
            } else {
                loc
            };
        }
        panic!("Dex never showed the password form");
    }
}

/// One of Dex's output pipes, read on a background thread into a buffer.
struct Drained {
    buf: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
}

impl Drained {
    /// Waits up to `limit` for the reader to reach the end of a pipe whose
    /// writer has gone, and joins it if it has. Bounded, so that a pipe some
    /// other process still holds open can never hang a test.
    fn settle(&mut self, limit: Duration) {
        let start = Instant::now();
        while self.reader.as_ref().is_some_and(|r| !r.is_finished()) && start.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(5));
        }
        if self.reader.as_ref().is_some_and(|r| r.is_finished()) {
            let _ = self.reader.take().unwrap().join();
        }
    }

    /// The last ~4000 bytes read so far, as lossy UTF-8.
    fn tail(&self) -> String {
        let bytes = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let start = bytes.len().saturating_sub(4000);
        String::from_utf8_lossy(&bytes[start..]).into_owned()
    }
}

/// Reads `pipe` to its end on a background thread, so that Dex never blocks
/// on a full pipe and its output can be shown if a test fails.
fn drain(mut pipe: impl Read + Send + 'static) -> Drained {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&buf);
    let reader = std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut kept = sink.lock().unwrap_or_else(|e| e.into_inner());
                    kept.extend_from_slice(&chunk[..n]);
                    // Trimmed only once twice the cap is held, so the copy
                    // is paid once per OUTPUT_KEEP bytes read.
                    if kept.len() > 2 * OUTPUT_KEEP {
                        let excess = kept.len() - OUTPUT_KEEP;
                        kept.drain(..excess);
                    }
                }
            }
        }
    });
    Drained {
        buf,
        reader: Some(reader),
    }
}

fn location(resp: &reqwest::Response) -> String {
    resp.headers()
        .get("location")
        .unwrap_or_else(|| panic!("expected a redirect from Dex, got {}", resp.status()))
        .to_str()
        .unwrap()
        .to_string()
}

impl Drop for Dex {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
        if std::thread::panicking() && !self.output_shown && self.claim_report() {
            // Dex is gone, so its pipes are closed: give the readers a
            // bounded moment to take in what it wrote last.
            self.stdout.settle(READER_GRACE);
            self.stderr.settle(READER_GRACE);
            eprintln!("{}", self.take_output_report("the test panicked"));
        }
    }
}
