//! A throwaway Dex identity provider, run as a local process for one test.
//!
//! The binary comes from `scripts/fetch-dex.sh` (pinned by digest) and is
//! found through `JANIFORM_DEX_BIN`. Dex runs with in-memory storage, a
//! password database holding two users, and one confidential client, and is
//! killed when the handle drops.

#![allow(dead_code)] // each test binary uses a different part of this

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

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
    pub async fn start_for(redirect_url: &str, redirect_origin: &str) -> Dex {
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
                 logger:\n  level: warn\n\
                 enablePasswordDB: true\n\
                 staticPasswords:\n{users}\
                 staticClients:\n\
                 - id: {CLIENT_ID}\n  secret: {APP_SECRET}\n  name: janiform\n  redirectURIs: [\"{redirect_url}\"]\n"
            ),
        )
        .unwrap();
        let child = Command::new(bin)
            .arg("serve")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to start Dex");
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let dex = Dex {
            child,
            config,
            issuer,
            http,
            redirect_origin: redirect_origin.to_string(),
        };
        let discovery = format!("{}/.well-known/openid-configuration", dex.issuer);
        for _ in 0..100 {
            if let Ok(r) = dex.http.get(&discovery).send().await {
                if r.status().is_success() {
                    return dex;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("Dex did not come up at {}", dex.issuer);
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
                let resp = self
                    .http
                    .post(&form)
                    .form(&[("login", email), ("password", "password")])
                    .send()
                    .await
                    .unwrap();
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
    }
}
