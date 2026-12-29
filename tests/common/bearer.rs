//! A resource server in bearer mode (ADR-0010), wired to the controlled
//! provider in `fake_idp.rs`, and the access tokens the bearer tests send.
//!
//! The tests mint their own tokens, so nothing here needs the real time:
//! the clock is pinned at [`t0`], far from it, and token times are set
//! relative to it.

#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::{header, Request, Response, StatusCode};
use janiform::{
    require_principal, AuditMode, Config, IssuerId, Janiform, ManualClock, MemorySessionStore,
    Principal, ProtectedResource, ProviderConfig, SubjectId, VerifiedPrincipal,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::fake_idp::{By, FakeIdp, CLIENT_ID, REDIRECT_URL};

/// This resource's canonical URI, the audience its tokens must name.
pub const RESOURCE: &str = "https://mcp.test/mcp";
/// Its metadata URL, written out: the well-known path between the host and
/// the resource's path (RFC 9728, section 3.1).
pub const METADATA_URL: &str = "https://mcp.test/.well-known/oauth-protected-resource/mcp";
/// The scope [`rs_scoped`] requires.
pub const SCOPE: &str = "mcp:tools";
/// A human user's subject.
pub const USER: &str = "user-7f3a";
/// The client id of a client acting for no user (client credentials).
pub const SERVICE: &str = "service-client-9c1e";
/// How long a minted token lives.
pub const LIFETIME: u64 = 600;

/// The pinned start time, far from the real time, so a test that
/// accidentally reads `SystemTime::now()` cannot pass by luck.
pub fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(T0)
}

/// [`t0`] in seconds since the epoch.
pub const T0: u64 = 2_000_000_000;

/// A resource server: a handler that records the principal it sees, a
/// nested service, guarded by `require_principal()`, that records whether
/// an `Authorization` header reached it, and an unguarded route, `/open`,
/// that records the same for every request, refused tokens included.
/// `/observe`, also unguarded, records both the principal a request
/// arrived with, if any, and whether it carried `Authorization`.
pub struct Rs {
    pub idp: FakeIdp,
    pub router: Router,
    pub clock: Arc<ManualClock>,
    pub sessions: Arc<MemorySessionStore>,
    /// The principals `/whoami` saw, in call order.
    pub seen: Arc<Mutex<Vec<Principal>>>,
    /// For each request `/mcp` served, whether it carried `Authorization`.
    pub mcp_saw_authorization: Arc<Mutex<Vec<bool>>>,
    /// For each request `/open` served, whether it carried `Authorization`.
    pub open_saw_authorization: Arc<Mutex<Vec<bool>>>,
    /// For each request `/observe` served: its principal, and whether it
    /// carried `Authorization`.
    pub observed: Arc<Mutex<Vec<Observed>>>,
    /// For each request `/observe` served: its caller's scopes, if it had
    /// a caller.
    pub observed_scopes: Arc<Mutex<Vec<ObservedScopes>>>,
    /// For each request `/observe` served: its caller, if it had one.
    pub callers: Arc<Mutex<Vec<Option<VerifiedPrincipal>>>>,
}

/// What `/observe` saw of one request.
pub type Observed = (Option<Principal>, bool);

/// The scopes of the caller `/observe` saw, if it saw one.
pub type ObservedScopes = Option<Option<BTreeSet<String>>>;

/// A service that records, for each request, whether it carried an
/// `Authorization` header, and answers 200.
pub fn recorder(
    saw: Arc<Mutex<Vec<bool>>>,
) -> impl tower::Service<
    Request<Body>,
    Response = Response<Body>,
    Error = Infallible,
    Future = impl Send + 'static,
> + Clone
       + Send
       + 'static {
    tower::service_fn(move |req: Request<Body>| {
        let saw = saw.clone();
        async move {
            saw.lock()
                .unwrap()
                .push(req.headers().contains_key(header::AUTHORIZATION));
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }
    })
}

async fn whoami(
    State(seen): State<Arc<Mutex<Vec<Principal>>>>,
    who: VerifiedPrincipal,
) -> StatusCode {
    seen.lock().unwrap().push(who.into_principal());
    StatusCode::OK
}

pub async fn rs() -> Rs {
    rs_with(|p| p).await
}

pub async fn rs_with(provider: impl FnOnce(ProviderConfig) -> ProviderConfig) -> Rs {
    let idp = FakeIdp::start().await;
    rs_for(idp, provider).await
}

/// The resource server for an already started provider, with no required
/// scope, mounting only its layer, not its metadata routes.
pub async fn rs_for(idp: FakeIdp, provider: impl FnOnce(ProviderConfig) -> ProviderConfig) -> Rs {
    build(idp, provider, None).await
}

/// A resource server built with `resource_server`, for [`RESOURCE`] with
/// `scope` required, if any, and its metadata routes merged at the root
/// outside the guard.
pub async fn rs_resource(scope: Option<&str>) -> Rs {
    let mut resource = ProtectedResource::new(RESOURCE);
    if let Some(scope) = scope {
        resource = resource.with_scope(scope);
    }
    build(FakeIdp::start().await, |p| p, Some(resource)).await
}

/// An external issuer whose tokens must all be certificate-bound here.
pub async fn rs_bound() -> Rs {
    let resource = ProtectedResource::new(RESOURCE).require_certificate_binding();
    build(FakeIdp::start().await, |p| p, Some(resource)).await
}

/// [`rs_resource`] requiring [`SCOPE`].
pub async fn rs_scoped() -> Rs {
    rs_resource(Some(SCOPE)).await
}

async fn build(
    idp: FakeIdp,
    provider: impl FnOnce(ProviderConfig) -> ProviderConfig,
    resource: Option<ProtectedResource>,
) -> Rs {
    let sessions = Arc::new(MemorySessionStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let jf = Janiform::new(
        Config {
            provider: provider(ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL)),
            session_ttl: Duration::from_secs(3600),
        },
        sessions.clone(),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock.clone());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mcp_saw_authorization = Arc::new(Mutex::new(Vec::new()));
    let open_saw_authorization = Arc::new(Mutex::new(Vec::new()));
    let observed: Arc<Mutex<Vec<Observed>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_scopes: Arc<Mutex<Vec<ObservedScopes>>> = Arc::new(Mutex::new(Vec::new()));
    let callers: Arc<Mutex<Vec<Option<VerifiedPrincipal>>>> = Arc::new(Mutex::new(Vec::new()));
    let log = observed.clone();
    let callers_log = callers.clone();
    let scopes_log = observed_scopes.clone();
    let observe = tower::service_fn(move |req: Request<Body>| {
        let log = log.clone();
        let scopes_log = scopes_log.clone();
        let callers_log = callers_log.clone();
        async move {
            callers_log
                .lock()
                .unwrap()
                .push(req.extensions().get::<VerifiedPrincipal>().cloned());
            scopes_log.lock().unwrap().push(
                req.extensions()
                    .get::<VerifiedPrincipal>()
                    .map(|v| v.scopes().cloned()),
            );
            log.lock().unwrap().push((
                req.extensions()
                    .get::<VerifiedPrincipal>()
                    .map(|v| v.principal().clone()),
                req.headers().contains_key(header::AUTHORIZATION),
            ));
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }
    });
    let guarded = Router::new()
        .nest_service("/mcp", recorder(mcp_saw_authorization.clone()))
        .route_layer(require_principal());
    let router = Router::new()
        .route_service("/open", recorder(open_saw_authorization.clone()))
        .route_service("/observe", observe)
        .route("/whoami", get(whoami))
        .with_state(seen.clone())
        .merge(guarded);
    let router = match resource {
        None => router.layer(
            jf.resource_server(&ProtectedResource::new(RESOURCE))
                .await
                .expect("resource server")
                .layer(),
        ),
        Some(resource) => {
            let server = jf
                .resource_server(&resource)
                .await
                .expect("resource server");
            router.merge(server.metadata()).layer(server.layer())
        }
    };
    Rs {
        idp,
        router,
        clock,
        sessions,
        seen,
        mcp_saw_authorization,
        open_saw_authorization,
        observed,
        observed_scopes,
        callers,
    }
}

/// The principal a handler should see for `subject` from the provider,
/// written out rather than taken from the code under test.
pub fn expected(issuer: &str, subject: &str) -> Principal {
    Principal {
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(issuer),
        session: None,
    }
}

impl Rs {
    /// The header of a correct access token: EdDSA, the signing key's id,
    /// `typ` `at+jwt`.
    pub fn header(&self) -> Value {
        json!({ "alg": "EdDSA", "kid": self.idp.signer_kid(), "typ": "at+jwt" })
    }

    /// The claims of a correct access token for [`USER`], issued at [`t0`].
    pub fn claims(&self) -> Value {
        json!({
            "iss": self.idp.issuer,
            "sub": USER,
            "aud": [RESOURCE],
            "exp": T0 + LIFETIME,
            "iat": T0,
            "client_id": "mcp-client",
            "jti": "jti-1",
            "scope": "mcp",
        })
    }

    /// A correct access token.
    pub fn good(&self) -> String {
        self.idp.mint(&self.header(), &self.claims(), By::Signer)
    }

    /// A correct access token, signed by the signing key, after `edit` has
    /// changed its header and claims.
    pub fn with(&self, edit: impl FnOnce(&mut Value, &mut Value)) -> String {
        let (mut h, mut c) = (self.header(), self.claims());
        edit(&mut h, &mut c);
        self.idp.mint(&h, &c, By::Signer)
    }

    /// Sends `GET path` with `headers`; the status.
    pub async fn send(&self, path: &str, headers: &[(&str, &str)]) -> StatusCode {
        let mut req = Request::get(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    /// Sends `GET path` with `headers`: the status, the `WWW-Authenticate`
    /// values, and the body.
    pub async fn get(&self, path: &str, headers: &[(&str, &str)]) -> Answer {
        let mut req = Request::get(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = self
            .router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let challenges = res
            .headers()
            .get_all(header::WWW_AUTHENTICATE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let content_type = res
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Answer {
            status,
            challenges,
            content_type,
            body,
        }
    }

    /// The caller `/observe` saw for `token`, or `None` when it was refused.
    pub async fn caller(&self, token: &str) -> Option<VerifiedPrincipal> {
        let auth = format!("Bearer {token}");
        let status = self.send("/observe", &[("authorization", &auth)]).await;
        assert_eq!(status, StatusCode::OK, "/observe answers every request");
        self.callers.lock().unwrap().pop().unwrap()
    }

    /// `/whoami` with `Authorization: Bearer token`: the principal the
    /// handler saw, or the status.
    pub async fn bearer(&self, token: &str) -> Result<Principal, StatusCode> {
        self.whoami(&[("authorization", &format!("Bearer {token}"))])
            .await
    }

    /// `/whoami` with `headers`: the principal the handler saw, or the
    /// status.
    pub async fn whoami(&self, headers: &[(&str, &str)]) -> Result<Principal, StatusCode> {
        let before = self.seen.lock().unwrap().len();
        let status = self.send("/whoami", headers).await;
        let seen = self.seen.lock().unwrap();
        match status {
            StatusCode::OK => {
                assert_eq!(seen.len(), before + 1, "a 200 without a principal");
                Ok(seen[before].clone())
            }
            other => {
                assert_eq!(seen.len(), before, "a principal without a 200");
                Err(other)
            }
        }
    }

    /// The principal for `subject` from this provider.
    pub fn expected(&self, subject: &str) -> Principal {
        expected(&self.idp.issuer, subject)
    }

    /// Asserts that `token` yields the principal for `subject`.
    #[track_caller]
    pub fn accepted(&self, got: Result<Principal, StatusCode>, subject: &str) {
        assert_eq!(got, Ok(self.expected(subject)));
    }
}

/// A response, as a client sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: StatusCode,
    /// Every `WWW-Authenticate` value, in order.
    pub challenges: Vec<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Answer {
    /// A refusal with exactly one challenge, `challenge`, and no body.
    pub fn refused(status: StatusCode, challenge: &str) -> Self {
        Self {
            status,
            challenges: vec![challenge.to_string()],
            content_type: None,
            body: Vec::new(),
        }
    }
}
