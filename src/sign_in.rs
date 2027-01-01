//! An app's sign-in settings, checked together before anything is built
//! from them.

use std::fmt;
use std::time::Duration;

use openidconnect::url::Url;

use crate::config::{check_session_ttl, Config, ProviderConfig};
use crate::resource::{has_route_syntax, has_written_authority, is_loopback, ProtectedResource};

/// How long a session lasts when [`SignInSettings::session_ttl`] is not
/// set: 8 hours.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// The sign-in settings of an app, as its operator gave them.
///
/// The app fills this in from wherever it keeps its settings, and
/// [`SignInSettings::check`] says whether they fit together. Janiform reads
/// no environment variable, file or flag itself.
///
/// In every text setting, an empty string counts as not set.
///
/// ```
/// use janiform::{RoutesAt, SignInMode, SignInSettings};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let settings = SignInSettings {
///     issuer: Some("https://login.example.com".into()),
///     client_id: Some("notes".into()),
///     client_secret: Some("from your secret store".into()),
///     redirect_url: Some("https://notes.example.com/auth/callback".into()),
///     ..Default::default()
/// };
/// let sign_in = settings.check(SignInMode::Login)?.expect("sign-in is on");
/// assert_eq!(sign_in.routes_at, RoutesAt::Nested("/auth".into()));
/// # Ok(())
/// # }
/// ```
///
/// `..Default::default()` keeps an app compiling when a later janiform adds
/// a setting here. The cost is that nothing tells the app about the new
/// setting. Without it, the compiler names the field that is missing.
#[derive(Clone, Default)]
pub struct SignInSettings {
    /// The sign-in service, as [`ProviderConfig::issuer_url`]. Required
    /// unless sign-in is off.
    pub issuer: Option<String>,
    /// The client id the app is registered under. Required unless sign-in
    /// is off.
    pub client_id: Option<String>,
    /// The client secret. Without one the app is a public client, which
    /// proves nothing about itself to the sign-in service.
    ///
    /// **An empty secret is no secret.** A secret that failed to load often
    /// arrives as an empty string, and [`SignInSettings::check`] cannot tell
    /// that from a public client. If your app is registered with a secret,
    /// refuse an empty one before you fill this in.
    pub client_secret: Option<String>,
    /// The address the sign-in service sends people back to, as
    /// [`ProviderConfig::redirect_url`]. Required unless sign-in is off. Its
    /// path is `/callback`, or ends in `/callback` after the path janiform's
    /// routes are nested at, such as `/auth/callback`. It is `https`, or
    /// `http` only on this machine: janiform's cookies are `Secure`, so
    /// nobody could sign in at another `http` address.
    pub redirect_url: Option<String>,
    /// The app's own address as an access token's `aud` names it, as
    /// [`ProtectedResource::new`] takes it. Required in
    /// [`SignInMode::LoginAndTokens`], and refused in every other mode.
    pub audience: Option<String>,
    /// How long a session lasts: from one second to 2^52 seconds.
    /// [`DEFAULT_SESSION_TTL`] when not set.
    pub session_ttl: Option<Duration>,
}

/// Which ways of signing in an app has on. The app picks it from a switch
/// of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInMode {
    /// Nobody signs in.
    Off,
    /// People sign in with a browser.
    Login,
    /// People sign in with a browser, and other programs call the app with
    /// access tokens issued for its [`SignInSettings::audience`].
    LoginAndTokens,
}

impl SignInMode {
    fn uses(self, setting: SignInSetting) -> bool {
        match (self, setting) {
            (Self::Off, _) | (Self::Login, SignInSetting::Audience) => false,
            (Self::Login | Self::LoginAndTokens, _) => true,
        }
    }
}

/// One of the [`SignInSettings`]. An app matches on it to print the name it
/// gave the setting, such as its environment variable. Its `Display` is the
/// field's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInSetting {
    /// [`SignInSettings::issuer`].
    Issuer,
    /// [`SignInSettings::client_id`].
    ClientId,
    /// [`SignInSettings::client_secret`].
    ClientSecret,
    /// [`SignInSettings::redirect_url`].
    RedirectUrl,
    /// [`SignInSettings::audience`].
    Audience,
    /// [`SignInSettings::session_ttl`].
    SessionTtl,
}

impl fmt::Display for SignInSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Issuer => "issuer",
            Self::ClientId => "client_id",
            Self::ClientSecret => "client_secret",
            Self::RedirectUrl => "redirect_url",
            Self::Audience => "audience",
            Self::SessionTtl => "session_ttl",
        })
    }
}

/// Where janiform's routes go in the app's router, so that the callback
/// answers at the redirect URL. This is the path the browser asks for. If a
/// proxy in front of the app removes part of it, place the routes at what is
/// left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutesAt {
    /// At the root: `app.merge(routes)`. axum does not nest at `/`.
    Root,
    /// Under this path: `app.nest(&path, routes)`. It starts with `/`, does
    /// not end with one, and holds nothing axum reads as a pattern.
    Nested(String),
}

/// Sign-in settings that passed [`SignInSettings::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    /// What [`Janiform::new`](crate::Janiform::new) takes. The provider's
    /// timeouts, TLS policy and key ages are the defaults; change them here.
    pub config: Config,
    /// What [`Janiform::resource_server`](crate::Janiform::resource_server)
    /// takes. `Some` in [`SignInMode::LoginAndTokens`] only. It requires no
    /// scope until the app adds one.
    pub resource: Option<ProtectedResource>,
    /// Where the router from [`Janiform::routes`](crate::Janiform::routes)
    /// goes.
    pub routes_at: RoutesAt,
}

/// Why [`SignInSettings::check`] refused the settings. No variant holds a
/// setting's value, so it is safe to print.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignInSettingsError {
    /// The mode needs this setting, and it is not set.
    #[error("{setting} is not set")]
    Missing {
        /// The first missing setting, in the order of [`SignInSettings`]'s
        /// fields.
        setting: SignInSetting,
    },
    /// Sign-in is off, but settings for it are set. Running on would leave
    /// the app open while its operator believes people have to sign in.
    #[error("sign-in is off, but these settings are set: {}", names(.settings))]
    SetWhileOff {
        /// Every setting that is set, in the order of [`SignInSettings`]'s
        /// fields.
        settings: Vec<SignInSetting>,
    },
    /// Sign-in is on, and settings are set that its mode does not use.
    #[error("these settings are set, but this sign-in mode does not use them: {}", names(.settings))]
    NotUsed {
        /// Every such setting, in the order of [`SignInSettings`]'s fields.
        settings: Vec<SignInSetting>,
    },
    /// The setting's value cannot be used.
    #[error("{setting} is not valid: {reason}")]
    Invalid {
        /// The setting.
        setting: SignInSetting,
        /// Why it was refused. For text that is not a URL, the URL parser's
        /// own message.
        reason: String,
    },
    /// The audience is the client id. The ID token of a sign-in names the
    /// client id as its audience, so the two kinds of token would be
    /// addressed alike.
    #[error("audience is the same as client_id; an access token needs an audience of its own")]
    AudienceIsClientId,
}

fn names(settings: &[SignInSetting]) -> String {
    let names: Vec<String> = settings.iter().map(ToString::to_string).collect();
    names.join(", ")
}

impl SignInSettings {
    /// Checks the settings together for `mode`.
    ///
    /// `Ok(None)` means that sign-in is off and no setting for it is set.
    /// With sign-in on, the answer is always `Ok(Some(_))` or an error.
    ///
    /// **Janiform sees only the settings in this struct.** If your app has a
    /// sign-in setting of its own, such as a list of who may sign in, refuse
    /// it yourself when sign-in is off. Otherwise someone who set only that
    /// one gets an app that is open to everybody, and no error.
    ///
    /// Passing does not mean that the sign-in service answers, or that the
    /// issuer and the audience are URLs janiform accepts.
    /// [`Janiform::routes`](crate::Janiform::routes) and
    /// [`Janiform::resource_server`](crate::Janiform::resource_server) check
    /// those.
    ///
    /// # Errors
    ///
    /// The first of these that applies:
    ///
    /// - [`SignInSettingsError::SetWhileOff`] for any setting that is set
    ///   in [`SignInMode::Off`];
    /// - [`SignInSettingsError::NotUsed`] for an audience in
    ///   [`SignInMode::Login`];
    /// - [`SignInSettingsError::Missing`] for no issuer, client id or
    ///   redirect URL, or in [`SignInMode::LoginAndTokens`] no audience;
    /// - [`SignInSettingsError::Invalid`] for a redirect URL that is not a
    ///   URL; that has a space or a line break anywhere, a scheme other than
    ///   `http` and `https`, no `://` before its host, or a fragment; that is
    ///   `http` with a host other than `localhost`, `127.0.0.0/8` or `[::1]`;
    ///   or whose path does not say where the routes go: it does not end in
    ///   `/callback`, has an empty segment (`//callback`), is written another
    ///   way than a URL parser reads it (`/a/../callback`), or has a segment
    ///   axum reads as a pattern (`/:tenant/callback`);
    /// - [`SignInSettingsError::Invalid`] for a session lifetime that
    ///   [`Janiform::new`](crate::Janiform::new) refuses: below one second,
    ///   or above 2^52 seconds;
    /// - [`SignInSettingsError::AudienceIsClientId`].
    pub fn check(self, mode: SignInMode) -> Result<Option<SignIn>, SignInSettingsError> {
        let Self {
            issuer,
            client_id,
            client_secret,
            redirect_url,
            audience,
            session_ttl,
        } = self;
        let [issuer, client_id, client_secret, redirect_url, audience] =
            [issuer, client_id, client_secret, redirect_url, audience]
                .map(|text| text.filter(|text| !text.is_empty()));

        let unused: Vec<SignInSetting> = [
            (SignInSetting::Issuer, issuer.is_some()),
            (SignInSetting::ClientId, client_id.is_some()),
            (SignInSetting::ClientSecret, client_secret.is_some()),
            (SignInSetting::RedirectUrl, redirect_url.is_some()),
            (SignInSetting::Audience, audience.is_some()),
            (SignInSetting::SessionTtl, session_ttl.is_some()),
        ]
        .into_iter()
        .filter(|&(setting, set)| set && !mode.uses(setting))
        .map(|(setting, _)| setting)
        .collect();
        if mode == SignInMode::Off {
            return if unused.is_empty() {
                Ok(None)
            } else {
                Err(SignInSettingsError::SetWhileOff { settings: unused })
            };
        }
        if !unused.is_empty() {
            return Err(SignInSettingsError::NotUsed { settings: unused });
        }

        let missing = |setting| SignInSettingsError::Missing { setting };
        let issuer = issuer.ok_or(missing(SignInSetting::Issuer))?;
        let client_id = client_id.ok_or(missing(SignInSetting::ClientId))?;
        let redirect_url = redirect_url.ok_or(missing(SignInSetting::RedirectUrl))?;
        if mode == SignInMode::LoginAndTokens && audience.is_none() {
            return Err(missing(SignInSetting::Audience));
        }

        let routes_at =
            routes_at(&redirect_url).map_err(|reason| SignInSettingsError::Invalid {
                setting: SignInSetting::RedirectUrl,
                reason,
            })?;
        let session_ttl = session_ttl.unwrap_or(DEFAULT_SESSION_TTL);
        check_session_ttl(session_ttl).map_err(|e| SignInSettingsError::Invalid {
            setting: SignInSetting::SessionTtl,
            // The error names the setting itself.
            reason: e.to_string().replacen("session_ttl", "it", 1),
        })?;
        if audience.as_ref() == Some(&client_id) {
            return Err(SignInSettingsError::AudienceIsClientId);
        }

        let mut provider = ProviderConfig::new(issuer, client_id, redirect_url);
        provider.secret = client_secret;
        Ok(Some(SignIn {
            config: Config {
                provider,
                session_ttl,
            },
            resource: audience.map(ProtectedResource::new),
            routes_at,
        }))
    }
}

impl fmt::Debug for SignInSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An empty secret is none, and has to look like none.
        let secret = self.client_secret.as_ref().filter(|s| !s.is_empty());
        f.debug_struct("SignInSettings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &secret.map(|_| "<redacted>"))
            .field("redirect_url", &self.redirect_url)
            .field("audience", &self.audience)
            .field("session_ttl", &self.session_ttl)
            .finish()
    }
}

/// Where the routes go for the callback to answer at `redirect_url`, or why
/// that cannot be told.
fn routes_at(redirect_url: &str) -> Result<RoutesAt, String> {
    // The parser drops these, but the sign-in service is sent the text as
    // written, and compares it with the one it has registered.
    if redirect_url.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err("it has a space, a line break or another control character in it".into());
    }
    let url = Url::parse(redirect_url).map_err(|e| e.to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("it must begin with https:// or http://".into());
    }
    if !has_written_authority(redirect_url) {
        return Err("it must have '://' and then its host".into());
    }
    // Janiform's cookies are `Secure`, so a browser does not send the login
    // cookie back to a plain `http` address, loopback aside.
    if url.scheme() == "http" && !url.host().is_some_and(|h| is_loopback(&h)) {
        return Err("it must use https, or http only with a loopback host \
             (localhost, 127.0.0.0/8 or [::1])"
            .into());
    }
    if url.fragment().is_some() {
        return Err("it has a fragment ('#'), which a redirect URL must not have".into());
    }
    let path = url.path();
    let Some(prefix) = path.strip_suffix("/callback") else {
        return Err("its path must be /callback, or end in it, such as /auth/callback".into());
    };
    // The parser resolves `..` and reads `\` as `/`, so a path that it and
    // the sign-in service read differently is refused rather than guessed at.
    if written_path(redirect_url) != Some(path) {
        return Err(
            "its path must be written as a browser requests it: no '.' or '..' segment, \
             no '\\', and special characters percent-encoded"
                .into(),
        );
    }
    if prefix.is_empty() {
        return Ok(RoutesAt::Root);
    }
    if prefix.split('/').skip(1).any(str::is_empty) {
        return Err("its path has an empty segment ('//')".into());
    }
    if has_route_syntax(prefix) {
        return Err("its path has a segment that begins with ':' or '*'".into());
    }
    Ok(RoutesAt::Nested(prefix.to_owned()))
}

/// The path in `url` as it is written, before a parser changes it. `None`
/// without `://` or without a path.
fn written_path(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let path = &rest[rest.find(['/', '\\', '?', '#'])?..];
    path.split(['?', '#']).next()
}
