//! An external authorization server's signing keys, as its bearer tokens
//! are verified with them (ADR-0027 D119): the keys openidconnect reads,
//! as it reads them, and the ML-DSA keys it has no type for.
//!
//! openidconnect makes every request and every check of the answer: the
//! issuer, the status, the content type, and the JSON of the set. Janiform
//! reads the ML-DSA keys from the body openidconnect was given, so there is
//! no second request, and a set openidconnect refuses is refused here.
//!
//! ID tokens are never verified with these keys: [`Keys`] holds
//! openidconnect's set alone.
//!
//! [`Keys`]: crate::jwks::Keys

use std::collections::HashSet;
use std::marker::PhantomData;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use openidconnect::core::{CoreJsonWebKey, CoreJsonWebKeySet, CoreJsonWebKeyUse};
use openidconnect::{
    AsyncHttpClient, HttpClientError, HttpRequest, HttpResponse, IssuerUrl, JsonWebKeySetUrl,
    JsonWebKeyUse as _,
};
use serde::de::value::MapAccessDeserializer;
use serde::de::{Error as _, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::jwks::{FetchError, FetchedKeys};
use crate::keys::{PublicMaterial, SigningAlgorithm};
use crate::oidc::{discover, OidcError};
use crate::BoxFut;

/// The published keys of an external authorization server.
pub(crate) struct RemoteKeys {
    core: CoreJsonWebKeySet,
    ml_dsa: Vec<MlDsaKey>,
}

impl RemoteKeys {
    /// Discovers `issuer`: its `jwks_uri`, and the keys published there.
    pub(crate) async fn discover(
        issuer: IssuerUrl,
        http: &reqwest::Client,
    ) -> Result<(JsonWebKeySetUrl, Self), OidcError> {
        let http = KeepingBody::new(http);
        let metadata = discover(issuer, &http).await?;
        // The key set is the last thing discovery reads.
        let keys = Self::read(metadata.jwks().clone(), &http.into_body());
        Ok((metadata.jwks_uri().clone(), keys))
    }

    /// The set openidconnect read as `core` from `body`.
    fn read(core: CoreJsonWebKeySet, body: &[u8]) -> Self {
        Self {
            core,
            ml_dsa: ml_dsa_keys(body),
        }
    }

    /// The keys of the key set `body`, as a fetch that is given it reads them.
    #[cfg(test)]
    pub(crate) fn of_body(body: &str) -> Self {
        Self::read(serde_json::from_str(body).unwrap(), body.as_bytes())
    }

    /// The keys openidconnect reads.
    pub(crate) fn core(&self) -> &[CoreJsonWebKey] {
        self.core.keys()
    }

    pub(crate) fn ml_dsa(&self) -> &[MlDsaKey] {
        &self.ml_dsa
    }
}

impl FetchedKeys for RemoteKeys {
    fn fetch<'a>(
        uri: &'a JsonWebKeySetUrl,
        http: &'a reqwest::Client,
    ) -> BoxFut<'a, Result<Self, FetchError>> {
        Box::pin(async move {
            let http = KeepingBody::new(http);
            let core = CoreJsonWebKeySet::fetch_async(uri, &http).await?;
            Ok(Self::read(core, &http.into_body()))
        })
    }

    fn count(&self) -> usize {
        self.core.count() + self.ml_dsa.len()
    }

    fn holds(&self, kid: &str) -> bool {
        self.core.holds(kid) || self.ml_dsa.iter().any(|key| key.kid() == Some(kid))
    }
}

/// A provider's HTTP client that keeps the body of the last response it
/// passed on.
struct KeepingBody<'h> {
    http: &'h reqwest::Client,
    last: Mutex<Vec<u8>>,
}

impl<'h> KeepingBody<'h> {
    fn new(http: &'h reqwest::Client) -> Self {
        Self {
            http,
            last: Mutex::default(),
        }
    }

    fn into_body(self) -> Vec<u8> {
        self.last
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<'c> AsyncHttpClient<'c> for KeepingBody<'_> {
    type Error = HttpClientError<reqwest::Error>;
    type Future = BoxFut<'c, Result<HttpResponse, Self::Error>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let response = self.http.call(request).await?;
            self.last
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone_from(response.body());
            Ok(response)
        })
    }
}

/// An ML-DSA public key as another issuer publishes it (RFC 9964), under
/// whatever `kid` that issuer gave it.
#[derive(Deserialize)]
#[serde(try_from = "Akp")]
pub(crate) struct MlDsaKey {
    kid: Option<String>,
    key_use: Option<CoreJsonWebKeyUse>,
    key_ops: Option<HashSet<String>>,
    material: PublicMaterial,
}

impl MlDsaKey {
    pub(crate) fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Whether the key may verify a signature made with `algorithm`: only
    /// its own, and only when its `use`, if it has one, is signatures and its
    /// `key_ops`, if it has them, hold `verify`.
    pub(crate) fn fits(&self, algorithm: SigningAlgorithm) -> bool {
        self.key_use.as_ref().is_none_or(|u| u.allows_signature())
            && self.key_ops.as_ref().is_none_or(|o| o.contains("verify"))
            && self.material.algorithm() == algorithm
    }

    pub(crate) fn verifies(&self, input: &[u8], signature: &[u8]) -> bool {
        self.material.verifies(input, signature)
    }
}

/// The members of an `AKP` JWK that are read. Its others are ignored.
#[derive(Deserialize)]
struct Akp {
    kty: String,
    alg: String,
    #[serde(rename = "pub")]
    public: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    key_use: Option<CoreJsonWebKeyUse>,
    #[serde(default, deserialize_with = "operations")]
    key_ops: Option<HashSet<String>>,
}

/// `key_ops` where it is given: a list of strings, none given twice (RFC
/// 7517, section 4.3). `null` is refused, not read as absent.
fn operations<'de, D: Deserializer<'de>>(d: D) -> Result<Option<HashSet<String>>, D::Error> {
    let given = Vec::<String>::deserialize(d)?;
    let count = given.len();
    let operations: HashSet<_> = given.into_iter().collect();
    if operations.len() < count {
        return Err(D::Error::custom("an operation given twice"));
    }
    Ok(Some(operations))
}

impl TryFrom<Akp> for MlDsaKey {
    type Error = &'static str;

    fn try_from(jwk: Akp) -> Result<Self, Self::Error> {
        if jwk.kty != "AKP" {
            return Err("not an AKP key");
        }
        let algorithm = SigningAlgorithm::ml_dsa(&jwk.alg).ok_or("an alg janiform doesn't know")?;
        let public = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&jwk.public)
            .map_err(|_| "pub is not unpadded base64url")?;
        Ok(Self {
            kid: jwk.kid,
            key_use: jwk.key_use,
            key_ops: jwk.key_ops,
            material: PublicMaterial::ml_dsa(algorithm, public)
                .ok_or("pub is not as long as the algorithm's keys")?,
        })
    }
}

/// The ML-DSA keys of the key set `body`, which openidconnect has read. A
/// key that is not a well-formed one of an algorithm janiform knows is left
/// out, as openidconnect leaves out a key it can't read.
fn ml_dsa_keys(body: &[u8]) -> Vec<MlDsaKey> {
    #[derive(Deserialize)]
    struct Set {
        keys: Vec<Entry>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        MlDsa(#[serde(deserialize_with = "object")] Box<MlDsaKey>),
        Other(IgnoredAny),
    }
    // Read as openidconnect reads it, which ignores what follows the object.
    let set = Set::deserialize(&mut serde_json::Deserializer::from_slice(body));
    set.map_or_else(
        |_| Vec::new(),
        |set| {
            set.keys
                .into_iter()
                .filter_map(|entry| match entry {
                    Entry::MlDsa(key) => Some(*key),
                    Entry::Other(_) => None,
                })
                .collect()
        },
    )
}

/// A `T` given as a JSON object. A derived `Deserialize` would also read a
/// list into `T`, field by field in order. `T` reads the object's members
/// itself, so it still sees one given twice.
fn object<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Visit<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Visit<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Visit(PhantomData))
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::ml_dsa_keys;
    use crate::keys::{KeyState, SigningAlgorithm, SigningKey};

    /// What a JSON value can't say in `tests/remote_ml_dsa.rs`: a key that
    /// gives a member twice is left out, as openidconnect leaves out one of
    /// its own, and what follows the set is ignored, as it ignores it.
    #[test]
    fn ml_dsa_keys_are_read_from_the_text_openidconnect_reads() {
        let key = SigningKey::with_algorithm(
            SigningAlgorithm::MlDsa65,
            [1; 32],
            SystemTime::UNIX_EPOCH,
            KeyState::Next,
        );
        let jwk = key.public_jwk().to_string();
        let members = jwk.strip_prefix('{').unwrap();
        let kids = |body: String| -> Vec<Option<String>> {
            let keys = ml_dsa_keys(body.as_bytes());
            keys.iter().map(|k| k.kid().map(str::to_string)).collect()
        };
        let one = vec![Some(key.kid().to_string())];
        assert_eq!(kids(format!(r#"{{"keys":[{jwk}]}}"#)), one);
        assert_eq!(kids(format!(r#"{{"keys":[{jwk}]}} trailing"#)), one);
        let once = format!(r#"{{"keys":[{{"key_ops":["verify"],{members}]}}"#);
        assert_eq!(kids(once), one);
        for twice in [
            r#""alg":"ML-DSA-65""#,
            r#""alg":"ML-DSA-87""#,
            r#""kid":"x""#,
            r#""key_ops":["verify"],"key_ops":["verify"]"#,
            r#""key_ops":["sign"],"key_ops":["verify"]"#,
            r#""pub":"""#,
            r#""\u0070ub":"""#,
        ] {
            let body = format!(r#"{{"keys":[{{{twice},{members},{jwk}]}}"#);
            assert_eq!(kids(body), one, "{twice}");
        }
        assert_eq!(kids(r#"{"keys":[]}"#.into()), []);
    }
}
