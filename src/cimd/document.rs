//! What a metadata document must hold (invariant 34; D65, D66; the
//! draft, sections 4, 4.1, 5 and 6). The fetch has already checked the
//! status and the content type; this reads the body.

use openidconnect::url::Url;
use serde_json::{Map, Value};

/// A document janiform accepted: the facts the flow uses, and nothing
/// else from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Document {
    /// Equal to the requested `client_id`, as a string.
    pub(crate) client_id: String,
    /// The client's own name for itself, untrusted (D67).
    pub(crate) client_name: String,
    /// The redirect URIs, each valid under D65.
    pub(crate) redirect_uris: Vec<String>,
    /// `grant_types` lists `refresh_token` beside `authorization_code`
    /// (D74): the client's codes may answer a refresh token. An absent
    /// list is RFC 7591's default, `authorization_code` alone.
    pub(crate) refresh_token: bool,
}

/// Why a document is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocRefusal {
    /// Not JSON.
    NotJson,
    /// JSON, but not an object.
    NotObject,
    /// A member given twice (as in ADR-0010).
    DuplicateMember,
    /// `client_id` missing, not a string, or not the requested id.
    ClientId,
    /// `redirect_uris` missing, empty, too many, or one not valid (D65).
    RedirectUris,
    /// `client_name` missing, not a string, or blank once the characters
    /// a consent page removes are removed and white space trimmed: empty,
    /// or only marks and U+2800 (D67).
    ClientName,
    /// `client_secret` or `client_secret_expires_at` present.
    ClientSecret,
    /// A key in `jwks` with a private member.
    PrivateKey,
    /// Both `jwks` and `jwks_uri`.
    JwksAndJwksUri,
    /// A shared-secret authentication method declared.
    SharedSecretMethod,
    /// The declared methods do not include `none`.
    AuthMethod,
    /// No grant type left after filtering to `authorization_code`.
    GrantTypes,
    /// No response type left after filtering to `code`.
    ResponseTypes,
}

impl DocRefusal {
    /// The refusal's stable tag, for `tracing`.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::NotJson => "document_not_json",
            Self::NotObject => "document_not_object",
            Self::DuplicateMember => "document_duplicate_member",
            Self::ClientId => "document_client_id",
            Self::RedirectUris => "document_redirect_uris",
            Self::ClientName => "document_client_name",
            Self::ClientSecret => "document_client_secret",
            Self::PrivateKey => "document_private_key",
            Self::JwksAndJwksUri => "document_jwks_and_jwks_uri",
            Self::SharedSecretMethod => "document_shared_secret_method",
            Self::AuthMethod => "document_auth_method",
            Self::GrantTypes => "document_grant_types",
            Self::ResponseTypes => "document_response_types",
        }
    }
}

/// The authentication methods a document must not declare (the draft,
/// section 4.1): each needs a shared secret.
const SHARED_SECRET_METHODS: [&str; 3] = [
    "client_secret_basic",
    "client_secret_post",
    "client_secret_jwt",
];

/// The private members of a JSON Web Key (RFC 7518, section 6): EC and
/// OKP `d`; RSA `d`, `p`, `q`, `dp`, `dq`, `qi` and `oth`; symmetric `k`.
const PRIVATE_KEY_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// The document `body` fetched for `id`, if janiform accepts it. The
/// checks run in the order of [`DocRefusal`], and the first that fails
/// refuses it.
pub(crate) fn validate(id: &str, body: &[u8]) -> Result<Document, DocRefusal> {
    let value: Value = serde_json::from_slice(body).map_err(|_| DocRefusal::NotJson)?;
    let Value::Object(m) = value else {
        return Err(DocRefusal::NotObject);
    };
    // The body is a JSON object, so the only way this read fails is a
    // member given twice, which `serde_json` would otherwise resolve by
    // keeping the last.
    if crate::bearer::object::<Map<String, Value>>(body).is_none() {
        return Err(DocRefusal::DuplicateMember);
    }
    // Section 4: equal to the URL, compared as strings, never normalized.
    if m.get("client_id").and_then(Value::as_str) != Some(id) {
        return Err(DocRefusal::ClientId);
    }
    let redirect_uris = redirect_uris(m.get("redirect_uris")).ok_or(DocRefusal::RedirectUris)?;
    // Required (MCP), and blank once cleaned and trimmed for the consent
    // page counts as missing: the page would show an empty claim (D67).
    let client_name = match m.get("client_name").and_then(Value::as_str) {
        Some(name) if !super::blank(&super::shown_name(name)) => name.to_string(),
        _ => return Err(DocRefusal::ClientName),
    };
    // Section 4.1.
    if m.contains_key("client_secret") || m.contains_key("client_secret_expires_at") {
        return Err(DocRefusal::ClientSecret);
    }
    if private_key(m.get("jwks")) {
        return Err(DocRefusal::PrivateKey);
    }
    if m.contains_key("jwks") && m.contains_key("jwks_uri") {
        return Err(DocRefusal::JwksAndJwksUri);
    }
    // Section 4.1, in either property, whichever section 5 prefers.
    let plural = m.get("token_endpoint_auth_methods_supported");
    let singular = m.get("token_endpoint_auth_method");
    let named = |v: Option<&Value>| -> Vec<String> {
        match v {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        }
    };
    if named(plural)
        .iter()
        .chain(&named(singular))
        .any(|method| SHARED_SECRET_METHODS.contains(&method.as_str()))
    {
        return Err(DocRefusal::SharedSecretMethod);
    }
    // Section 5: the plural property preferred; with neither, `none`, never
    // RFC 7591's `client_secret_basic`. Only `none` is supported for a
    // CIMD client (D66).
    let declares_none = match (plural, singular) {
        (Some(Value::Array(a)), _) => a.iter().any(|v| v.as_str() == Some("none")),
        (Some(_), _) => false,
        (None, Some(v)) => v.as_str() == Some("none"),
        (None, None) => true,
    };
    if !declares_none {
        return Err(DocRefusal::AuthMethod);
    }
    // Section 6: filtered against what janiform supports, each defaulting
    // as RFC 7591, section 2, says when absent.
    if !lists(m.get("grant_types"), "authorization_code") {
        return Err(DocRefusal::GrantTypes);
    }
    if !lists(m.get("response_types"), "code") {
        return Err(DocRefusal::ResponseTypes);
    }
    // D74: kept by the filter beside `authorization_code`, never a
    // default.
    let refresh_token = matches!(
        m.get("grant_types"),
        Some(Value::Array(a)) if a.iter().any(|g| g.as_str() == Some("refresh_token"))
    );
    Ok(Document {
        client_id: id.to_string(),
        client_name,
        redirect_uris,
        refresh_token,
    })
}

/// Whether the list `v` holds `wanted`; an absent list is RFC 7591's
/// default, which is `wanted` for both lists read here.
fn lists(v: Option<&Value>, wanted: &str) -> bool {
    match v {
        None => true,
        Some(Value::Array(a)) => a.iter().any(|g| g.as_str() == Some(wanted)),
        Some(_) => false,
    }
}

/// Whether a key in the key set `jwks` carries a private member.
fn private_key(jwks: Option<&Value>) -> bool {
    jwks.and_then(|j| j.get("keys"))
        .and_then(Value::as_array)
        .is_some_and(|keys| {
            keys.iter().filter_map(Value::as_object).any(|key| {
                PRIVATE_KEY_MEMBERS
                    .iter()
                    .any(|member| key.contains_key(*member))
            })
        })
}

/// The redirect URIs (D65): a list of 1 to [`super::MAX_REDIRECT_URIS`]
/// strings, each valid.
fn redirect_uris(v: Option<&Value>) -> Option<Vec<String>> {
    let list = v?.as_array()?;
    if list.is_empty() || list.len() > super::MAX_REDIRECT_URIS {
        return None;
    }
    list.iter()
        .map(|u| {
            u.as_str()
                .filter(|u| redirect_uri_ok(u))
                .map(str::to_string)
        })
        .collect()
}

/// One redirect URI (D65): at most [`super::MAX_REDIRECT_URI_BYTES`],
/// written as it parses, with no fragment or userinfo, and `https`, or
/// `http` on a loopback host (the MCP specification: "localhost or
/// HTTPS"). Custom schemes are refused.
fn redirect_uri_ok(uri: &str) -> bool {
    if uri.len() > super::MAX_REDIRECT_URI_BYTES {
        return false;
    }
    let Ok(u) = Url::parse(uri) else {
        return false;
    };
    if u.as_str() != uri
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return false;
    }
    match u.scheme() {
        "https" => u.host_str().is_some_and(|h| !h.is_empty()),
        "http" => matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    }
}

/// Invariant 34 (tier 1): one field off a valid document is refused with
/// that field's refusal, for random valid bases; the named cases pin the
/// rules a property draws too rarely to show. Each rule names the
/// draft's section or the decision it encodes.
///
/// Mutant to record once validation is built: the duplicate-member check
/// removed, so `{"client_id":"evil","client_id":"good"}` is read by
/// whichever member the parser keeps (`duplicate_client_id_member`).
#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::{json, Map, Value};

    use super::{validate, DocRefusal, Document};

    const ID: &str = "https://client.example/app";

    fn base(name: &str, uris: &[String]) -> Map<String, Value> {
        let Value::Object(m) = json!({
            "client_id": ID,
            "client_name": name,
            "redirect_uris": uris,
        }) else {
            unreachable!()
        };
        m
    }

    fn bytes(m: &Map<String, Value>) -> Vec<u8> {
        Value::Object(m.clone()).to_string().into_bytes()
    }

    /// One field off, and the refusal it must earn.
    type Off = (&'static str, fn(&mut Map<String, Value>), DocRefusal);

    const PUBLIC_JWKS: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;

    fn offs() -> Vec<Off> {
        use DocRefusal::*;
        vec![
            // Section 4: client_id MUST equal the URL.
            (
                "no client_id",
                |m| {
                    m.remove("client_id");
                },
                ClientId,
            ),
            (
                "another client_id",
                |m| {
                    m.insert("client_id".into(), json!("https://client.example/other"));
                },
                ClientId,
            ),
            (
                "client_id with a trailing slash",
                |m| {
                    m.insert("client_id".into(), json!(format!("{ID}/")));
                },
                ClientId,
            ),
            (
                "client_id in another case",
                |m| {
                    m.insert("client_id".into(), json!("https://CLIENT.example/app"));
                },
                ClientId,
            ),
            (
                "client_id not a string",
                |m| {
                    m.insert("client_id".into(), json!(7));
                },
                ClientId,
            ),
            // D65 (MCP: required), section 4.2.
            (
                "no redirect_uris",
                |m| {
                    m.remove("redirect_uris");
                },
                RedirectUris,
            ),
            (
                "empty redirect_uris",
                |m| {
                    m.insert("redirect_uris".into(), json!([]));
                },
                RedirectUris,
            ),
            (
                "redirect_uris a string",
                |m| {
                    m.insert("redirect_uris".into(), json!("https://client.example/cb"));
                },
                RedirectUris,
            ),
            (
                "an http redirect URI off loopback",
                |m| {
                    m.insert("redirect_uris".into(), json!(["http://client.example/cb"]));
                },
                RedirectUris,
            ),
            // D65 (MCP: required).
            (
                "no client_name",
                |m| {
                    m.remove("client_name");
                },
                ClientName,
            ),
            (
                "empty client_name",
                |m| {
                    m.insert("client_name".into(), json!(""));
                },
                ClientName,
            ),
            (
                "client_name not a string",
                |m| {
                    m.insert("client_name".into(), json!(["x"]));
                },
                ClientName,
            ),
            // Section 4.1.
            (
                "client_secret",
                |m| {
                    m.insert("client_secret".into(), json!("s3cret"));
                },
                ClientSecret,
            ),
            (
                "client_secret_expires_at",
                |m| {
                    m.insert("client_secret_expires_at".into(), json!(0));
                },
                ClientSecret,
            ),
            (
                "a private member in jwks",
                |m| {
                    m.insert(
                        "jwks".into(),
                        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "AA", "d": "AA"}]}),
                    );
                },
                PrivateKey,
            ),
            (
                "jwks and jwks_uri",
                |m| {
                    m.insert("jwks".into(), serde_json::from_str(PUBLIC_JWKS).unwrap());
                    m.insert("jwks_uri".into(), json!("https://client.example/jwks"));
                },
                JwksAndJwksUri,
            ),
            (
                "client_secret_basic",
                |m| {
                    m.insert(
                        "token_endpoint_auth_method".into(),
                        json!("client_secret_basic"),
                    );
                },
                SharedSecretMethod,
            ),
            (
                "client_secret_post beside none",
                |m| {
                    m.insert(
                        "token_endpoint_auth_methods_supported".into(),
                        json!(["none", "client_secret_post"]),
                    );
                },
                SharedSecretMethod,
            ),
            // Section 5; D66.
            (
                "private_key_jwt only",
                |m| {
                    m.insert(
                        "token_endpoint_auth_method".into(),
                        json!("private_key_jwt"),
                    );
                    m.insert("jwks".into(), serde_json::from_str(PUBLIC_JWKS).unwrap());
                },
                AuthMethod,
            ),
            // Section 6: filtered against what janiform supports; D65.
            (
                "client_credentials only",
                |m| {
                    m.insert("grant_types".into(), json!(["client_credentials"]));
                },
                GrantTypes,
            ),
            (
                "no grant type",
                |m| {
                    m.insert("grant_types".into(), json!([]));
                },
                GrantTypes,
            ),
            (
                "token only",
                |m| {
                    m.insert("response_types".into(), json!(["token"]));
                },
                ResponseTypes,
            ),
        ]
    }

    fn name() -> impl Strategy<Value = String> {
        // A name of spaces alone is refused (D67), so the base starts with
        // a visible character.
        "[A-Za-z0-9][A-Za-z0-9 ]{0,39}"
    }

    fn uris() -> impl Strategy<Value = Vec<String>> {
        let one = prop_oneof![
            "[a-z]{1,10}".prop_map(|p| format!("https://client.example/{p}")),
            // Never http's default port: `:80` parses away, and D65
            // rightly refuses a URI not written as it parses.
            (
                (1u16..65535).prop_filter("not http's default port", |p| *p != 80),
                "[a-z]{1,10}"
            )
                .prop_map(|(port, p)| format!("http://127.0.0.1:{port}/{p}")),
            "[a-z]{1,10}".prop_map(|p| format!("http://[::1]/{p}")),
            "[a-z]{1,10}".prop_map(|p| format!("http://localhost/{p}")),
        ];
        proptest::collection::vec(one, 1..=16)
    }

    proptest! {
        #[test]
        fn one_field_off_is_refused_with_the_right_tag(
            name in name(),
            uris in uris(),
            pick in any::<proptest::sample::Index>(),
        ) {
            let good = base(&name, &uris);
            // The control: the base itself is accepted, as written.
            prop_assert_eq!(
                validate(ID, &bytes(&good)),
                Ok(Document { client_id: ID.into(), client_name: name.clone(), redirect_uris: uris.clone(), refresh_token: false })
            );
            let offs = offs();
            let (what, off, want) = offs[pick.index(offs.len())];
            let mut bad = good.clone();
            off(&mut bad);
            prop_assert_eq!(validate(ID, &bytes(&bad)), Err(want), "{}", what);
        }
    }

    fn ok(extra: Value) -> Result<Document, DocRefusal> {
        let mut m = base("Notes", &["https://client.example/cb".into()]);
        if let Value::Object(x) = extra {
            m.extend(x);
        }
        validate(ID, &bytes(&m))
    }

    #[test]
    fn not_json_or_not_an_object() {
        assert_eq!(validate(ID, b"<html>"), Err(DocRefusal::NotJson));
        assert_eq!(validate(ID, b""), Err(DocRefusal::NotJson));
        assert_eq!(validate(ID, b"[]"), Err(DocRefusal::NotObject));
        assert_eq!(validate(ID, br#""x""#), Err(DocRefusal::NotObject));
        assert!(ok(json!({})).is_ok(), "control");
    }

    #[test]
    fn a_name_that_cleans_to_nothing_is_refused() {
        // The consent page would read "The client calls itself ." (D67).
        for name in [
            "\u{202E}",
            "\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}",
            "\u{2066}\u{0007}\u{2028}\u{2029}\u{200E}",
            // White space alone, once trimmed (D67).
            " ",
            "\u{3000}",
            "\u{200B} \u{200B}",
        ] {
            assert_eq!(
                ok(json!({ "client_name": name })),
                Err(DocRefusal::ClientName),
                "{name:?}"
            );
        }
        // Controls: one visible character is a name, kept as written.
        let d = ok(json!({ "client_name": "\u{202E}x\u{200B}" })).unwrap();
        assert_eq!(d.client_name, "\u{202E}x\u{200B}");
        // Blank though not empty: the Braille blank and marks with no base
        // (nonspacing, enclosing, spacing), alone or together.
        for name in [
            "\u{2800}",
            "\u{2800}\u{2800} \u{2800}",
            "\u{0301}",
            "\u{20DD}",
            "\u{0903}",
            " \u{2800}\u{0301} ",
        ] {
            assert_eq!(
                ok(json!({ "client_name": name })),
                Err(DocRefusal::ClientName),
                "{name:?}"
            );
        }
        // Controls: a mark on a letter, a Braille pattern with a dot, a
        // letter beside the blank, an emoji.
        for name in ["e\u{0301}", "\u{2801}", "\u{2800}x", "\u{1F680}"] {
            assert!(ok(json!({ "client_name": name })).is_ok(), "{name:?}");
        }
        let d = ok(json!({ "client_name": " Notes App " })).unwrap();
        assert_eq!(
            d.client_name, " Notes App ",
            "inner spaces kept, as written"
        );
    }

    #[test]
    fn duplicate_client_id_member() {
        // Two parsers could keep different members; janiform keeps
        // neither (as ADR-0010 for tokens).
        for body in [
            format!(
                r#"{{"client_id":"https://evil.example/app","client_id":"{ID}","client_name":"N","redirect_uris":["https://client.example/cb"]}}"#
            ),
            format!(
                r#"{{"client_id":"{ID}","client_id":"https://evil.example/app","client_name":"N","redirect_uris":["https://client.example/cb"]}}"#
            ),
            format!(
                r#"{{"client_id":"{ID}","client_id":"{ID}","client_name":"N","redirect_uris":["https://client.example/cb"]}}"#
            ),
            format!(
                r#"{{"client_id":"{ID}","client_name":"N","client_name":"M","redirect_uris":["https://client.example/cb"]}}"#
            ),
        ] {
            assert_eq!(
                validate(ID, body.as_bytes()),
                Err(DocRefusal::DuplicateMember),
                "{body}"
            );
        }
    }

    #[test]
    fn shared_secret_method() {
        for m in [
            "client_secret_basic",
            "client_secret_post",
            "client_secret_jwt",
        ] {
            assert_eq!(
                ok(json!({"token_endpoint_auth_method": m})),
                Err(DocRefusal::SharedSecretMethod),
                "{m}"
            );
            assert_eq!(
                ok(json!({"token_endpoint_auth_methods_supported": ["none", m]})),
                Err(DocRefusal::SharedSecretMethod),
                "{m} beside none"
            );
        }
        // Section 5: neither property means `none`, never RFC 7591's
        // `client_secret_basic` default.
        assert!(ok(json!({})).is_ok());
        assert!(ok(json!({"token_endpoint_auth_method": "none"})).is_ok());
        assert!(
            ok(json!({"token_endpoint_auth_methods_supported": ["private_key_jwt", "none"]}))
                .is_ok()
        );
        // The plural property is preferred over the singular one.
        assert!(ok(json!({"token_endpoint_auth_methods_supported": ["none"], "token_endpoint_auth_method": "private_key_jwt"})).is_ok());
        assert_eq!(
            ok(
                json!({"token_endpoint_auth_methods_supported": ["private_key_jwt"], "token_endpoint_auth_method": "none"})
            ),
            Err(DocRefusal::AuthMethod)
        );
        assert_eq!(
            ok(json!({"token_endpoint_auth_methods_supported": []})),
            Err(DocRefusal::AuthMethod)
        );
        // The plural property must be a list: a lone string, even `none`,
        // or any other value declares no method, whatever the singular says.
        for plural in [json!("none"), json!(7), json!({"none": true}), json!(null)] {
            assert_eq!(
                ok(json!({"token_endpoint_auth_methods_supported": plural})),
                Err(DocRefusal::AuthMethod),
                "{plural}"
            );
            assert_eq!(
                ok(
                    json!({"token_endpoint_auth_methods_supported": plural, "token_endpoint_auth_method": "none"})
                ),
                Err(DocRefusal::AuthMethod),
                "{plural} beside the singular none"
            );
        }
    }

    #[test]
    fn private_member_in_jwks() {
        // RFC 7518 section 6: the private members of EC, RSA, OKP and
        // symmetric keys.
        for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            let mut key: Map<String, Value> =
                serde_json::from_str(r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#).unwrap();
            key.insert(member.into(), json!("AA"));
            assert_eq!(
                ok(json!({"jwks": {"keys": [key]}})),
                Err(DocRefusal::PrivateKey),
                "{member}"
            );
        }
        // One private key among public ones refuses the set.
        let public: Value = serde_json::from_str::<Value>(PUBLIC_JWKS).unwrap()["keys"][0].clone();
        let mut private = public.clone();
        private["d"] = json!("AA");
        for keys in [
            json!([public, private]),
            json!([private, public]),
            json!([public, public, private]),
        ] {
            assert_eq!(
                ok(json!({"jwks": {"keys": keys}})),
                Err(DocRefusal::PrivateKey),
                "{keys}"
            );
        }
        assert!(ok(json!({"jwks": {"keys": [public, public]}})).is_ok());
        // Control: a public key beside `none` is accepted, and not used
        // (D66).
        assert!(ok(json!({"jwks": serde_json::from_str::<Value>(PUBLIC_JWKS).unwrap()})).is_ok());
    }

    #[test]
    fn jwks_and_jwks_uri() {
        let jwks: Value = serde_json::from_str(PUBLIC_JWKS).unwrap();
        assert_eq!(
            ok(json!({"jwks": jwks, "jwks_uri": "https://client.example/jwks"})),
            Err(DocRefusal::JwksAndJwksUri)
        );
        assert!(ok(json!({"jwks": jwks})).is_ok());
        assert!(ok(json!({"jwks_uri": "https://client.example/jwks"})).is_ok());
    }

    #[test]
    fn grant_types_without_authorization_code() {
        for g in [
            json!(["client_credentials"]),
            json!(["refresh_token"]),
            json!(["implicit"]),
            json!([]),
        ] {
            assert_eq!(
                ok(json!({"grant_types": g})),
                Err(DocRefusal::GrantTypes),
                "{g}"
            );
        }
        for r in [json!(["token"]), json!(["id_token"]), json!([])] {
            assert_eq!(
                ok(json!({"response_types": r})),
                Err(DocRefusal::ResponseTypes),
                "{r}"
            );
        }
        // Filtered, not refused, when authorization_code and code remain;
        // RFC 7591's defaults when absent.
        assert!(ok(
            json!({"grant_types": ["authorization_code", "client_credentials", "refresh_token"]})
        )
        .is_ok());
        assert!(ok(json!({"response_types": ["code", "token"]})).is_ok());
        assert!(ok(json!({})).is_ok());
    }

    #[test]
    fn unknown_members_and_scope_are_ignored() {
        let d = ok(json!({
            "scope": "admin notes:write",
            "client_uri": "https://elsewhere.example/",
            "logo_uri": "https://elsewhere.example/logo.png",
            "software_statement": "eyJ.e30.x",
            "x-anything": {"nested": true},
        }))
        .unwrap();
        assert_eq!(
            d.redirect_uris,
            vec!["https://client.example/cb".to_string()]
        );
    }

    #[test]
    fn redirect_uri_kinds() {
        let one = |u: &str| validate(ID, &bytes(&base("N", &[u.to_string()])));
        for good in [
            "https://client.example/cb",
            "https://client.example:8443/cb?x=1",
            "http://127.0.0.1/cb",
            "http://127.0.0.1:8080/cb",
            "http://[::1]/cb",
            "http://[::1]:9/cb",
            "http://localhost/cb",
            "http://localhost:3000/cb",
        ] {
            assert!(one(good).is_ok(), "{good}");
        }
        for bad in [
            "http://client.example/cb", // http off loopback
            "http://127.0.0.1.client.example/cb",
            "com.example.app:/cb", // custom scheme (D65)
            "custom://cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "https://client.example/cb#f",    // fragment
            "https://user@client.example/cb", // userinfo
            "https://:pw@client.example/cb",  // a password alone
            "/cb",                            // not absolute
            "https://client.example/cb ",     // not as it parses
            "https:client.example/cb",
        ] {
            assert_eq!(one(bad), Err(DocRefusal::RedirectUris), "{bad}");
        }
        // The password alone reads back as written, so it is the userinfo
        // rule that refuses it, not the as-parsed one.
        let pw = "https://:pw@client.example/cb";
        assert_eq!(openidconnect::url::Url::parse(pw).unwrap().as_str(), pw);
        // D65's caps: 16 URIs, 2,048 bytes each.
        let sixteen: Vec<String> = (0..16)
            .map(|i| format!("https://client.example/{i}"))
            .collect();
        assert!(validate(ID, &bytes(&base("N", &sixteen))).is_ok());
        let mut seventeen = sixteen.clone();
        seventeen.push("https://client.example/16".into());
        assert_eq!(
            validate(ID, &bytes(&base("N", &seventeen))),
            Err(DocRefusal::RedirectUris)
        );
        let at_cap = format!("https://client.example/{}", "a".repeat(2048 - 23));
        assert_eq!(at_cap.len(), 2048);
        assert!(one(&at_cap).is_ok());
        assert_eq!(one(&format!("{at_cap}a")), Err(DocRefusal::RedirectUris));
        // Not strings.
        assert_eq!(
            validate(
                ID,
                &bytes(&{
                    let mut m = base("N", &[]);
                    m.insert("redirect_uris".into(), json!([7]));
                    m
                })
            ),
            Err(DocRefusal::RedirectUris)
        );
    }
}
