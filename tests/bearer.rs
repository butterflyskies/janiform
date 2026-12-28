//! Bearer access tokens into a `VerifiedPrincipal`, for a resource server
//! (ADR-0010). Each refusal is paired, in the same test, with a correct
//! token that is accepted, so a refusal shows that the one thing it changes
//! is refused, not that the setup refuses everything.
//!
//! The provider is the controlled one from `tests/common/fake_idp.rs`; the
//! tests mint their own tokens with it. The clock is pinned far from the
//! real time (`tests/common/bearer.rs`).
//!
//! Mutants checked by hand against these tests (ADR-0003):
//! - no `typ` check: `an_id_token_with_the_same_claims_is_refused` fails.
//! - `>` for `>=` at `exp`: `a_token_is_refused_from_the_instant_it_expires`
//!   fails at exactly `exp`.
//! - `<=` for `<` at `nbf`: `a_token_is_refused_before_nbf_and_accepted_from_it`
//!   fails at exactly `nbf`.
//! - no `iss` check: `a_token_from_another_issuer_is_refused` fails.
//! - no `aud` check: `a_token_for_another_audience_is_refused` fails.
//! - signature not verified: `a_token_with_a_bad_signature_is_refused` fails.
//! - no algorithm allowlist:
//!   `an_hmac_token_is_refused_even_with_a_published_symmetric_key` fails.
//! - no unverified-claims check before a refetch:
//!   `bad_claims_with_an_unknown_kid_are_not_fetched` fails.
//! - two `Authorization` headers taken as one:
//!   `two_authorization_headers_are_refused` fails.
//! - the `Authorization` header left on the request:
//!   `the_inner_service_never_sees_the_token` fails.
//! - the header removed only when the token is accepted:
//!   `a_refused_token_is_removed_before_an_unguarded_route_too` fails.
//! - an empty `sub` accepted: `a_token_with_no_subject_is_refused` fails.
//! - no `iat` check: `a_token_with_no_issued_at_is_refused` fails.
//! - no `jti` check: `a_token_with_no_token_id_is_refused` fails.
//! - no `client_id` check: `a_token_with_no_client_id_is_refused` fails.
//!
//! Without the algorithm allowlist, `alg: none` and HS256 over the public
//! key are still refused, because no published key fits them; only a
//! published symmetric key shows the allowlist at work.

mod common;

use std::time::Duration;

use common::bearer::{rs, LIFETIME, RESOURCE, SERVICE, T0, USER};
use common::fake_idp::{By, FakeIdp, KIDS};
use common::trace::{install_all, CollectAll};
use http::StatusCode;
use janiform::{
    AuditMode, Config, IssuerId, Janiform, MemorySessionStore, OidcError, ProtectedResource,
    ProviderConfig, SessionDigest, SessionId, SessionRecord, SessionStore, SubjectId,
    SESSION_COOKIE,
};
use serde_json::json;

const REFUSED: Result<janiform::Principal, StatusCode> = Err(StatusCode::UNAUTHORIZED);

#[tokio::test]
async fn control_a_correct_access_token_yields_its_principal() {
    let rs = rs().await;
    let got = rs.bearer(&rs.good()).await;
    // Subject and issuer, and no session: a bearer caller has none.
    rs.accepted(got, USER);
}

#[tokio::test]
async fn a_client_credentials_token_yields_a_principal_for_the_client() {
    // A client acting for no user: `sub` is its client id, and there is no
    // email, name or other claim about a person.
    let rs = rs().await;
    let token = rs.with(|_, c| {
        *c = json!({
            "iss": rs.idp.issuer,
            "sub": SERVICE,
            "aud": RESOURCE,
            "exp": T0 + LIFETIME,
            "iat": T0,
            "client_id": SERVICE,
            "jti": "jti-cc",
        });
    });
    rs.accepted(rs.bearer(&token).await, SERVICE);
}

#[tokio::test]
async fn a_token_from_another_issuer_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    for iss in [
        json!("http://wrong-issuer.test"),
        json!(format!("{}/", rs.idp.issuer)),
        json!(null),
    ] {
        let token = rs.with(|_, c| c["iss"] = iss.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "iss {iss}");
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("iss");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no iss");
}

#[tokio::test]
async fn a_token_for_another_audience_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    // `aud` may be a string or a list holding this resource among others.
    for aud in [json!(RESOURCE), json!(["another-resource", RESOURCE])] {
        let token = rs.with(|_, c| c["aud"] = aud.clone());
        rs.accepted(rs.bearer(&token).await, USER);
    }
    for aud in [
        json!("another-resource"),
        json!(["another-resource"]),
        json!([]),
        // Compared verbatim: a trailing slash names another resource.
        json!(format!("{RESOURCE}/")),
        // The OAuth client's id is not this resource.
        json!("mcp-client"),
    ] {
        let token = rs.with(|_, c| c["aud"] = aud.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "aud {aud}");
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("aud");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no aud");
}

#[tokio::test]
async fn a_token_is_refused_from_the_instant_it_expires() {
    let rs = rs().await;
    let token = rs.good();
    let exp = Duration::from_secs(LIFETIME);
    rs.clock.advance(exp - Duration::from_nanos(1));
    rs.accepted(rs.bearer(&token).await, USER);
    rs.clock.advance(Duration::from_nanos(1));
    assert_eq!(rs.bearer(&token).await, REFUSED, "at exp");
    rs.clock.advance(Duration::from_secs(3600));
    assert_eq!(rs.bearer(&token).await, REFUSED, "after exp");
}

#[tokio::test]
async fn a_token_with_no_exp_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    for exp in [json!(null), json!("2000000600"), json!(-1)] {
        let token = rs.with(|_, c| c["exp"] = exp.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "exp {exp}");
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("exp");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no exp");
}

#[tokio::test]
async fn a_token_is_refused_before_nbf_and_accepted_from_it() {
    let rs = rs().await;
    let token = rs.with(|_, c| c["nbf"] = json!(T0 + 60));
    rs.clock
        .advance(Duration::from_secs(60) - Duration::from_nanos(1));
    assert_eq!(rs.bearer(&token).await, REFUSED, "before nbf");
    rs.clock.advance(Duration::from_nanos(1));
    rs.accepted(rs.bearer(&token).await, USER);
}

#[tokio::test]
async fn a_token_with_a_bad_signature_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    // Signed by a key the provider never published, under the published
    // key's id.
    let foreign = rs.idp.mint(&rs.header(), &rs.claims(), By::Foreign);
    assert_eq!(rs.bearer(&foreign).await, REFUSED, "foreign key");
    // The good token's signature over other claims.
    let good = rs.good();
    let sig = good.rsplit('.').next().unwrap();
    let other = rs.with(|_, c| c["sub"] = json!("someone-else"));
    let (input, _) = other.rsplit_once('.').unwrap();
    let spliced = format!("{input}.{sig}");
    assert_eq!(rs.bearer(&spliced).await, REFUSED, "spliced signature");
    let unsigned = rs.idp.mint(&rs.header(), &rs.claims(), By::Unsigned);
    assert_eq!(rs.bearer(&unsigned).await, REFUSED, "no signature");
}

#[tokio::test]
async fn an_unsigned_alg_none_token_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let mut h = rs.header();
    h["alg"] = json!("none");
    let none = rs.idp.mint(&h, &rs.claims(), By::Unsigned);
    assert_eq!(rs.bearer(&none).await, REFUSED);
}

#[tokio::test]
async fn an_external_token_that_names_ed25519_is_refused() {
    // Janiform's own tokens may say `Ed25519` for `EdDSA`; another issuer's
    // are held to `ASYMMETRIC_ALGS`, which doesn't have that name.
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let token = rs.with(|h, _| h["alg"] = json!("Ed25519"));
    assert_eq!(rs.bearer(&token).await, REFUSED);
}

#[tokio::test]
async fn an_hs256_token_keyed_with_the_public_key_is_refused() {
    // Key confusion: HS256 keyed with the published public key's bytes,
    // which a verifier that trusts the header's `alg` would accept.
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let mut h = rs.header();
    h["alg"] = json!("HS256");
    for secret in [
        rs.idp.public_jwk(0).to_string().into_bytes(),
        rs.idp.public_jwk(0)["x"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
    ] {
        let token = rs.idp.mint(&h, &rs.claims(), By::Hmac(secret));
        assert_eq!(rs.bearer(&token).await, REFUSED);
    }
}

#[tokio::test]
async fn an_hmac_token_is_refused_even_with_a_published_symmetric_key() {
    // A symmetric key in the key set proves nothing about who signed: the
    // algorithm allowlist refuses HS256 whatever the key set holds.
    let secret = b"a-shared-secret-of-at-least-32-bytes!".to_vec();
    let idp = FakeIdp::start().await;
    idp.publish_symmetric("shared", &secret);
    let rs = common::bearer::rs_for(idp, |p| p).await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let h = json!({ "alg": "HS256", "kid": "shared", "typ": "at+jwt" });
    let token = rs.idp.mint(&h, &rs.claims(), By::Hmac(secret));
    assert_eq!(rs.bearer(&token).await, REFUSED);
}

#[tokio::test]
async fn an_id_token_with_the_same_claims_is_refused() {
    // Some providers issue ID tokens and access tokens with the same claims
    // and no `typ`. The `typ` of `at+jwt` is what tells them apart.
    let rs = rs().await;
    for typ in [
        "at+jwt",
        "AT+JWT",
        "application/at+jwt",
        "Application/At+Jwt",
    ] {
        let token = rs.with(|h, _| h["typ"] = json!(typ));
        rs.accepted(rs.bearer(&token).await, USER);
    }
    for typ in [
        json!("JWT"),
        json!("jwt"),
        json!("application/jwt"),
        json!(null),
    ] {
        let token = rs.with(|h, _| h["typ"] = typ.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "typ {typ}");
    }
    let token = rs.with(|h, _| {
        h.as_object_mut().unwrap().remove("typ");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no typ");
}

#[tokio::test]
async fn a_token_with_no_subject_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    for sub in [json!(""), json!(null), json!(7)] {
        let token = rs.with(|_, c| c["sub"] = sub.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "sub {sub}");
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("sub");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no sub");
}

#[tokio::test]
async fn a_token_with_no_issued_at_is_refused() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    // `iat` is required (RFC 9068, section 2.2). A missing or null one
    // deserializes to `None`; a negative one deserializes but is not a
    // valid NumericDate: both are refused as `issued_at`. A string in its
    // place fails to deserialize at all, so the whole token is malformed
    // before any claim is checked.
    for (iat, tag) in [
        (json!(-1), "issued_at"),
        (json!(null), "issued_at"),
        (json!("2000000000"), "malformed"),
    ] {
        let token = rs.with(|_, c| c["iat"] = iat.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "iat {iat}");
        assert_eq!(
            events.last_reason("bearer token refused"),
            Some(tag.to_string()),
            "iat {iat}"
        );
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("iat");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no iat");
    assert_eq!(
        events.last_reason("bearer token refused"),
        Some("issued_at".to_string()),
        "no iat"
    );
    // Never compared with the clock: janiform allows no clock skew
    // (ADR-0010), and checks `iat` only as a NumericDate, so long past or
    // far future, only its shape matters.
    let token = rs.with(|_, c| c["iat"] = json!(T0 + LIFETIME * 1000));
    rs.accepted(rs.bearer(&token).await, USER);
}

#[tokio::test]
async fn a_token_with_no_token_id_is_refused() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    // `jti` is required (RFC 9068, section 2.2). A missing or null one
    // deserializes to `None`; an empty one deserializes but is refused as
    // empty: both are `token_id`. A number in its place fails to
    // deserialize at all: `malformed`.
    for (jti, tag) in [
        (json!(""), "token_id"),
        (json!(null), "token_id"),
        (json!(7), "malformed"),
    ] {
        let token = rs.with(|_, c| c["jti"] = jti.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "jti {jti}");
        assert_eq!(
            events.last_reason("bearer token refused"),
            Some(tag.to_string()),
            "jti {jti}"
        );
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("jti");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no jti");
    assert_eq!(
        events.last_reason("bearer token refused"),
        Some("token_id".to_string()),
        "no jti"
    );
}

#[tokio::test]
async fn a_token_with_no_client_id_is_refused() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    // `client_id` is required (RFC 9068, section 2.2). A missing or null
    // one deserializes to `None`; an empty one deserializes but is
    // refused as empty: both are `client_id`. A number in its place fails
    // to deserialize at all: `malformed`.
    for (client_id, tag) in [
        (json!(""), "client_id"),
        (json!(null), "client_id"),
        (json!(7), "malformed"),
    ] {
        let token = rs.with(|_, c| c["client_id"] = client_id.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "client_id {client_id}");
        assert_eq!(
            events.last_reason("bearer token refused"),
            Some(tag.to_string()),
            "client_id {client_id}"
        );
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("client_id");
    });
    assert_eq!(rs.bearer(&token).await, REFUSED, "no client_id");
    assert_eq!(
        events.last_reason("bearer token refused"),
        Some("client_id".to_string()),
        "no client_id"
    );
}

#[tokio::test]
async fn a_critical_or_nested_header_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    // Present at all, they are refused, whatever their value.
    for value in [json!(["exp"]), json!([]), json!(null), json!("")] {
        let crit = rs.with(|h, _| h["crit"] = value.clone());
        assert_eq!(rs.bearer(&crit).await, REFUSED, "crit {value}");
        let cty = rs.with(|h, _| h["cty"] = value.clone());
        assert_eq!(rs.bearer(&cty).await, REFUSED, "cty {value}");
    }
    let cty = rs.with(|h, _| h["cty"] = json!("JWT"));
    assert_eq!(rs.bearer(&cty).await, REFUSED, "cty JWT");
}

#[tokio::test]
async fn a_member_given_twice_is_refused() {
    // Two parsers could disagree on which of two copies counts, so no
    // member may be given twice, in the claims or the header, whether
    // janiform reads it or not.
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let rs = rs().await;
    let twice =
        |json: String, member: &str| format!("{},{member}}}", json.strip_suffix('}').unwrap());
    let header = rs.header().to_string();
    let claims = rs.claims().to_string();
    let token = |h: &str, c: &str| {
        rs.idp
            .sign_input(&format!("{}.{}", b64(h), b64(c)), By::Signer)
    };
    rs.accepted(rs.bearer(&token(&header, &claims)).await, USER);
    for member in [
        r#""sub":"admin""#,
        r#""jti":"again""#,
        r#""s\u0075b":"admin""#,
    ] {
        let t = token(&header, &twice(claims.clone(), member));
        assert_eq!(rs.bearer(&t).await, REFUSED, "claims {member}");
    }
    for member in [r#""typ":"at+jwt""#, r#""kid":"published""#, r#""x":1"#] {
        let h = twice(header.clone(), member);
        let h = if member.contains("x") {
            twice(h, member)
        } else {
            h
        };
        let t = token(&h, &claims);
        assert_eq!(rs.bearer(&t).await, REFUSED, "header {member}");
    }
}

#[tokio::test]
async fn an_array_shaped_header_or_claims_set_is_refused() {
    // RFC 7519 requires the header and the claims set to be JSON objects.
    // A list holding the same values, in the order of the fields janiform
    // reads, is not one, and must not be read field by field.
    use base64::Engine as _;
    let b64 = |v: &serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
    };
    let rs = rs().await;
    let (header, claims) = (rs.header(), rs.claims());
    let object = |h: &serde_json::Value, c: &serde_json::Value| {
        rs.idp
            .sign_input(&format!("{}.{}", b64(h), b64(c)), By::Signer)
    };
    // The control: the same values as objects, signed the same way.
    rs.accepted(rs.bearer(&object(&header, &claims)).await, USER);
    // Header fields in order: alg, typ, kid, crit, cty.
    let header_list = json!([header["alg"], header["typ"], header["kid"], null, null]);
    // Claims fields in order: iss, sub, aud, exp, nbf.
    let claims_list = json!([
        claims["iss"],
        claims["sub"],
        claims["aud"],
        claims["exp"],
        null
    ]);
    let cases = [
        ("header", object(&header_list, &claims)),
        ("claims", object(&header, &claims_list)),
        ("both", object(&header_list, &claims_list)),
    ];
    for (what, token) in cases {
        assert_eq!(rs.bearer(&token).await, REFUSED, "{what} as a list");
    }
    // Other non-objects.
    for c in [json!(null), json!("claims"), json!(7)] {
        assert_eq!(rs.bearer(&object(&header, &c)).await, REFUSED, "claims {c}");
    }
}

#[tokio::test]
async fn an_unknown_kid_is_fetched_and_accepted_after_rotation() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let base = rs.idp.jwks_requests();
    rs.idp.rotate();
    let token = rs.good();
    assert_eq!(rs.idp.signer_kid(), KIDS[1]);
    rs.accepted(rs.bearer(&token).await, USER);
    assert_eq!(rs.idp.jwks_requests(), base + 1, "one refetch");
    // Now held: no further fetch.
    rs.accepted(rs.bearer(&token).await, USER);
    assert_eq!(rs.idp.jwks_requests(), base + 1);
}

#[tokio::test]
async fn an_unknown_kid_the_refetched_set_lacks_is_refused() {
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let base = rs.idp.jwks_requests();
    // Signed by key 2, which the provider never publishes.
    let mut h = rs.header();
    h["kid"] = json!(KIDS[2]);
    let token = rs.idp.mint(&h, &rs.claims(), By::Key(2));
    assert_eq!(rs.bearer(&token).await, REFUSED);
    assert_eq!(rs.idp.jwks_requests(), base + 1, "one refetch");
    // Inside the interval the next unknown kid is not fetched for, and the
    // published key still verifies.
    assert_eq!(rs.bearer(&token).await, REFUSED);
    assert_eq!(rs.idp.jwks_requests(), base + 1, "inside the interval");
    rs.accepted(rs.bearer(&rs.good()).await, USER);
}

/// A change to a token's claims.
type Edit = fn(&mut serde_json::Value);

#[tokio::test]
async fn bad_claims_with_an_unknown_kid_are_not_fetched() {
    // Only a token that could pass is worth a fetch (ADR-0008).
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let base = rs.idp.jwks_requests();
    rs.idp.rotate();
    let edits: [(&str, Edit); 3] = [
        ("issuer", |c| c["iss"] = json!("http://wrong-issuer.test")),
        ("audience", |c| c["aud"] = json!("another-resource")),
        ("expiry", |c| c["exp"] = json!(T0)),
    ];
    for (what, edit) in edits {
        let token = rs.with(|_, c| edit(c));
        assert_eq!(rs.bearer(&token).await, REFUSED, "{what}");
        assert_eq!(rs.idp.jwks_requests(), base, "{what} fetched");
    }
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    assert_eq!(rs.idp.jwks_requests(), base + 1);
}

#[tokio::test]
async fn a_token_in_the_query_string_is_ignored() {
    let rs = rs().await;
    let token = rs.good();
    rs.accepted(rs.bearer(&token).await, USER);
    let path = format!("/whoami?access_token={token}");
    assert_eq!(rs.send(&path, &[]).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn another_scheme_is_refused() {
    let rs = rs().await;
    let token = rs.good();
    for scheme in ["Bearer", "bearer", "BEARER"] {
        let got = rs
            .whoami(&[("authorization", &format!("{scheme} {token}"))])
            .await;
        rs.accepted(got, USER);
    }
    for scheme in ["Basic", "DPoP", "Token", "Bearer:", "Bearerx"] {
        let got = rs
            .whoami(&[("authorization", &format!("{scheme} {token}"))])
            .await;
        assert_eq!(got, REFUSED, "{scheme}");
    }
    let bare = rs.whoami(&[("authorization", &token)]).await;
    assert_eq!(bare, REFUSED, "no scheme");
}

#[tokio::test]
async fn one_or_more_spaces_separate_the_scheme_from_the_token() {
    // RFC 6750, section 2.1: `"Bearer" 1*SP b64token`.
    let rs = rs().await;
    let token = rs.good();
    for gap in [" ", "  ", "     "] {
        let got = rs
            .whoami(&[("authorization", &format!("Bearer{gap}{token}"))])
            .await;
        rs.accepted(got, USER);
    }
    for gap in ["", "\t", " \t"] {
        let got = rs
            .whoami(&[("authorization", &format!("Bearer{gap}{token}"))])
            .await;
        assert_eq!(got, REFUSED, "gap {gap:?}");
    }
}

#[tokio::test]
async fn two_authorization_headers_are_refused() {
    let rs = rs().await;
    let token = rs.good();
    rs.accepted(rs.bearer(&token).await, USER);
    let both = format!("Bearer {token}");
    let got = rs
        .whoami(&[("authorization", &both), ("authorization", &both)])
        .await;
    assert_eq!(got, REFUSED);
}

#[tokio::test]
async fn the_session_cookie_is_not_read() {
    // A live session authenticates in cookie mode; in bearer mode the
    // cookie is not a credential.
    let rs = rs().await;
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    rs.sessions
        .save(
            SessionRecord {
                digest: SessionDigest::of(&SessionId::new("live-session")),
                subject: SubjectId::new(USER),
                issuer: IssuerId::new(&rs.idp.issuer),
                expires_at: common::bearer::t0() + Duration::from_secs(3600),
                auth_time: None,
            },
            common::bearer::t0(),
        )
        .await
        .unwrap();
    let cookie = format!("{SESSION_COOKIE}=live-session");
    assert_eq!(rs.whoami(&[("cookie", &cookie)]).await, REFUSED);
}

#[tokio::test]
async fn require_principal_guards_a_subtree_in_bearer_mode() {
    let rs = rs().await;
    let auth = format!("Bearer {}", rs.good());
    assert_eq!(
        rs.send("/mcp", &[("authorization", &auth)]).await,
        StatusCode::OK
    );
    assert_eq!(rs.send("/mcp", &[]).await, StatusCode::UNAUTHORIZED);
    let bad = format!("Bearer {}", rs.with(|_, c| c["aud"] = json!("x")));
    assert_eq!(
        rs.send("/mcp", &[("authorization", &bad)]).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_inner_service_never_sees_the_token() {
    // Handlers get a VerifiedPrincipal, not a token they could pass on.
    let rs = rs().await;
    let auth = format!("Bearer {}", rs.good());
    assert_eq!(
        rs.send("/mcp", &[("authorization", &auth)]).await,
        StatusCode::OK
    );
    assert_eq!(*rs.mcp_saw_authorization.lock().unwrap(), vec![false]);
}

#[tokio::test]
async fn a_refused_token_is_removed_before_an_unguarded_route_too() {
    // `/open` sits outside require_principal(), so it is served whether or
    // not the token was accepted. No request it serves carries the header:
    // a refused token is no more the host's to pass on than an accepted
    // one.
    let rs = rs().await;
    let good = format!("Bearer {}", rs.good());
    let wrong_aud = format!("Bearer {}", rs.with(|_, c| c["aud"] = json!("x")));
    let id_token = format!("Bearer {}", rs.with(|h, _| h["typ"] = json!("JWT")));
    let cases = [
        good.as_str(),
        wrong_aud.as_str(),
        id_token.as_str(),
        "Bearer not-a-jwt",
        "Basic dXNlcjpwYXNz",
    ];
    for auth in cases {
        assert_eq!(
            rs.send("/open", &[("authorization", auth)]).await,
            StatusCode::OK
        );
    }
    assert_eq!(
        *rs.open_saw_authorization.lock().unwrap(),
        vec![false; cases.len()]
    );
    // The control: without janiform's layer, the same recorder does see
    // the header.
    let saw = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let bare = axum::Router::new().route_service("/open", common::bearer::recorder(saw.clone()));
    let req = http::Request::get("/open")
        .header("authorization", good.as_str())
        .body(axum::body::Body::empty())
        .unwrap();
    tower::ServiceExt::oneshot(bare, req).await.unwrap();
    assert_eq!(*saw.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn a_principal_attached_further_out_is_dropped() {
    // The layer owns the VerifiedPrincipal extension in bearer mode as in
    // cookie mode (ADR-0001): a value set by an outer layer never reaches
    // the handler, with or without a token, even one another principal
    // layer verified.
    let rs = rs().await;
    let forged = common::policy::caller_of(&rs.idp.issuer, "forged").await;
    let router = rs.router.clone().layer(axum::Extension(forged));
    let send = |auth: Option<String>| {
        let router = router.clone();
        async move {
            let mut req = http::Request::get("/whoami");
            if let Some(a) = auth {
                req = req.header("authorization", a);
            }
            tower::ServiceExt::oneshot(router, req.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(send(None).await, StatusCode::UNAUTHORIZED);
    let bad = format!("Bearer {}", rs.with(|_, c| c["aud"] = json!("x")));
    assert_eq!(send(Some(bad)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(Some(format!("Bearer {}", rs.good()))).await,
        StatusCode::OK
    );
    assert_eq!(*rs.seen.lock().unwrap(), vec![rs.expected(USER)]);
}

#[tokio::test]
async fn a_resource_with_a_fragment_query_or_no_host_is_refused_at_build() {
    let idp = FakeIdp::start().await;
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(
                &idp.issuer,
                common::fake_idp::CLIENT_ID,
                common::fake_idp::REDIRECT_URL,
            ),
            session_ttl: Duration::from_secs(3600),
        },
        std::sync::Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap();
    assert!(jf
        .resource_server(&ProtectedResource::new(RESOURCE))
        .await
        .is_ok());
    for bad in [
        "https://mcp.test/mcp#frag",
        "/mcp",
        "mcp.test",
        "https://mcp.test/mcp?x=1",
        "urn:example:mcp",
    ] {
        let err = jf.resource_server(&ProtectedResource::new(bad)).await.err();
        assert!(
            matches!(
                err,
                Some(OidcError::InvalidUrl {
                    field: "resource",
                    ..
                })
            ),
            "{bad}: {err:?}"
        );
    }
}
