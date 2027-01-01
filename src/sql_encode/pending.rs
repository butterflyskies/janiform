//! How the SQL pending stores keep a pending row (ADR-0024 Q4), shared by
//! the SQLite and the Postgres store so the two read and write alike: the
//! kind as a number, the person a pending authorization is bound to as
//! its issuer's and subject's bytes, its creation time as an instant's two
//! columns (`created_s`, `created_ns`; `NULL` for a login), and every
//! other field of the row as one JSON text, written by [`fields`] and read
//! back strictly by [`login`] and [`authorization`], as it was put. The
//! stale mark is a column each store keeps in its own dialect.

use serde::{Deserialize, Serialize};

use crate::pending::{
    AuthorizationRequest, ClientDocument, PendingAuthorization, PendingKey, PendingKind,
    PendingLogin, PendingPrincipal, PendingRow, PendingSecret,
};
use crate::principal::{ClientId, IssuerId, SubjectId};

use super::{id_text, join_opt, split_opt, OutOfRange, Undecodable};

/// What a `put` writes, worked out before the call takes a connection:
/// the row's kind, the person and the stale mark the store reads, a
/// pending authorization's creation time, and the JSON of the rest.
pub(crate) struct Put {
    pub(crate) kind: PendingKind,
    pub(crate) issuer: Option<Vec<u8>>,
    pub(crate) subject: Option<Vec<u8>>,
    pub(crate) stale: bool,
    /// `created_s` and `created_ns`: both `None` for a login.
    pub(crate) created: (Option<i64>, Option<i32>),
    pub(crate) fields: String,
}

impl Put {
    /// What `row` is written as; an error for a creation time past what
    /// the columns hold.
    pub(crate) fn of(row: &PendingRow) -> Result<Self, OutOfRange> {
        let (person, stale, created) = match row {
            PendingRow::Login(_) => (None, false, None),
            PendingRow::Authorization(a) => (a.principal.as_ref(), a.stale, Some(a.created)),
        };
        Ok(Self {
            kind: row.kind(),
            issuer: person.map(|p| p.issuer.as_str().as_bytes().to_vec()),
            subject: person.map(|p| p.subject.as_str().as_bytes().to_vec()),
            stale,
            created: split_opt(created)?,
            fields: fields(row),
        })
    }
}

/// A row as a call reads it: the JSON of its fields, the person it is
/// bound to, its stale mark, its creation time as kept, and its death.
pub(crate) struct Held {
    pub(crate) fields: String,
    pub(crate) principal: Option<PendingPrincipal>,
    pub(crate) stale: bool,
    pub(crate) created: (Option<i64>, Option<i32>),
    pub(crate) expires_at: (i64, i32),
}

/// The fields of a pending login the store hands back, as JSON. A field
/// unknown to this janiform is refused when read, never dropped.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginFields {
    nonce: String,
    verifier: String,
    /// The pending authorization's key, never its id: its kind, as the
    /// `kind` column holds one, and its digest in lowercase hex.
    authorization: Option<KeyFields>,
}

/// A [`PendingKey`] inside a row's fields.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFields {
    kind: i64,
    digest: String,
}

/// The fields of a pending authorization the store hands back, as JSON:
/// all of it but the person, the creation time and the stale mark, which
/// are columns.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationFields {
    server_issuer: String,
    client_id: String,
    redirect_uri: String,
    client_state: Option<String>,
    code_challenge: String,
    resource: String,
    scope: Vec<String>,
    document: Option<DocumentFields>,
}

/// A [`ClientDocument`] inside a row's fields.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentFields {
    client_name: String,
    redirect_uris: Vec<String>,
    refresh_token: bool,
}

/// A kind as the `kind` column keeps it: 0 a login, 1 an authorization.
pub(crate) fn kind_column(kind: PendingKind) -> i64 {
    match kind {
        PendingKind::Login => 0,
        PendingKind::Authorization => 1,
    }
}

/// The kind [`kind_column`] kept, strictly.
pub(crate) fn kind_of(n: i64) -> Result<PendingKind, Undecodable> {
    match n {
        0 => Ok(PendingKind::Login),
        1 => Ok(PendingKind::Authorization),
        _ => Err(Undecodable("a pending row's kind")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The 32 bytes of a digest [`hex`] wrote, strictly: 64 lowercase hex
/// digits.
fn unhex(text: &str) -> Result<[u8; 32], Undecodable> {
    let bad = || Undecodable("a pending key's digest");
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(bad()),
    };
    let text = text.as_bytes();
    if text.len() != 64 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, [hi, lo]) in text.as_chunks::<2>().0.iter().enumerate() {
        out[i] = digit(*hi)? << 4 | digit(*lo)?;
    }
    Ok(out)
}

/// The JSON of every field of `row` but its kind, its person, its
/// creation time and its stale mark.
pub(crate) fn fields(row: &PendingRow) -> String {
    let json = match row {
        PendingRow::Login(l) => serde_json::to_string(&LoginFields {
            nonce: l.nonce.as_str().to_owned(),
            verifier: l.verifier.as_str().to_owned(),
            authorization: l.authorization.map(|k| KeyFields {
                kind: kind_column(k.kind()),
                digest: hex(k.digest()),
            }),
        }),
        PendingRow::Authorization(a) => serde_json::to_string(&AuthorizationFields {
            server_issuer: a.server_issuer.clone(),
            client_id: a.request.client_id.as_str().to_owned(),
            redirect_uri: a.request.redirect_uri.clone(),
            client_state: a.request.client_state.clone(),
            code_challenge: a.request.code_challenge.clone(),
            resource: a.request.resource.clone(),
            scope: a.request.scope.clone(),
            document: a.document.as_ref().map(|d| DocumentFields {
                client_name: d.client_name.clone(),
                redirect_uris: d.redirect_uris.clone(),
                refresh_token: d.refresh_token,
            }),
        }),
    };
    json.expect("a row's fields are strings, lists of strings and booleans")
}

/// The pending login whose fields [`fields`] wrote.
pub(crate) fn login(json: &str) -> Result<PendingLogin, Undecodable> {
    let f: LoginFields =
        serde_json::from_str(json).map_err(|_| Undecodable("a pending login's fields"))?;
    let authorization = match f.authorization {
        None => None,
        Some(k) => Some(PendingKey::from_digest(kind_of(k.kind)?, unhex(&k.digest)?)),
    };
    Ok(PendingLogin {
        nonce: PendingSecret::new(f.nonce),
        verifier: PendingSecret::new(f.verifier),
        authorization,
    })
}

/// The pending authorization whose fields [`fields`] wrote, bound to
/// `principal`, marked `stale`, and made at `created`, its two columns as
/// kept: a pending authorization with no creation time is undecodable.
pub(crate) fn authorization(
    json: &str,
    principal: Option<PendingPrincipal>,
    stale: bool,
    created: (Option<i64>, Option<i32>),
) -> Result<PendingAuthorization, Undecodable> {
    let f: AuthorizationFields =
        serde_json::from_str(json).map_err(|_| Undecodable("a pending authorization's fields"))?;
    let created = join_opt(created.0, created.1)?
        .ok_or(Undecodable("a pending authorization's creation time"))?;
    Ok(PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new(f.client_id),
            redirect_uri: f.redirect_uri,
            client_state: f.client_state,
            code_challenge: f.code_challenge,
            resource: f.resource,
            scope: f.scope,
        },
        server_issuer: f.server_issuer,
        created,
        principal,
        stale,
        document: f.document.map(|d| ClientDocument {
            client_name: d.client_name,
            redirect_uris: d.redirect_uris,
            refresh_token: d.refresh_token,
        }),
    })
}

/// The row `held` is, of `kind`.
pub(crate) fn row_of(kind: PendingKind, held: Held) -> Result<PendingRow, Undecodable> {
    Ok(match kind {
        PendingKind::Login => PendingRow::Login(login(&held.fields)?),
        PendingKind::Authorization => PendingRow::Authorization(authorization(
            &held.fields,
            held.principal,
            held.stale,
            held.created,
        )?),
    })
}

/// The person kept in a row's `issuer` and `subject`: both `NULL` for no
/// one; one without the other is undecodable.
pub(crate) fn person(
    issuer: Option<Vec<u8>>,
    subject: Option<Vec<u8>>,
) -> Result<Option<PendingPrincipal>, Undecodable> {
    match (issuer, subject) {
        (None, None) => Ok(None),
        (Some(issuer), Some(subject)) => Ok(Some(PendingPrincipal {
            issuer: IssuerId::new(id_text(issuer)?),
            subject: SubjectId::new(id_text(subject)?),
        })),
        _ => Err(Undecodable(
            "a pending authorization's person, half written",
        )),
    }
}
