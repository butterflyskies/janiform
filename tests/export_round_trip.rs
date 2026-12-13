//! The move ADR-0023 D106 proves on: a state made through the handle's
//! flows (a consent, a live code, a tombstone, grants with rotated refresh
//! tokens, a revoked subject, a revoked token, sessions, a rotated ring
//! and a policy set; `tests/common/export.rs`) is exported from memory
//! with the seeds and the sessions, imported into SQLite, exported from
//! it, and, with the `postgres` feature, imported into Postgres and
//! exported again. The bodies are the same bytes, and a refresh token, a
//! session cookie, a revoked access token and a used client assertion made
//! at the start each behave at the end as they did at the start: the
//! assertion's `jti` is refused again while a fresh one is accepted; an
//! access token signed by the source's Retired key still verifies.
//!
//! The Postgres case needs `JANIFORM_POSTGRES_URL`, as
//! `tests/postgres_store.rs` does, and fails without it rather than skip;
//! its schema, `jf_test_` and 16 random hex digits, is left behind for a
//! disposable database.

#![cfg(feature = "sqlite")]

mod common;

use common::authorize::whoami_with;
use common::authorize::ALICE;
use common::export::sqlite::{sqlite_stores, Scratch};
use common::export::{
    assertion_refresh, signs_in, source, split, target, Source, Target, ASSERTION_JTI, JOB,
};
use common::refresh::{refresh, refused, tokens, WEB};
use janiform::{AuditMode, Export, ExportScope};

/// What a move asks for: nothing lost (D106, step 2).
fn everything() -> ExportScope {
    ExportScope::default()
        .with_signing_key_seeds()
        .with_sessions()
}

/// The body of `bytes`, as text, so a difference prints readably.
fn body(bytes: &[u8]) -> String {
    String::from_utf8(split(bytes).1.to_vec()).unwrap()
}

/// The export `bytes` holds the source's used assertion.
fn holds_the_assertion(bytes: &[u8]) {
    let export = Export::decode(bytes).unwrap();
    let assertions = export.contents().grants.as_ref().map(|g| g.assertions);
    assert!(assertions.is_some_and(|n| n > 0), "{assertions:?}");
}

/// At the source, before any export: the revoked access token is refused,
/// the used assertion's `jti` is refused again, and Alice's cookie signs
/// in. Its kept refresh token is not presented,
/// since a refresh rotates it.
async fn as_at_the_start(src: &Source) {
    assert_eq!(whoami_with(&src.s.h, &src.revoked).await, Err(401));
    refused(
        &assertion_refresh(&src.s.h, ASSERTION_JTI).await,
        401,
        "invalid_client",
    );
    assert_eq!(
        signs_in(&src.s.h, &src.cookie).await,
        Some(ALICE.to_string())
    );
    assert_eq!(
        whoami_with(&src.s.h, &src.kept.access)
            .await
            .map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
}

/// At the end of the move, on `t`: the revoked access token is still
/// refused, Alice's cookie still signs in, the access token signed by the
/// now Retired key still verifies, the used assertion's `jti` is refused
/// again while a fresh one authenticates, and the kept refresh token works
/// once.
async fn as_at_the_end(t: &Target, src: &Source) {
    assert_eq!(whoami_with(&t.h, &src.revoked).await, Err(401));
    refused(
        &assertion_refresh(&t.h, ASSERTION_JTI).await,
        401,
        "invalid_client",
    );
    // The control: a fresh `jti` authenticates, and only the unknown
    // refresh token is refused.
    refused(
        &assertion_refresh(&t.h, "export-assertion-jti-2").await,
        400,
        "invalid_grant",
    );
    assert_eq!(signs_in(&t.h, &src.cookie).await, Some(ALICE.to_string()));
    assert_eq!(
        whoami_with(&t.h, &src.kept.access)
            .await
            .map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
    let fresh = tokens(&refresh(&t.h.router, WEB, &src.kept.refresh).await);
    assert_eq!(
        whoami_with(&t.h, &fresh.access).await.map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
}

/// Memory to SQLite: the two bodies are the same bytes, and the tokens and
/// the cookie behave at the SQLite target as at the source.
#[tokio::test]
async fn memory_to_sqlite_keeps_the_body_and_every_token_behaves_as_before() {
    let src = source(AuditMode::DiagnosticOnly).await;
    as_at_the_start(&src).await;
    let first = src
        .s
        .h
        .jf
        .export(&JOB, everything())
        .await
        .unwrap()
        .encode();
    holds_the_assertion(&first);
    let dir = Scratch::new();
    let (_file, stores) = sqlite_stores(&dir).await;
    let lite = target(&src, stores, AuditMode::DiagnosticOnly).await;
    lite.h
        .jf
        .import(&JOB, Export::decode(&first).unwrap())
        .await
        .unwrap();
    let second = lite.h.jf.export(&JOB, everything()).await.unwrap().encode();
    assert_eq!(body(&first), body(&second));
    as_at_the_end(&lite, &src).await;
}

/// Memory to SQLite to Postgres: the three bodies are the same bytes, and
/// the tokens and the cookie behave at the Postgres target as at the
/// source.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn pg_memory_to_sqlite_to_postgres_keeps_the_body_and_every_token_behaves_as_before() {
    use std::sync::Arc;

    use common::export::Stores;
    use janiform::PostgresConfig;

    let url = std::env::var("JANIFORM_POSTGRES_URL").expect(
        "JANIFORM_POSTGRES_URL is not set. The Postgres tests need a database the role may \
         create schemas in; with the `postgres` feature on they fail without one, rather \
         than skip",
    );
    let src = source(AuditMode::DiagnosticOnly).await;
    as_at_the_start(&src).await;
    let first = src
        .s
        .h
        .jf
        .export(&JOB, everything())
        .await
        .unwrap()
        .encode();
    holds_the_assertion(&first);
    let dir = Scratch::new();
    let (_file, stores) = sqlite_stores(&dir).await;
    let lite = target(&src, stores, AuditMode::DiagnosticOnly).await;
    lite.h
        .jf
        .import(&JOB, Export::decode(&first).unwrap())
        .await
        .unwrap();
    let second = lite.h.jf.export(&JOB, everything()).await.unwrap().encode();

    let config = PostgresConfig::new(url)
        .with_schema(format!("jf_test_{:016x}", rand::random::<u64>()))
        .with_max_connections(2);
    let stores = Stores {
        grants: Arc::new(config.grant_store().await.unwrap()),
        keys: Arc::new(config.signing_key_store().await.unwrap()),
        sessions: Arc::new(config.session_store().await.unwrap()),
        policies: Arc::new(config.policy_store().await.unwrap()),
    };
    let pg = target(&src, stores, AuditMode::DiagnosticOnly).await;
    pg.h.jf
        .import(&JOB, Export::decode(&second).unwrap())
        .await
        .unwrap();
    let third = pg.h.jf.export(&JOB, everything()).await.unwrap().encode();
    assert_eq!(body(&first), body(&second));
    assert_eq!(body(&second), body(&third));
    as_at_the_end(&pg, &src).await;
}
