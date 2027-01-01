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
//! An export carries no workspaces, so a SQL database that holds one refuses
//! it, asked through each of its four stores alone, until the scope says
//! `without_workspaces`; a deleted workspace refuses it too, and a database
//! with none doesn't. The rows are written with SQL, since the table is there
//! without the feature `workspaces`; with it, a workspace is made and deleted
//! through the store as well. Mutants, each seen to fail: any one SQLite
//! store left on the trait's default answer, a question that skips deleted
//! workspaces, and the session store asked only when the sessions are in the
//! scope.
//!
//! The Postgres cases need `JANIFORM_POSTGRES_URL`, as
//! `tests/postgres_store.rs` does, and fail without it rather than skip;
//! each one's schema, `jf_test_` and 16 random hex digits, is left behind for
//! a disposable database.

#![cfg(feature = "sqlite")]

mod common;

use common::authorize::whoami_with;
use common::authorize::ALICE;
use common::export::sqlite::{sqlite_stores, sqlite_stores_at, Scratch};
use common::export::{
    assertion_refresh, memory_stores, signs_in, source, split, target, Source, Stores, Target,
    ASSERTION_JTI, JOB,
};
use common::refresh::{refresh, refused, tokens, WEB};
use janiform::{AuditMode, Export, ExportError, ExportScope};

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

#[cfg(feature = "postgres")]
fn pg_url() -> String {
    std::env::var("JANIFORM_POSTGRES_URL").expect(
        "JANIFORM_POSTGRES_URL is not set. The Postgres tests need a database the role may \
         create schemas in; with the `postgres` feature on they fail without one, rather \
         than skip",
    )
}

/// The four stores of `config`'s schema.
#[cfg(feature = "postgres")]
async fn pg_stores(config: &janiform::PostgresConfig) -> Stores {
    use std::sync::Arc;

    Stores {
        grants: Arc::new(config.grant_store().await.unwrap()),
        keys: Arc::new(config.signing_key_store().await.unwrap()),
        sessions: Arc::new(config.session_store().await.unwrap()),
        policies: Arc::new(config.policy_store().await.unwrap()),
    }
}

/// Memory to SQLite to Postgres: the three bodies are the same bytes, and
/// the tokens and the cookie behave at the Postgres target as at the
/// source.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn pg_memory_to_sqlite_to_postgres_keeps_the_body_and_every_token_behaves_as_before() {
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

    let (config, _) = pg_config();
    let pg = target(&src, pg_stores(&config).await, AuditMode::DiagnosticOnly).await;
    pg.h.jf
        .import(&JOB, Export::decode(&second).unwrap())
        .await
        .unwrap();
    let third = pg.h.jf.export(&JOB, everything()).await.unwrap().encode();
    assert_eq!(body(&first), body(&second));
    assert_eq!(body(&second), body(&third));
    as_at_the_end(&pg, &src).await;
}

/// A handle's four stores with one of `on` among them and memory stores for
/// the rest, once for each of the four, by name.
fn each_alone(on: &Stores) -> [(&'static str, Stores); 4] {
    [
        (
            "grants",
            Stores {
                grants: on.grants.clone(),
                ..memory_stores()
            },
        ),
        (
            "keys",
            Stores {
                keys: on.keys.clone(),
                ..memory_stores()
            },
        ),
        (
            "sessions",
            Stores {
                sessions: on.sessions.clone(),
                ..memory_stores()
            },
        ),
        (
            "policies",
            Stores {
                policies: on.policies.clone(),
                ..memory_stores()
            },
        ),
    ]
}

/// Each store of `on`, alone on a handle, refuses an export whose scope asks
/// for nothing, the sessions left out, and lets one through that asks for
/// `without_workspaces`.
async fn each_store_refuses(src: &Source, on: &Stores) {
    for (name, stores) in each_alone(on) {
        let t = target(src, stores, AuditMode::DiagnosticOnly).await;
        let got = t.h.jf.export(&JOB, ExportScope::default()).await;
        assert!(
            matches!(got, Err(ExportError::WorkspacesLeftOut)),
            "{name}: {got:?}"
        );
        let asked = ExportScope::default().without_workspaces();
        let got = t.h.jf.export(&JOB, asked).await;
        assert!(got.is_ok(), "{name}: {got:?}");
    }
}

/// Each store of `on`, alone on a handle, lets an export through whose scope
/// asks for nothing.
async fn each_store_exports(src: &Source, on: &Stores) {
    for (name, stores) in each_alone(on) {
        let t = target(src, stores, AuditMode::DiagnosticOnly).await;
        let got = t.h.jf.export(&JOB, ExportScope::default()).await;
        assert!(got.is_ok(), "{name}: {got:?}");
    }
}

/// Runs `sql` on the SQLite file at `path`, which no store holds.
async fn run_on_file(path: &std::path::Path, sql: &'static str) {
    use sqlx::{ConnectOptions as _, Connection as _};
    let mut conn = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .connect()
        .await
        .unwrap();
    sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
    conn.close().await.unwrap();
}

/// A new SQLite file exports with no word about workspaces; with one in it,
/// each of its stores alone refuses, until asked to leave it out.
#[tokio::test]
async fn a_sqlite_file_refuses_an_export_once_it_holds_a_workspace() {
    let src = source(AuditMode::DiagnosticOnly).await;
    let dir = Scratch::new();
    let path = dir.0.join("one.db");
    let (file, stores) = sqlite_stores_at(&path).await;
    each_store_exports(&src, &stores).await;
    file.close().await.unwrap();
    run_on_file(
        &path,
        "INSERT INTO workspaces (id_h, id, name, title) VALUES (x'01', x'77', 'choir', x'43')",
    )
    .await;
    let (_file, stores) = sqlite_stores_at(&path).await;
    each_store_refuses(&src, &stores).await;
}

/// A deleted workspace, a row with no title, refuses an export as a live
/// one does: its history and its spent name would be left out too.
#[tokio::test]
async fn a_deleted_workspace_in_a_sqlite_file_still_refuses_an_export() {
    let src = source(AuditMode::DiagnosticOnly).await;
    let dir = Scratch::new();
    let path = dir.0.join("one.db");
    let (file, _) = sqlite_stores_at(&path).await;
    file.close().await.unwrap();
    run_on_file(
        &path,
        "INSERT INTO workspaces (id_h, id, name, title) VALUES (x'01', x'77', 'choir', NULL)",
    )
    .await;
    let (_file, stores) = sqlite_stores_at(&path).await;
    each_store_refuses(&src, &stores).await;
}

/// A handle with no authorization server asks the stores it does hold: with
/// its sessions, or its policies, in a file that holds a workspace, and the
/// sessions left out of the scope, it refuses.
#[tokio::test]
async fn a_handle_with_no_authorization_server_refuses_over_its_sessions_or_its_policies() {
    use janiform::{Config, Janiform, ProviderConfig};

    let dir = Scratch::new();
    let path = dir.0.join("one.db");
    let (file, _) = sqlite_stores_at(&path).await;
    file.close().await.unwrap();
    run_on_file(
        &path,
        "INSERT INTO workspaces (id_h, id, name, title) VALUES (x'01', x'77', 'choir', x'43')",
    )
    .await;
    let (_file, on) = sqlite_stores_at(&path).await;
    let handle = |sessions| {
        Janiform::new(
            Config {
                provider: ProviderConfig::new("https://idp.test", "app", "https://app.test/cb"),
                session_ttl: std::time::Duration::from_secs(3600),
            },
            sessions,
            AuditMode::DiagnosticOnly,
        )
        .unwrap()
    };
    let cases = [
        ("sessions", handle(on.sessions)),
        (
            "policies",
            handle(memory_stores().sessions).with_policies(on.policies),
        ),
    ];
    for (name, jf) in cases {
        let got = jf.export(&JOB, ExportScope::default()).await;
        assert!(
            matches!(got, Err(ExportError::WorkspacesLeftOut)),
            "{name}: {got:?}"
        );
    }
}

/// Makes a workspace through `workspaces`, and then deletes it: each of
/// `on`, the stores of the same database, refuses an export after either.
#[cfg(feature = "workspaces")]
async fn made_then_deleted(src: &Source, on: &Stores, workspaces: &dyn janiform::WorkspaceStore) {
    use janiform::{
        IssuerId, NewWorkspace, SubjectId, Workspace, WorkspaceCreate, WorkspaceDelete,
        WorkspaceId, WorkspaceName, WorkspacePerson,
    };
    let new = NewWorkspace {
        workspace: Workspace {
            id: WorkspaceId::new("w"),
            name: WorkspaceName::new("choir").unwrap(),
            title: "Choir".into(),
        },
        manager: WorkspacePerson {
            issuer: IssuerId::new("https://idp.test"),
            subject: SubjectId::new("alice"),
        },
        roles: Default::default(),
        label: "Alice".into(),
    };
    let made = workspaces.create(new, JOB).await.unwrap();
    assert_eq!(made, WorkspaceCreate::Created);
    each_store_refuses(src, on).await;
    let gone = workspaces.delete(WorkspaceId::new("w"), JOB).await.unwrap();
    assert_eq!(gone, WorkspaceDelete::Deleted);
    each_store_refuses(src, on).await;
}

/// The same through the SQLite workspace store itself: one it made refuses,
/// and still does once it has deleted it.
#[cfg(feature = "workspaces")]
#[tokio::test]
async fn a_workspace_made_and_deleted_through_the_sqlite_store_refuses_an_export() {
    let src = source(AuditMode::DiagnosticOnly).await;
    let dir = Scratch::new();
    let (file, stores) = sqlite_stores(&dir).await;
    made_then_deleted(&src, &stores, &file.workspace_store()).await;
}

/// A schema of its own on the test database, and its name.
#[cfg(feature = "postgres")]
fn pg_config() -> (janiform::PostgresConfig, String) {
    let schema = format!("jf_test_{:016x}", rand::random::<u64>());
    let config = janiform::PostgresConfig::new(pg_url())
        .with_schema(schema.clone())
        .with_max_connections(2);
    (config, schema)
}

/// Writes the row of a workspace named `choir` in `schema`, with `title`.
#[cfg(feature = "postgres")]
async fn pg_workspace(schema: &str, title: Option<&[u8]>) {
    use sqlx::Connection as _;
    let mut conn = sqlx::PgConnection::connect(&pg_url()).await.unwrap();
    let sql = format!(
        "INSERT INTO {schema}.workspaces (id_h, id, name, title) VALUES ($1, $2, 'choir', $3)"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind([1u8].as_slice())
        .bind(b"w".as_slice())
        .bind(title)
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

/// A new Postgres schema exports with no word about workspaces; with one in
/// it, each of its stores alone refuses, until asked to leave it out.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn pg_a_schema_refuses_an_export_once_it_holds_a_workspace() {
    let src = source(AuditMode::DiagnosticOnly).await;
    let (config, schema) = pg_config();
    let stores = pg_stores(&config).await;
    each_store_exports(&src, &stores).await;
    pg_workspace(&schema, Some(b"Choir")).await;
    each_store_refuses(&src, &stores).await;
}

/// A deleted workspace, a row with no title, refuses an export from
/// Postgres as a live one does.
#[cfg(feature = "postgres")]
#[tokio::test]
async fn pg_a_deleted_workspace_still_refuses_an_export() {
    let src = source(AuditMode::DiagnosticOnly).await;
    let (config, schema) = pg_config();
    let stores = pg_stores(&config).await;
    pg_workspace(&schema, None).await;
    each_store_refuses(&src, &stores).await;
}

/// The same through the Postgres workspace store itself: one it made
/// refuses, and still does once it has deleted it.
#[cfg(all(feature = "postgres", feature = "workspaces"))]
#[tokio::test]
async fn pg_a_workspace_made_and_deleted_through_the_store_refuses_an_export() {
    let src = source(AuditMode::DiagnosticOnly).await;
    let (config, _) = pg_config();
    let stores = pg_stores(&config).await;
    let workspaces = config.workspace_store().await.unwrap();
    made_then_deleted(&src, &stores, &workspaces).await;
}
