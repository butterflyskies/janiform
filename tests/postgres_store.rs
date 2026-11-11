//! The Postgres stores (#25 increment 6; D30), against a real database:
//!
//! - `PostgresGrantStore` passes `grant_store_contract`, every case, the
//!   restart case included (invariants 10, 11, 20, 21, 23, 30, 31, 43, 45,
//!   46, 51, 52 and 55, the store halves), each handle on a pool of its
//!   own, as two instances of a host hold it; and passes it again on
//!   connections whose session defaults are hostile (serializable,
//!   read-only, an empty `search_path`, a 1 ms lock timeout), so no answer
//!   depends on them (56);
//! - `PostgresSigningKeyStore` passes `signing_key_store_contract`, the
//!   restart case included (10, 52);
//! - `migrate` makes the schema once and a second call changes nothing and
//!   drops nothing; a store refuses a schema never migrated, and one at a
//!   version it does not know, which `migrate` leaves as it is (O4);
//! - a statement that fails, a dropped table or a lock held past the lock
//!   timeout, is an error naming the operation and the SQLSTATE, never an
//!   answer, and carries no value of the call (53, 54).
//!
//! Each case gets a schema of its own, `jf_test_` and 16 random hex
//! digits, made by `migrate`; the schemas are left behind, for a
//! disposable database. These tests need `JANIFORM_POSTGRES_URL`, a URL
//! of a database the role may create schemas in. With the `postgres`
//! feature on and the variable unset they fail, and say so: they are
//! never skipped, as the Dex tests are not. A nextest test group
//! (`.config/nextest.toml`) runs at most two of them at once.

#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    grant_store_contract, signing_key_store_contract, ClientId, ContractCaps, ContractRun,
    ContractStores, GrantStore, InstanceId, IssuanceBucket, IssuanceLimit, IssuanceShare, IssuerId,
    PostgresConfig, PostgresError, SigningKeyStore, SubjectId,
};

/// The caps the contract runs the grant store with: small, so filling one
/// is a few round trips.
const CAPS: ContractCaps = ContractCaps {
    codes_per_client: 6,
    codes_per_principal: 3,
    codes_per_principal_total: 4,
    grants: 5,
};

fn url() -> String {
    std::env::var("JANIFORM_POSTGRES_URL").expect(
        "JANIFORM_POSTGRES_URL is not set. The Postgres tests need a database the role may \
         create schemas in, for example \
         postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable; with the \
         `postgres` feature on they fail without one, rather than skip",
    )
}

/// A schema name no other case uses.
fn fresh_schema() -> String {
    format!("jf_test_{:016x}", rand::random::<u64>())
}

/// `url` with `options` added to its query: session defaults every
/// connection starts with.
fn with_options(url: &str, options: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    let encoded: String = options
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    format!("{url}{sep}options={encoded}")
}

/// A fresh schema at `url`, migrated.
async fn migrated(url: &str) -> Result<PostgresConfig, PostgresError> {
    let config = PostgresConfig::new(url)
        .with_schema(fresh_schema())
        .with_max_connections(2);
    config.migrate().await?;
    Ok(config)
}

/// Two grant stores on `config`, each its own pool, with [`CAPS`].
async fn two_grant_stores(
    config: &PostgresConfig,
) -> Result<[Arc<dyn GrantStore>; 2], PostgresError> {
    let mut handles = Vec::new();
    for _ in 0..2 {
        let store = config
            .grant_store()
            .await?
            .with_caps(CAPS.codes_per_client, CAPS.grants)
            .with_principal_code_cap(CAPS.codes_per_principal)
            .with_principal_total_code_cap(CAPS.codes_per_principal_total);
        handles.push(Arc::new(store) as Arc<dyn GrantStore>);
    }
    let [a, b]: [Arc<dyn GrantStore>; 2] = handles.try_into().ok().expect("two handles");
    Ok([a, b])
}

async fn open_grants(url: String) -> Result<ContractStores<dyn GrantStore>, PostgresError> {
    let config = migrated(&url).await?;
    let handles = two_grant_stores(&config).await?;
    Ok(ContractStores::new(handles)
        .with_reopen(move || async move { two_grant_stores(&config).await }))
}

async fn two_key_stores(
    config: &PostgresConfig,
) -> Result<[Arc<dyn SigningKeyStore>; 2], PostgresError> {
    let a: Arc<dyn SigningKeyStore> = Arc::new(config.signing_key_store().await?);
    let b: Arc<dyn SigningKeyStore> = Arc::new(config.signing_key_store().await?);
    Ok([a, b])
}

async fn open_keys(url: String) -> Result<ContractStores<dyn SigningKeyStore>, PostgresError> {
    let config = migrated(&url).await?;
    let handles = two_key_stores(&config).await?;
    Ok(ContractStores::new(handles)
        .with_reopen(move || async move { two_key_stores(&config).await }))
}

/// The grant store passes every case of the contract, the restart case
/// included.
#[tokio::test]
async fn the_postgres_grant_store_passes_the_host_contract() {
    let url = url();
    let got = grant_store_contract(|| open_grants(url.clone()), CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// No answer depends on the connections' session defaults (invariant 56):
/// each call sets its isolation level, read-write, its timeouts and its
/// `search_path` for its own transaction. Without that, read-only would
/// fail every write, and serializable would answer races with
/// serialization failures.
#[tokio::test]
async fn the_contract_passes_whatever_the_connections_session_defaults() {
    let url = with_options(
        &url(),
        "-c default_transaction_isolation=serializable -c default_transaction_read_only=on \
         -c search_path=nowhere -c lock_timeout=1",
    );
    let got = grant_store_contract(|| open_grants(url.clone()), CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The key store passes every case of its contract, the restart case
/// included.
#[tokio::test]
async fn the_postgres_key_store_passes_the_key_store_contract() {
    let url = url();
    let got = signing_key_store_contract(|| open_keys(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// A second `migrate` changes nothing and drops nothing (O4).
#[tokio::test]
async fn migrate_again_keeps_what_the_store_holds() {
    let config = migrated(&url()).await.unwrap();
    let store = config.grant_store().await.unwrap();
    let (issuer, subject, client) = (
        IssuerId::new("https://idp.test"),
        SubjectId::new("alice"),
        ClientId::new("c"),
    );
    let scope = vec!["notes:read".to_string()];
    store
        .put_consent(&issuer, &subject, &client, "https://app.test/mcp", &scope)
        .await
        .unwrap();
    config.migrate().await.unwrap();
    let again = config.grant_store().await.unwrap();
    assert_eq!(
        again
            .consent(&issuer, &subject, &client, "https://app.test/mcp")
            .await
            .unwrap(),
        Some(scope)
    );
}

/// A store never connects to a schema `migrate` has not made (O4): the
/// host runs it at deploy, and connect never does.
#[tokio::test]
async fn a_store_refuses_a_schema_never_migrated() {
    let config = PostgresConfig::new(url()).with_schema(fresh_schema());
    let got = config.grant_store().await.unwrap_err();
    assert!(matches!(got, PostgresError::NotMigrated { .. }), "{got:?}");
    let got = config.signing_key_store().await.unwrap_err();
    assert!(matches!(got, PostgresError::NotMigrated { .. }), "{got:?}");
}

/// A schema at a version this janiform does not know is refused by every
/// store and by `migrate`, which leaves it as it is (O4).
#[tokio::test]
async fn a_schema_at_an_unknown_version_is_refused_and_left_alone() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE \"{schema}\".schema_version SET version = 2"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    for got in [
        config.grant_store().await.map(|_| ()).unwrap_err(),
        config.signing_key_store().await.map(|_| ()).unwrap_err(),
        config.migrate().await.unwrap_err(),
    ] {
        assert!(
            matches!(got, PostgresError::UnknownVersion { found: 2, .. }),
            "{got:?}"
        );
    }
    let version: i32 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT version FROM \"{schema}\".schema_version"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(version, 2, "migrate left the unknown version as it was");
}

/// A statement that fails is an error, never an answer (53), and the
/// error names the operation and the SQLSTATE, not the call's values or
/// the server's text (54).
#[tokio::test]
async fn a_failed_statement_is_an_error_carrying_no_value() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let store = config.grant_store().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TABLE \"{schema}\".assertions"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    let jti = "jti-that-must-not-be-logged";
    let got = store
        .use_assertion(
            &ClientId::new("client-x"),
            jti,
            at(2_000_000_060),
            at(2_000_000_000),
        )
        .await;
    let e = got.expect_err("a dropped table is an error, not Fresh or Replayed");
    let shown = format!(
        "{e} {:?}",
        std::error::Error::source(&e).map(|s| s.to_string())
    );
    assert!(shown.contains("use_assertion"), "{shown}");
    assert!(shown.contains("SQLSTATE 42P01"), "{shown}");
    assert!(
        !shown.contains(jti) && !shown.contains("client-x"),
        "{shown}"
    );
    assert!(!shown.contains("assertions"), "the server's text: {shown}");
}

/// A call that waits on a lock past the lock timeout fails, and is not
/// answered as a charge or a refusal (53).
#[tokio::test]
async fn a_lock_held_past_the_timeout_is_an_error() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url)
        .with_schema(&schema)
        .with_lock_timeout(Duration::from_millis(200));
    config.migrate().await.unwrap();
    let store = config.grant_store().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let mut held = conn.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM \"{schema}\".issuance WHERE id = 1 FOR UPDATE"
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let b = IssuanceBucket {
        capacity: 4,
        interval: Duration::from_secs(1),
    };
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let got = store
        .charge_issuance(
            &IssuanceShare::Client(ClientId::new("c")),
            &limit,
            &InstanceId::new("i"),
            at(2_000_000_000),
        )
        .await;
    let e = got.expect_err("a lock timeout is an error, not Charged or Exhausted");
    assert!(e.to_string().contains("SQLSTATE 55P03"), "{e}");
    held.rollback().await.unwrap();
    // And the store answers once the lock is free.
    let got = store
        .charge_issuance(
            &IssuanceShare::Client(ClientId::new("c")),
            &limit,
            &InstanceId::new("i"),
            at(2_000_000_000),
        )
        .await
        .unwrap();
    assert_eq!(got, janiform::IssuanceCharge::Charged);
}
