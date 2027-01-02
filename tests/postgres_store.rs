//! The Postgres stores (#25 increment 6; D30), against a real database:
//!
//! - `PostgresGrantStore` passes `grant_store_contract`, every case, the
//!   restart case included (invariants 10, 11, 20, 21, 23, 30, 31, 43, 45,
//!   46, 51, 52 and 55, the store halves), each handle on a pool of its
//!   own, as two instances of a host hold it; and passes it again on
//!   connections whose session defaults are hostile (serializable,
//!   read-only, a `search_path` whose first schema shadows the catalog
//!   functions janiform calls, a 1 ms lock timeout), so no answer
//!   depends on them (56);
//! - `PostgresSigningKeyStore` passes `signing_key_store_contract`, the
//!   restart case included (10, 52), and again with those functions
//!   shadowed;
//! - `PostgresSessionStore` passes `session_store_contract` and
//!   `PostgresPolicyStore` passes `policy_store_contract`, the restart
//!   cases included, each handle on a pool of its own (8, 52, 55; ADR-0021
//!   D90), and again with the catalog functions shadowed; a fresh
//!   schema's policy store answers `Empty`; the `sessions` table has the
//!   columns it should and is keyed by the session's digest (D92); a
//!   probe gates the replacements through its own store only, and four
//!   replacements held behind the row's lock each move the generation
//!   (ADR-0022 D97, D98);
//! - `PostgresPendingStore` passes `pending_store_contract`, the restart
//!   case included, each handle on a pool of its own; two `put`s on two
//!   connections at the cap minus one add one row and answer one
//!   `AtCapacity`, and two `take`s of one row give it to one, each race
//!   run 200 times (ADR-0024 Q1, Q4); its model run, which needs the test
//!   clock, is in `src/postgres.rs`;
//! - with the feature `workspaces`, `PostgresWorkspaceStore` passes
//!   `workspace_store_contract`, the restart case included, each handle on a
//!   pool of its own, and again on hostile session defaults (ADR-0030 D127);
//!   what needs the test clock is in `src/postgres/tests/workspaces.rs`;
//! - a schema that holds no janiform table, or is not there, is given the
//!   schema at this version by the first store that connects, which logs
//!   it once, and a schema of the host's own tables keeps them; stores
//!   connecting at once, beside a `migrate`, all succeed and make it once;
//!   a role that may not create the tables is told so and nothing is made;
//!   a schema holding janiform tables and no version is refused by every
//!   store and by `migrate` (ADR-0021 D91);
//! - `migrate` makes the schema once, recording its version and floor, and
//!   a second call changes nothing and drops nothing; a store refuses a
//!   schema behind it until `migrate` brings it up, and one whose floor is
//!   above it, which `migrate` leaves as it is; and runs on a newer schema
//!   whose floor it is not below (O4; ADR-0021 D91); concurrent `migrate`
//!   calls all succeed and record one version;
//! - a statement that fails, a dropped table or a lock held past the lock
//!   timeout, is an error naming the operation and the SQLSTATE, never an
//!   answer, and carries no value of the call (53, 54);
//! - a step that fails after its first write leaves the state as it was
//!   before the step, and the same call succeeds once nothing refuses it
//!   (53); so does a call whose backend is terminated, or whose future is
//!   dropped, after its first write (53);
//! - a call that is a deadlock's victim is run again, and succeeds;
//! - `subjects` and `consents` keep no person's id in the clear;
//! - a value too large to write has the code `OutOfRange`, and a stored row
//!   that can't be read `Undecodable`.
//!
//! Each case gets a schema of its own, `jf_test_` and 16 random hex
//! digits, made by `migrate` or a store's first connect. A contract drops
//! the schemas of its earlier cases as it goes; the others are left behind,
//! for a disposable database. These tests need
//! `JANIFORM_POSTGRES_URL`, a URL of a database the role may create
//! schemas in, as a role that may also create roles: the case of a role
//! that may not create the tables makes one, and drops it. With the `postgres`
//! feature on and the variable unset they fail, and say so: they are
//! never skipped, as the Dex tests are not. A nextest test group
//! (`.config/nextest.toml`) runs at most two of them at once.

#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    grant_store_contract, pending_store_contract, policy_store_contract, session_store_contract,
    signing_key_store_contract, AuthorizationRequest, ClientId, CodePut, CodeRecord, CodeTake,
    ContractCaps, ContractRun, ContractStores, GrantActivation, GrantExport, GrantId, GrantStore,
    InstanceId, IssuanceBucket, IssuanceLimit, IssuanceShare, IssuerId, PendingAuthorization,
    PendingBind, PendingContractCaps, PendingKey, PendingKind, PendingLogin, PendingMark,
    PendingPrincipal, PendingPut, PendingRow, PendingSecret, PendingStore, PendingTake, Policies,
    PolicyStore, PolicyStoreError, PostgresCode, PostgresConfig, PostgresError, Principal,
    RefreshIssue, RefreshRotation, ReplaceError, SessionDigest, SessionId, SessionRecord,
    SessionStore, SigningKeyStore, SubjectDigest, SubjectGeneration, SubjectId, TokenDigest,
};

#[path = "common/case_schemas.rs"]
mod case_schemas;
#[path = "common/give_way.rs"]
mod give_way;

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
    migrated_as(url, &fresh_schema()).await
}

async fn migrated_as(url: &str, schema: &str) -> Result<PostgresConfig, PostgresError> {
    let config = PostgresConfig::new(url)
        .with_schema(schema)
        .with_max_connections(2);
    config.migrate().await?;
    Ok(config)
}

/// A fresh schema at `url`, migrated, for a contract's next case. Drops the
/// schemas of the cases before it.
async fn migrated_for_case(url: &str) -> Result<PostgresConfig, PostgresError> {
    let schema = fresh_schema();
    // At the plain URL: `url` may make every transaction read-only.
    case_schemas::opened(&self::url(), &schema).await;
    migrated_as(url, &schema).await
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
    let config = migrated_for_case(&url).await?;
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
    let config = migrated_for_case(&url).await?;
    let handles = two_key_stores(&config).await?;
    Ok(ContractStores::new(handles)
        .with_reopen(move || async move { two_key_stores(&config).await }))
}

async fn two_session_stores(
    config: &PostgresConfig,
) -> Result<[Arc<dyn SessionStore>; 2], PostgresError> {
    let a: Arc<dyn SessionStore> = Arc::new(config.session_store().await?);
    let b: Arc<dyn SessionStore> = Arc::new(config.session_store().await?);
    Ok([a, b])
}

async fn open_sessions(url: String) -> Result<ContractStores<dyn SessionStore>, PostgresError> {
    let config = migrated_for_case(&url).await?;
    let handles = two_session_stores(&config).await?;
    Ok(ContractStores::new(handles)
        .with_reopen(move || async move { two_session_stores(&config).await }))
}

async fn two_policy_stores(
    config: &PostgresConfig,
) -> Result<[Arc<dyn PolicyStore>; 2], PostgresError> {
    let a: Arc<dyn PolicyStore> = Arc::new(config.policy_store().await?);
    let b: Arc<dyn PolicyStore> = Arc::new(config.policy_store().await?);
    Ok([a, b])
}

async fn open_policies(url: String) -> Result<ContractStores<dyn PolicyStore>, PostgresError> {
    let config = migrated_for_case(&url).await?;
    let handles = two_policy_stores(&config).await?;
    Ok(ContractStores::new(handles)
        .with_reopen(move || async move { two_policy_stores(&config).await }))
}

/// The caps the pending store is opened with, and the contract told, as
/// `tests/pending_store_contract.rs` runs the memory store.
const PENDING_CAPS: PendingContractCaps = PendingContractCaps {
    logins: 3,
    authorizations: 4,
};

/// Two pending stores on `config`, each its own pool, with [`PENDING_CAPS`].
async fn two_pending_stores(
    config: &PostgresConfig,
) -> Result<[Arc<dyn PendingStore>; 2], PostgresError> {
    let one = || async {
        Ok::<_, PostgresError>(Arc::new(
            config
                .pending_store()
                .await?
                .with_caps(PENDING_CAPS.logins, PENDING_CAPS.authorizations),
        ) as Arc<dyn PendingStore>)
    };
    Ok([one().await?, one().await?])
}

async fn open_pending(url: String) -> Result<ContractStores<dyn PendingStore>, PostgresError> {
    let config = migrated_for_case(&url).await?;
    let handles = two_pending_stores(&config).await?;
    Ok(ContractStores::new(handles)
        .with_reopen(move || async move { two_pending_stores(&config).await }))
}

/// The session store passes every case of its contract, the restart case
/// included.
#[tokio::test]
async fn the_postgres_session_store_passes_the_session_store_contract() {
    let url = url();
    let got = session_store_contract(|| open_sessions(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The policy store passes every case of its contract, the restart case
/// included.
#[tokio::test]
async fn the_postgres_policy_store_passes_the_policy_store_contract() {
    let url = url();
    let got = policy_store_contract(|| open_policies(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The session and policy stores run with a schema ahead of `pg_catalog`
/// that shadows every catalog function janiform calls
/// ([`shadowing_schema`]): each call is resolved in `pg_catalog`
/// (invariant 56).
#[tokio::test]
async fn the_session_and_policy_stores_pass_with_catalog_functions_shadowed() {
    let plain = url();
    let shadow = shadowing_schema(&plain).await;
    let url = with_options(&plain, &format!("-c search_path={shadow},pg_catalog"));
    let got = session_store_contract(|| open_sessions(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    let got = policy_store_contract(|| open_policies(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// A fresh schema's policy store holds nothing, and says so, so a check
/// reading it makes no decision; a set put in force through one store is
/// read through another, on its own pool.
#[tokio::test]
async fn a_fresh_policy_store_is_empty_until_a_set_is_put_in_force() {
    let config = migrated(&url()).await.unwrap();
    let [a, b] = two_policy_stores(&config).await.unwrap();
    let got = b.current().await;
    assert!(matches!(got, Err(PolicyStoreError::Empty)), "{got:?}");
    let schema =
        "entity Doc; action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };";
    let set = Policies::parse("permit(principal, action, resource);", schema).unwrap();
    a.replace(set).await.unwrap();
    assert_eq!(
        b.current().await.unwrap().policy_source(),
        "permit(principal, action, resource);"
    );
}

/// The grant store passes every case of the contract, the restart case
/// included.
#[tokio::test]
async fn the_postgres_grant_store_passes_the_host_contract() {
    let url = url();
    let got = grant_store_contract(|| open_grants(url.clone()), CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// A schema of its own, `jf_shadow_` and 16 random hex digits, holding a
/// function of each name and signature janiform calls from `pg_catalog`,
/// each of which raises: put ahead of `pg_catalog` in a role's
/// `search_path`, it shadows them (the CVE-2018-1058 class). Answers its
/// name.
async fn shadowing_schema(url: &str) -> String {
    use sqlx::Connection as _;
    let name = format!("jf_shadow_{:016x}", rand::random::<u64>());
    let mut conn = sqlx::PgConnection::connect(url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{name}\";
         CREATE FUNCTION \"{name}\".set_config(text, text, boolean) RETURNS text \
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'shadowed set_config'; END $$;
         CREATE FUNCTION \"{name}\".pg_advisory_xact_lock(bigint) RETURNS void \
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'shadowed pg_advisory_xact_lock'; END $$;
         CREATE FUNCTION \"{name}\".to_regclass(text) RETURNS regclass \
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'shadowed to_regclass'; END $$;"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    name
}

/// No answer depends on the connections' session defaults (invariant 56):
/// each call sets its isolation level, read-write, its timeouts and its
/// `search_path` for its own transaction. Without that, read-only would
/// fail every write, and serializable would answer races with
/// serialization failures. The `search_path` puts first a schema whose
/// `set_config`, `pg_advisory_xact_lock` and `to_regclass` raise
/// ([`shadowing_schema`]), so a call, or `migrate`, that resolved one of
/// them through it would fail. A raw connection on the same URL shows
/// first that each default reached the server.
#[tokio::test]
async fn the_contract_passes_whatever_the_connections_session_defaults() {
    use sqlx::Connection as _;
    let plain = url();
    let shadow = shadowing_schema(&plain).await;
    let url = with_options(
        &plain,
        &format!(
            "-c default_transaction_isolation=serializable -c default_transaction_read_only=on \
             -c search_path={shadow},pg_catalog -c lock_timeout=1"
        ),
    );
    // The defaults reach the server: a raw connection on the same URL
    // starts with each.
    let mut raw = sqlx::PgConnection::connect(&url).await.unwrap();
    let shown: (String, String, String, String) = sqlx::query_as(
        "SELECT pg_catalog.current_setting('default_transaction_isolation'), \
         pg_catalog.current_setting('default_transaction_read_only'), \
         pg_catalog.current_setting('search_path'), \
         pg_catalog.current_setting('lock_timeout')",
    )
    .fetch_one(&mut raw)
    .await
    .unwrap();
    let path: Vec<&str> = shown.2.split(',').map(str::trim).collect();
    assert_eq!(
        (shown.0.as_str(), shown.1.as_str(), path, shown.3.as_str()),
        (
            "serializable",
            "on",
            vec![shadow.as_str(), "pg_catalog"],
            "1ms"
        ),
        "{shown:?}"
    );
    let got = grant_store_contract(|| open_grants(url.clone()), CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The key store, and `migrate`, run with a schema ahead of `pg_catalog`
/// that shadows every catalog function janiform calls
/// ([`shadowing_schema`]): each call is resolved in `pg_catalog`.
#[tokio::test]
async fn the_key_store_passes_with_catalog_functions_shadowed() {
    let plain = url();
    let shadow = shadowing_schema(&plain).await;
    let url = with_options(&plain, &format!("-c search_path={shadow},pg_catalog"));
    let got = signing_key_store_contract(|| open_keys(url.clone())).await;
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

/// Every field of every event this thread's subscriber sees, as text.
#[derive(Clone, Default)]
struct Logged(Arc<std::sync::Mutex<String>>);

impl tracing::field::Visit for Logged {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let mut text = self.0.lock().unwrap();
        text.push_str(&format!("{}={value:?}\n", field.name()));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logged {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        event.record(&mut self.clone());
    }
}

impl Logged {
    /// How many times the store logged that it created itself.
    fn creations(&self) -> usize {
        self.text().matches("created a new Postgres store").count()
    }

    fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }
}

/// `logged` as this thread's subscriber, with a global registry set too,
/// so no callsite's interest is cached as never by a thread with no
/// subscriber. A second global set fails, and is ignored.
fn capture(logged: &Logged) -> tracing::subscriber::DefaultGuard {
    use tracing_subscriber::layer::SubscriberExt as _;
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()))
}

/// Whether `schema` holds a table named `table`.
async fn has_table(conn: &mut sqlx::PgConnection, schema: &str, table: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_tables \
         WHERE schemaname = $1 AND tablename = $2)",
    )
    .bind(schema)
    .bind(table)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// A schema that does not exist yet is created by the first store that
/// connects to it, at this janiform's version and its floor, 5, and the
/// store logs one line naming the schema and the version it made; the
/// store then works, every other store connects onto the same schema
/// without making it again or logging, and `migrate` finds nothing to do
/// (ADR-0021 D91).
#[tokio::test]
async fn a_schema_not_there_is_created_at_first_connect_and_logged_once() {
    use sqlx::Connection as _;
    let logged = Logged::default();
    let _guard = capture(&logged);
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    let store = config.grant_store().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let code = janiform::POSTGRES_SCHEMA_VERSION;
    assert_eq!(recorded(&mut conn, &schema).await, (code, 5));
    let text = logged.text();
    assert_eq!(logged.creations(), 1, "{text}");
    assert!(text.contains(&schema), "{text}");
    assert!(text.contains(&format!("version={code}")), "{text}");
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
    config.signing_key_store().await.unwrap();
    config.session_store().await.unwrap();
    let got = config.policy_store().await.unwrap().current().await;
    assert!(matches!(got, Err(PolicyStoreError::Empty)), "{got:?}");
    config.migrate().await.unwrap();
    assert_eq!(recorded(&mut conn, &schema).await, (code, 5));
    assert_eq!(
        config
            .grant_store()
            .await
            .unwrap()
            .consent(&issuer, &subject, &client, "https://app.test/mcp")
            .await
            .unwrap(),
        Some(scope)
    );
    assert_eq!(logged.creations(), 1, "{}", logged.text());
}

/// A schema that exists and holds no janiform table, only a table of the
/// host's own, is empty for janiform: the first store that connects
/// gives it janiform's tables at this version, and the host's table and
/// its row stay as they were (ADR-0021 D91).
#[tokio::test]
async fn a_schema_holding_no_janiform_table_is_given_the_tables_and_keeps_its_own() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{schema}\";
         CREATE TABLE \"{schema}\".notes (id integer PRIMARY KEY, body text NOT NULL);
         INSERT INTO \"{schema}\".notes (id, body) VALUES (1, 'kept')"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.signing_key_store().await.unwrap();
    assert_eq!(
        recorded(&mut conn, &schema).await,
        (janiform::POSTGRES_SCHEMA_VERSION, 5)
    );
    let kept: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT body FROM \"{schema}\".notes WHERE id = 1"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(kept, "kept");
    config.grant_store().await.unwrap();
}

/// A schema holding some of janiform's tables and no recorded version is
/// neither new nor migrated: every store refuses it, and so does
/// `migrate`, and neither makes anything in it (ADR-0021 D91).
#[tokio::test]
async fn a_schema_with_janiform_tables_and_no_version_is_refused() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{schema}\";
         CREATE TABLE \"{schema}\".consents (key bytea PRIMARY KEY, scope text NOT NULL)"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    for got in [
        config.grant_store().await.map(|_| ()).unwrap_err(),
        config.signing_key_store().await.map(|_| ()).unwrap_err(),
        config.session_store().await.map(|_| ()).unwrap_err(),
        config.policy_store().await.map(|_| ()).unwrap_err(),
        config.migrate().await.unwrap_err(),
    ] {
        assert!(matches!(got, PostgresError::NotMigrated { .. }), "{got:?}");
        assert!(got.to_string().contains(&schema), "{got}");
    }
    assert!(!has_table(&mut conn, &schema, "schema_version").await);
    assert!(!has_table(&mut conn, &schema, "grants").await);
}

/// `url` with its user and password replaced.
fn as_role(url: &str, role: &str, password: &str) -> String {
    let mut url = url::Url::parse(url).unwrap();
    url.set_username(role).unwrap();
    url.set_password(Some(password)).unwrap();
    url.into()
}

/// A role that may not create janiform's tables is told so at first
/// connect, naming the schema and the call to run with a role that may,
/// and nothing is made: not the schema, where the role may not create
/// one in the database, and not a table, in a schema made for it that it
/// may use but not create in. Once it is granted `CREATE` on that schema,
/// the same role's first connect creates the tables there, though it
/// still may not create a schema (ADR-0021 D91).
#[tokio::test]
async fn a_role_that_may_not_create_the_tables_is_told_so_and_nothing_is_made() {
    use sqlx::Connection as _;
    let url = url();
    let role = format!("jf_role_{:016x}", rand::random::<u64>());
    let password = "synthetic-test-password";
    let mut admin = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let role_url = as_role(&url, &role, password);

    let missing = fresh_schema();
    let got = PostgresConfig::new(&role_url)
        .with_schema(&missing)
        .grant_store()
        .await
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(&got, PostgresError::CannotCreate { schema } if *schema == missing),
        "{got:?}"
    );
    let shown = got.to_string();
    assert!(
        shown.contains(&missing) && shown.contains("migrate()"),
        "{shown}"
    );
    let made: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1)",
    )
    .bind(&missing)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(!made, "the schema was not made");

    let given = fresh_schema();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{given}\"; GRANT USAGE ON SCHEMA \"{given}\" TO \"{role}\""
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let config = PostgresConfig::new(&role_url).with_schema(&given);
    let got = config.signing_key_store().await.map(|_| ()).unwrap_err();
    assert!(
        matches!(&got, PostgresError::CannotCreate { schema } if *schema == given),
        "{got:?}"
    );
    assert!(!has_table(&mut admin, &given, "schema_version").await);
    assert!(!has_table(&mut admin, &given, "key_ring").await);

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT CREATE ON SCHEMA \"{given}\" TO \"{role}\""
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    config.signing_key_store().await.unwrap();
    assert_eq!(
        recorded(&mut admin, &given).await,
        (janiform::POSTGRES_SCHEMA_VERSION, 5)
    );

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA \"{given}\" CASCADE; DROP OWNED BY \"{role}\"; DROP ROLE \"{role}\""
    )))
    .execute(&mut admin)
    .await
    .unwrap();
}

/// Stores of several instances connecting at once to a schema that does
/// not exist yet, with a `migrate` beside them, all succeed: the schema
/// is made once, records one version, and its creation is logged once
/// (ADR-0021 D91). Without the migrate lock the creators race on the
/// schema and the tables, and some fail.
#[tokio::test]
async fn concurrent_first_connects_all_succeed_and_create_the_schema_once() {
    use sqlx::Connection as _;
    let logged = Logged::default();
    let _guard = capture(&logged);
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url)
        .with_schema(&schema)
        .with_max_connections(1);
    let (a, b, c, d, e, f) = tokio::join!(
        config.grant_store(),
        config.grant_store(),
        config.signing_key_store(),
        config.session_store(),
        config.policy_store(),
        config.migrate(),
    );
    assert!(a.is_ok(), "{:?}", a.err());
    assert!(b.is_ok(), "{:?}", b.err());
    assert!(c.is_ok(), "{:?}", c.err());
    assert!(d.is_ok(), "{:?}", d.err());
    assert!(e.is_ok(), "{:?}", e.err());
    assert!(f.is_ok(), "{:?}", f.err());
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM \"{schema}\".schema_version"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(rows, 1);
    assert_eq!(
        recorded(&mut conn, &schema).await,
        (janiform::POSTGRES_SCHEMA_VERSION, 5)
    );
    assert!(logged.creations() <= 1, "{}", logged.text());
}

/// Sets the version and floor `schema`'s `schema_version` records, as a
/// later janiform's `migrate` would.
async fn set_version(conn: &mut sqlx::PgConnection, schema: &str, version: i32, floor: i32) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE \"{schema}\".schema_version SET version = {version}, floor = {floor}"
    )))
    .execute(conn)
    .await
    .unwrap();
}

/// The version and floor `schema`'s `schema_version` records.
async fn recorded(conn: &mut sqlx::PgConnection, schema: &str) -> (i32, i32) {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT version, floor FROM \"{schema}\".schema_version"
    )))
    .fetch_one(conn)
    .await
    .unwrap()
}

/// A newer schema whose floor this janiform is not below is one it runs
/// on: an ordinary version 2 keeps the floor at 1, so a version-1 store
/// connects and keeps working, and `migrate` leaves the schema as it is
/// (ADR-0021 D91). This is the case the floor exists for: rolling the
/// application back, not the schema.
#[tokio::test]
async fn an_older_store_runs_on_a_newer_schema_above_its_floor() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let code = janiform::POSTGRES_SCHEMA_VERSION;
    set_version(&mut conn, &schema, code + 1, code).await;
    let store = config.grant_store().await.unwrap();
    config.signing_key_store().await.unwrap();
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
    assert_eq!(
        store
            .consent(&issuer, &subject, &client, "https://app.test/mcp")
            .await
            .unwrap(),
        Some(scope)
    );
    config.migrate().await.unwrap();
    assert_eq!(
        recorded(&mut conn, &schema).await,
        (code + 1, code),
        "migrate leaves a newer schema as it is"
    );
}

/// A schema whose floor is above this janiform's version, after a
/// breaking version, is refused by every store and by `migrate`, which
/// leaves it as it is; the refusal names the floor (ADR-0021 D91).
#[tokio::test]
async fn a_schema_whose_floor_is_above_the_store_is_refused_and_left_alone() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let code = janiform::POSTGRES_SCHEMA_VERSION;
    set_version(&mut conn, &schema, code + 1, code + 1).await;
    for got in [
        config.grant_store().await.map(|_| ()).unwrap_err(),
        config.signing_key_store().await.map(|_| ()).unwrap_err(),
        config.migrate().await.unwrap_err(),
    ] {
        assert!(
            matches!(got, PostgresError::BelowFloor { version, floor, .. }
                if version == code + 1 && floor == code + 1),
            "{got:?}"
        );
        assert!(
            got.to_string().contains(&format!("floor {}", code + 1)),
            "{got}"
        );
    }
    assert_eq!(
        recorded(&mut conn, &schema).await,
        (code + 1, code + 1),
        "migrate left the schema as it was"
    );
}

/// A schema at a version older than the store's is not migrated yet: a
/// store refuses it and says to run `migrate`, which brings it up, and
/// then the store connects (ADR-0021 D91). The older schema here is a
/// row at version 0 over an empty schema, which is where a fresh schema
/// starts; a schema at version 1 is `pg_a_schema_at_version_1_migrates_to_the_latest_and_keeps_what_it_held`
/// (`src/postgres.rs`).
#[tokio::test]
async fn a_schema_behind_the_store_is_refused_until_migrate_brings_it_up() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA \"{schema}\";
         CREATE TABLE \"{schema}\".schema_version (
             id integer PRIMARY KEY CHECK (id = 1),
             version integer NOT NULL,
             floor integer NOT NULL
         );
         INSERT INTO \"{schema}\".schema_version (id, version, floor) VALUES (1, 0, 0)"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    for got in [
        config.grant_store().await.map(|_| ()).unwrap_err(),
        config.signing_key_store().await.map(|_| ()).unwrap_err(),
    ] {
        assert!(
            matches!(got, PostgresError::Behind { version: 0, .. }),
            "{got:?}"
        );
        assert!(got.to_string().contains("run migrate()"), "{got}");
    }
    config.migrate().await.unwrap();
    let code = janiform::POSTGRES_SCHEMA_VERSION;
    assert_eq!(recorded(&mut conn, &schema).await, (code, 5));
    config.grant_store().await.unwrap();
    config.signing_key_store().await.unwrap();
}

/// A fresh schema is migrated through every version and records the last
/// one and its floor.
#[tokio::test]
async fn migrate_records_the_version_and_the_floor() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    PostgresConfig::new(&url)
        .with_schema(&schema)
        .migrate()
        .await
        .unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    assert_eq!(
        recorded(&mut conn, &schema).await,
        (janiform::POSTGRES_SCHEMA_VERSION, 5)
    );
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

/// A step that fails after its first write leaves the state as it was
/// before the step, never part of the way (53): the rotation's successor
/// token is inserted, and then the predecessor's update is refused, by a
/// trigger the test adds. The call is an error naming the operation and
/// the SQLSTATE, not the trigger's text; read through the other handle,
/// the predecessor is current and unused and the successor is not held;
/// and once the trigger is dropped the same rotation succeeds.
#[tokio::test]
async fn a_step_failing_after_its_first_write_leaves_the_state_before_it() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let (a, b) = (
        config.grant_store().await.unwrap(),
        config.grant_store().await.unwrap(),
    );
    let t0 = 2_000_000_000;
    let day = 86_400;
    let issue = |token: &str| RefreshIssue {
        digest: TokenDigest::of(token),
        expires_at: at(t0 + 7 * day),
        grant_ends_at: at(t0 + 30 * day),
    };
    let code = CodeRecord {
        digest: TokenDigest::of("atomic-code"),
        client_id: ClientId::new("c"),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new("alice"),
        issuer: IssuerId::new("https://idp.test"),
        scope: vec!["read".into()],
        resource: "https://app.test/mcp".into(),
        expires_at: at(t0 + 120),
        refresh_token: true,
    };
    let digest = code.digest;
    assert_eq!(a.put_code(code, at(t0)).await.unwrap(), CodePut::Stored);
    let grant = GrantId::new("atomic-grant");
    let took = a.take_code(&digest, &grant, at(t0)).await.unwrap();
    assert!(matches!(took, CodeTake::Fresh { .. }), "{took:?}");
    let activated = a
        .activate_grant(&grant, Some(issue("atomic-r0")), at(t0 + 400))
        .await
        .unwrap();
    assert_eq!(activated, GrantActivation::Activated);
    let (r0, r1) = (TokenDigest::of("atomic-r0"), TokenDigest::of("atomic-r1"));
    let before = (b.refresh(&r0).await.unwrap(), b.refresh(&r1).await.unwrap());
    assert!(
        before.0.as_ref().is_some_and(|v| !v.used && !v.revoked) && before.1.is_none(),
        "{before:?}"
    );

    // The successor's INSERT is the step's first write; the predecessor's
    // UPDATE, its second, is refused.
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION \"{schema}\".refuse() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'injected-after-the-first-write'; END $$;
         CREATE TRIGGER refuse BEFORE UPDATE ON \"{schema}\".refresh \
         FOR EACH ROW EXECUTE FUNCTION \"{schema}\".refuse()"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    let got = a
        .rotate_refresh(&r0, issue("atomic-r1"), at(t0 + 1), at(t0 + 401))
        .await;
    let e = got.expect_err("a refused write is an error, not a rotation or Unknown");
    let shown = format!(
        "{e} {:?}",
        std::error::Error::source(&e).map(|s| s.to_string())
    );
    assert!(shown.contains("rotate_refresh"), "{shown}");
    assert!(shown.contains("SQLSTATE P0001"), "{shown}");
    assert!(!shown.contains("injected"), "the server's text: {shown}");

    let after = (b.refresh(&r0).await.unwrap(), b.refresh(&r1).await.unwrap());
    assert_eq!(
        after, before,
        "the state before the step, through the other handle"
    );
    let held: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM \"{schema}\".refresh"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(held, 1, "the successor's row was not kept");

    // The same rotation, with the trigger gone, succeeds.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP TRIGGER refuse ON \"{schema}\".refresh"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    let again = a
        .rotate_refresh(&r0, issue("atomic-r1"), at(t0 + 1), at(t0 + 401))
        .await
        .unwrap();
    assert_eq!(again, RefreshRotation::Rotated(grant));
    let used = b.refresh(&r0).await.unwrap();
    assert!(used.as_ref().is_some_and(|v| v.used), "{used:?}");
    let current = b.refresh(&r1).await.unwrap();
    assert!(
        current.as_ref().is_some_and(|v| !v.used && !v.revoked),
        "{current:?}"
    );
}

/// The columns of `table` in `schema`, in order.
async fn columns(conn: &mut sqlx::PgConnection, schema: &str, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
    )
    .bind(schema)
    .bind(table)
    .fetch_all(conn)
    .await
    .unwrap()
}

/// `subjects` and `consents` keep a person's ids only as the digest that
/// keys them: no call reads them back, so they are not kept in the clear
/// (review 3129, P2-4). The calls that write them still work, and a
/// subject's and a consent's own row holds none of the ids written.
#[tokio::test]
async fn subjects_and_consents_keep_no_id_in_the_clear() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    assert_eq!(
        columns(&mut conn, &schema, "subjects").await,
        ["principal_h", "generation", "live_until_s", "live_until_ns"]
    );
    assert_eq!(
        columns(&mut conn, &schema, "consents").await,
        ["key", "scope"]
    );

    let store = config.grant_store().await.unwrap();
    let (issuer, subject, client, resource) = (
        IssuerId::new("https://idp.clear.test"),
        SubjectId::new("carol-in-the-clear"),
        ClientId::new("client-in-the-clear"),
        "https://resource-in-the-clear.test/mcp",
    );
    let scope = vec!["notes:read".to_string()];
    store
        .issue_service(&issuer, &subject, at(2_000_000_400))
        .await
        .unwrap();
    store
        .revoke_subject(&issuer, &subject, at(2_000_000_000))
        .await
        .unwrap();
    store
        .put_consent(&issuer, &subject, &client, resource, &scope)
        .await
        .unwrap();
    store
        .add_consent_scopes(&issuer, &subject, &client, resource, &["x".to_string()])
        .await
        .unwrap();
    for table in ["subjects", "consents"] {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT t::text FROM \"{schema}\".{table} t"
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(rows.len(), 1, "{table}: {rows:?}");
        for id in ["idp.clear", "carol", "client-in", "resource-in"] {
            let hex: String = id.bytes().map(|b| format!("{b:02x}")).collect();
            assert!(
                !rows[0].contains(id) && !rows[0].contains(&hex),
                "{table} holds {id}: {}",
                rows[0]
            );
        }
    }
}

/// The process id of a backend waiting on a lock whose statement names
/// `needle`, once one is, polled every 20 ms for at most 5 s.
async fn waiting_on(conn: &mut sqlx::PgConnection, needle: &str) -> i32 {
    for _ in 0..250 {
        let pid: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_catalog.pg_stat_activity \
             WHERE wait_event_type = 'Lock' AND pg_catalog.strpos(query, $1) > 0 LIMIT 1",
        )
        .bind(needle)
        .fetch_optional(&mut *conn)
        .await
        .unwrap();
        if let Some(pid) = pid {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no backend waited on a lock in a statement naming {needle} within 5 s");
}

/// `(generation, list entries, the counter's last number)` as `schema`
/// holds them, read on `conn`, for the one subject a case wrote.
async fn subject_state(conn: &mut sqlx::PgConnection, schema: &str) -> (i64, i64, i64) {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT (SELECT generation FROM \"{schema}\".subjects), \
         (SELECT count(*) FROM \"{schema}\".revocations), \
         (SELECT last FROM \"{schema}\".revocation_counter)"
    )))
    .fetch_one(conn)
    .await
    .unwrap()
}

/// A fresh schema with a grant store on it, and one service subject
/// whose `live_until` is ahead, so `revoke_subject` writes its entry,
/// taking the counter's row lock after it has upserted the subject's
/// row. Answers the store, the schema, the issuer and the subject.
async fn a_subject_to_revoke() -> (
    Arc<janiform::PostgresGrantStore>,
    String,
    IssuerId,
    SubjectId,
) {
    let schema = fresh_schema();
    let config = PostgresConfig::new(url()).with_schema(&schema);
    config.migrate().await.unwrap();
    let store = Arc::new(config.grant_store().await.unwrap());
    let (issuer, subject) = (IssuerId::new("https://idp.test"), SubjectId::new("dora"));
    store
        .issue_service(&issuer, &subject, at(2_000_000_400))
        .await
        .unwrap();
    (store, schema, issuer, subject)
}

/// Locks the revocation counter's row in `schema` on `conn`, in a
/// transaction left open.
async fn hold_the_counter<'c>(
    conn: &'c mut sqlx::PgConnection,
    schema: &str,
) -> sqlx::Transaction<'c, sqlx::Postgres> {
    use sqlx::Connection as _;
    let mut held = conn.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE \"{schema}\".revocation_counter SET last = last WHERE id = 1"
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    held
}

/// A call that is a deadlock's victim (40P01) is run again, and succeeds
/// (review 3129, P2-6). A side connection holds the revocation counter's
/// row; `revoke_subject` upserts the subject's row and waits on the
/// counter; the side then asks for the subject's row, which closes the
/// cycle. The store's backend waited first, so its deadlock check runs
/// first and its transaction is the one Postgres ends; the side's request
/// is then granted, which the test checks, so a pass shows the call
/// survived its own 40P01 by running again. A forced deadlock, not a
/// serialization failure: the writers run at Read Committed, which raises
/// none.
#[tokio::test]
async fn a_call_ended_by_a_deadlock_is_run_again_and_succeeds() {
    use sqlx::Connection as _;
    let (store, schema, issuer, subject) = a_subject_to_revoke().await;
    let mut side = sqlx::PgConnection::connect(&url()).await.unwrap();
    let mut held = hold_the_counter(&mut side, &schema).await;
    let call = tokio::spawn({
        let store = store.clone();
        let (issuer, subject) = (issuer.clone(), subject.clone());
        async move {
            store
                .revoke_subject(&issuer, &subject, at(2_000_000_000))
                .await
        }
    });
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    waiting_on(&mut watch, &format!("\"{schema}\".revocation_counter")).await;
    let side_got = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM \"{schema}\".subjects FOR UPDATE"
    )))
    .execute(&mut *held)
    .await;
    assert!(
        side_got.is_ok(),
        "the side connection, not the store's call, was the deadlock's victim: {side_got:?}"
    );
    held.rollback().await.unwrap();
    let revoked = call
        .await
        .unwrap()
        .expect("the call was run again after its deadlock, and succeeded");
    assert_eq!(revoked.generation, 1);
    assert_eq!(subject_state(&mut watch, &schema).await, (1, 1, 1));
}

/// Waits, for at most 5 s, until no backend has the process id `pid`.
async fn gone(conn: &mut sqlx::PgConnection, pid: i32) {
    for _ in 0..250 {
        let alive: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = $1)",
        )
        .bind(pid)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        if !alive {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("backend {pid} was still there after 5 s");
}

/// A call whose backend is terminated mid-transaction, after its first
/// write, is an error, never an answer, and leaves the state as it was
/// (invariant 53, review 3129, P2-7). `revoke_subject` has upserted the
/// subject's row and waits on the counter's, which a side connection
/// holds; the backend is ended with `pg_terminate_backend`. Then the
/// subject's generation, the list and the counter are as before, and
/// the same call succeeds on a fresh connection.
#[tokio::test]
async fn a_call_whose_backend_is_terminated_is_an_error_and_writes_nothing() {
    use sqlx::Connection as _;
    let (store, schema, issuer, subject) = a_subject_to_revoke().await;
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    let before = subject_state(&mut watch, &schema).await;
    assert_eq!(before, (0, 0, 0));
    let mut side = sqlx::PgConnection::connect(&url()).await.unwrap();
    let held = hold_the_counter(&mut side, &schema).await;
    let call = tokio::spawn({
        let store = store.clone();
        let (issuer, subject) = (issuer.clone(), subject.clone());
        async move {
            store
                .revoke_subject(&issuer, &subject, at(2_000_000_000))
                .await
        }
    });
    let pid = waiting_on(&mut watch, &format!("\"{schema}\".revocation_counter")).await;
    let ended: bool = sqlx::query_scalar("SELECT pg_catalog.pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&mut watch)
        .await
        .unwrap();
    assert!(ended, "backend {pid}");
    let e = call
        .await
        .unwrap()
        .expect_err("a terminated backend is an error, not a revocation");
    assert!(e.to_string().contains("revoke_subject failed"), "{e}");
    held.rollback().await.unwrap();
    gone(&mut watch, pid).await;
    assert_eq!(subject_state(&mut watch, &schema).await, before);
    let revoked = store
        .revoke_subject(&issuer, &subject, at(2_000_000_000))
        .await
        .unwrap();
    assert_eq!(revoked.generation, 1);
    assert_eq!(subject_state(&mut watch, &schema).await, (1, 1, 1));
}

/// A caller that stops waiting mid-transaction, its future dropped after
/// the call's first write, leaves the state as it was (invariant 53,
/// review 3129, P2-7). `revoke_subject` waits on the counter's row, which
/// a side connection holds, past a `tokio::time::timeout`; the side
/// releases it, and once the call's backend has gone, nothing was
/// revoked and no list entry was written.
#[tokio::test]
async fn a_call_dropped_mid_transaction_writes_nothing() {
    use sqlx::Connection as _;
    let (store, schema, issuer, subject) = a_subject_to_revoke().await;
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    let before = subject_state(&mut watch, &schema).await;
    assert_eq!(before, (0, 0, 0));
    let mut side = sqlx::PgConnection::connect(&url()).await.unwrap();
    let held = hold_the_counter(&mut side, &schema).await;
    let needle = format!("\"{schema}\".revocation_counter");
    let (dropped, pid) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(2),
            store.revoke_subject(&issuer, &subject, at(2_000_000_000)),
        ),
        waiting_on(&mut watch, &needle),
    );
    assert!(
        dropped.is_err(),
        "the call answered while the counter was held: {dropped:?}"
    );
    held.rollback().await.unwrap();
    gone(&mut watch, pid).await;
    assert_eq!(subject_state(&mut watch, &schema).await, before);
}

/// Concurrent `migrate` calls on a fresh schema all succeed, and leave
/// one schema, one version row and the tables once (O4; review 3129,
/// P2-9): the advisory lock serializes them. Without it they race on
/// `CREATE SCHEMA IF NOT EXISTS` and the tables, and one fails.
#[tokio::test]
async fn concurrent_migrates_all_succeed_and_record_one_version() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    let (a, b, c, d) = tokio::join!(
        config.migrate(),
        config.migrate(),
        config.migrate(),
        config.migrate()
    );
    for (i, got) in [a, b, c, d].into_iter().enumerate() {
        assert!(got.is_ok(), "migrate {i}: {got:?}");
    }
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM \"{schema}\".schema_version"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(rows, 1);
    assert_eq!(
        recorded(&mut conn, &schema).await,
        (janiform::POSTGRES_SCHEMA_VERSION, 5)
    );
    config.grant_store().await.unwrap();
    config.signing_key_store().await.unwrap();
}

/// The person digest of `issuer` and `subject`, computed here with `ring`
/// from the framing written out byte by byte: the byte 6, then each id's
/// length as eight big-endian bytes and its bytes (ADR-0021 D90).
fn person_digest(issuer: &[u8], subject: &[u8]) -> Vec<u8> {
    let mut framed = vec![6u8];
    for part in [issuer, subject] {
        framed.extend((part.len() as u64).to_be_bytes());
        framed.extend(part);
    }
    ring::digest::digest(&ring::digest::SHA256, &framed)
        .as_ref()
        .to_vec()
}

/// The `sessions` table's columns are the digest, the issuer and subject
/// a load reads back, the expiry and the `auth_time`, and the person
/// digest the lookup by person reads (schema version 3), and its one row is
/// keyed by the digest of the session id (ADR-0021 D92) and carries the
/// person digest of its issuer and subject, computed here with `ring`. That no store
/// is handed the id is the trait's shape, which takes a `SessionDigest`
/// only, and `a_session_digest_is_the_sha_256_of_the_id_and_not_the_id`
/// (`src/session.rs`) pins the digest; a search of the row for the id
/// could not fail, and is not made (review 3221).
#[tokio::test]
async fn the_sessions_table_has_its_columns_and_is_keyed_by_the_digest() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    assert_eq!(
        columns(&mut conn, &schema, "sessions").await,
        [
            "digest",
            "issuer",
            "subject",
            "expires_s",
            "expires_ns",
            "auth_s",
            "auth_ns",
            "person_h"
        ]
    );
    let store = config.session_store().await.unwrap();
    let cookie = SessionId::new("cookie-value-in-the-clear");
    let rec = SessionRecord {
        digest: SessionDigest::of(&cookie),
        subject: SubjectId::new("erin"),
        issuer: IssuerId::new("https://idp.test"),
        expires_at: at(2_000_003_600),
        auth_time: Some(at(2_000_000_000)),
    };
    store.save(rec.clone(), at(2_000_000_000)).await.unwrap();
    assert_eq!(
        store.load(SessionDigest::of(&cookie)).await.unwrap(),
        Some(rec)
    );
    let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT t::text FROM \"{schema}\".sessions t"
    )))
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let digest: String = SessionDigest::of(&cookie)
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        rows[0].contains(&digest),
        "the digest is the key: {}",
        rows[0]
    );
    let person: String = person_digest("https://idp.test".as_bytes(), b"erin")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        rows[0].contains(&person),
        "the person digest is kept: {}",
        rows[0]
    );
}

/// The schema the policy cases below validate against.
const POLICY_SCHEMA: &str =
    "entity Doc; action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };";

/// A probe that must hold Allow refuses, through the handle it is
/// registered on, a candidate that denies it: the refusal is `Refused`,
/// nothing is written, and the set in force is unchanged on another
/// store on its own pool and after the stores are connected again. A
/// store without the probe replaces the same candidate: probes gate only
/// the replacements made through the handle that holds them (ADR-0022
/// D97).
#[tokio::test]
async fn a_probe_refuses_a_candidate_and_the_set_in_force_stays() {
    let config = migrated(&url()).await.unwrap();
    let alice = Principal {
        subject: SubjectId::new("alice"),
        issuer: IssuerId::new("https://idp.test"),
        session: None,
    };
    let probe = janiform::Probe::new(
        "alice reads",
        alice,
        janiform::Action::new("read"),
        janiform::Resource::new("Doc", "d1"),
        janiform::Facts::new(),
    )
    .must_hold(janiform::Decision::Allow);
    let gated = config
        .policy_store()
        .await
        .unwrap()
        .with_probes(vec![probe]);
    let allow = Policies::parse("permit(principal, action, resource);", POLICY_SCHEMA).unwrap();
    gated.replace(allow).await.unwrap();
    let got = gated
        .replace(Policies::parse("", POLICY_SCHEMA).unwrap())
        .await;
    assert!(
        matches!(
            &got,
            Err(PolicyStoreError::Refused(ReplaceError::ProbeChanged { probe, .. })) if probe == "alice reads"
        ),
        "{got:?}"
    );
    drop(gated);
    let [other, unprobed] = two_policy_stores(&config).await.unwrap();
    assert_eq!(
        other.current().await.unwrap().policy_source(),
        "permit(principal, action, resource);"
    );
    unprobed
        .replace(Policies::parse("", POLICY_SCHEMA).unwrap())
        .await
        .expect("a store without the probe is not gated by it");
    assert_eq!(other.current().await.unwrap().policy_source(), "");
}

/// The generation `schema`'s policies row holds.
async fn policy_generation(conn: &mut sqlx::PgConnection, schema: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT generation FROM \"{schema}\".policies WHERE id = 1"
    )))
    .fetch_one(conn)
    .await
    .unwrap()
}

/// How many backends wait on a lock in a statement naming `needle`.
async fn waiting(conn: &mut sqlx::PgConnection, needle: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_stat_activity \
         WHERE wait_event_type = 'Lock' AND pg_catalog.strpos(query, $1) > 0",
    )
    .bind(needle)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Replacements from several instances are serialized by the row's lock
/// and none is lost (ADR-0022 D98, and through it D95): with the
/// policies row held by another transaction, four replacements on four
/// pools all wait on it; once it is let go, each takes the generation
/// the one before wrote, so the stored generation has moved by four. A
/// replacement that read the generation without the lock would read the
/// same one as the others, and all four would write one past it, so two
/// instances could hold one generation with two sets.
#[tokio::test]
async fn concurrent_replacements_each_move_the_generation() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url)
        .with_schema(&schema)
        .with_max_connections(1)
        .with_lock_timeout(Duration::from_secs(30))
        .with_statement_timeout(Duration::from_secs(30))
        .with_call_timeout(Duration::from_secs(60));
    config.migrate().await.unwrap();
    let mut side = sqlx::PgConnection::connect(&url).await.unwrap();
    let mut watch = sqlx::PgConnection::connect(&url).await.unwrap();
    let before = policy_generation(&mut watch, &schema).await;
    let mut held = side.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM \"{schema}\".policies WHERE id = 1 FOR UPDATE"
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let mut racing = Vec::new();
    for i in 0..4 {
        let store = config.policy_store().await.unwrap();
        let set = Policies::parse(&format!("// replacement {i}\n"), POLICY_SCHEMA).unwrap();
        racing.push(tokio::spawn(async move { store.replace(set).await }));
    }
    let needle = format!("\"{schema}\".policies");
    let mut seen = 0;
    for _ in 0..250 {
        seen = waiting(&mut watch, &needle).await;
        if seen == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(seen, 4, "the four replacements did not all wait on the row");
    held.rollback().await.unwrap();
    for r in racing {
        r.await.unwrap().unwrap();
    }
    assert_eq!(policy_generation(&mut watch, &schema).await, before + 4);
}

// ----- The pending store (ADR-0024) -----

/// The pending store passes every case of its contract, the restart case
/// included: a row held when both pools are dropped is held, bound and
/// marked as it was on two new ones, and a row taken before stays taken.
/// The two handles are two pools, so every case that crosses handles
/// crosses connections. The contract lets rows die on the store's own
/// clock, the database's `now()`, by waiting on tokio's timer.
#[tokio::test]
async fn the_postgres_pending_store_passes_the_pending_store_contract() {
    let url = url();
    let got = pending_store_contract(|| open_pending(url.clone()), PENDING_CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    assert!(got.unwrap().is_complete());
}

/// How many times each two-connection race below is run: enough that a
/// count and an insert that were two steps would be seen to let both
/// through (ADR-0024 Q1, #154).
const RACES: usize = 200;

/// A pending login named `name`.
fn pending_login(name: &str) -> PendingRow {
    PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new(format!("nonce-{name}")),
        verifier: PendingSecret::new(format!("verifier-{name}")),
        authorization: None,
    })
}

/// Two pending stores of one fresh schema, each its own pool, so a call
/// on each is on its own connection, with the login cap at `cap`.
async fn two_pools(cap: usize) -> [Arc<dyn PendingStore>; 2] {
    let config = migrated(&url()).await.unwrap();
    let one = || async {
        Arc::new(config.pending_store().await.unwrap().with_caps(cap, cap)) as Arc<dyn PendingStore>
    };
    [one().await, one().await]
}

const LIFETIME: Duration = Duration::from_secs(600);

/// Two `put`s on two connections, with the store at its cap minus one,
/// leave one row added and one `AtCapacity`, every time of [`RACES`]: the
/// count and the insert are one step across connections (ADR-0024 Q1;
/// #154's acceptance). The two calls are spawned together, each on its
/// own pool, so both transactions are open on the server at once.
#[tokio::test]
async fn two_puts_at_the_cap_minus_one_on_two_connections_add_one_row() {
    const CAP: usize = 3;
    let [a, b] = two_pools(CAP).await;
    for round in 0..RACES {
        let key = |what: &str| PendingKey::of(PendingKind::Login, &format!("{round}-{what}"));
        let fill: Vec<PendingKey> = (0..CAP - 1).map(|i| key(&format!("fill-{i}"))).collect();
        for k in &fill {
            assert_eq!(
                a.put(*k, pending_login("fill"), LIFETIME).await.unwrap(),
                PendingPut::Created
            );
        }
        let (x, y) = (key("x"), key("y"));
        let (sa, sb) = (a.clone(), b.clone());
        let px = tokio::spawn(async move { sa.put(x, pending_login("x"), LIFETIME).await });
        let py = tokio::spawn(async move { sb.put(y, pending_login("y"), LIFETIME).await });
        let mut got = [px.await.unwrap().unwrap(), py.await.unwrap().unwrap()];
        got.sort_by_key(|p| format!("{p:?}"));
        assert_eq!(
            got,
            [PendingPut::AtCapacity, PendingPut::Created],
            "round {round}"
        );
        let held = [
            matches!(a.take(x).await.unwrap(), PendingTake::Taken(_)),
            matches!(a.take(y).await.unwrap(), PendingTake::Taken(_)),
        ];
        assert_eq!(
            held.iter().filter(|h| **h).count(),
            1,
            "round {round}: one row added"
        );
        for k in fill {
            a.remove(k).await.unwrap();
        }
    }
}

/// Two `take`s of one row on two connections give the row to exactly
/// one, and the other answers `Unknown`, every time of [`RACES`]
/// (ADR-0024 Q4; #154's acceptance).
#[tokio::test]
async fn two_takes_of_one_row_on_two_connections_give_it_to_one() {
    let [a, b] = two_pools(10).await;
    for round in 0..RACES {
        let key = PendingKey::of(PendingKind::Login, &format!("take-{round}"));
        let row = pending_login(&round.to_string());
        assert_eq!(
            a.put(key, row.clone(), LIFETIME).await.unwrap(),
            PendingPut::Created
        );
        let (sa, sb) = (a.clone(), b.clone());
        let ta = tokio::spawn(async move { sa.take(key).await });
        let tb = tokio::spawn(async move { sb.take(key).await });
        let got = [ta.await.unwrap().unwrap(), tb.await.unwrap().unwrap()];
        let taken: Vec<&PendingTake> = got
            .iter()
            .filter(|t| matches!(t, PendingTake::Taken(_)))
            .collect();
        assert_eq!(taken, [&PendingTake::Taken(row)], "round {round}: {got:?}");
        assert!(
            got.contains(&PendingTake::Unknown),
            "round {round}: {got:?}"
        );
    }
}

/// A take beside a put of its key, whose old row has died, reads the put's
/// new row (janiform#176). A second connection holds what a put holds over
/// that work: its kind's row of `pending_kinds` `FOR UPDATE`, the dead row
/// deleted and a live one inserted under the same key. The take waits on
/// it; once it commits, the take answers `Taken`, as a take after the put
/// does. Before the take locked its kind's row `FOR SHARE`, its `DELETE`
/// waited on the dead row instead, found it gone at commit, never read the
/// new one and answered `Unknown`, which neither order gives (the model
/// run's step on CI job 17737).
#[tokio::test]
async fn a_take_beside_a_put_over_its_dead_row_reads_the_new_row() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url)
        .with_schema(schema.clone())
        .with_max_connections(2);
    config.migrate().await.unwrap();
    let store: Arc<dyn PendingStore> = Arc::new(config.pending_store().await.unwrap());
    let key = PendingKey::of(PendingKind::Login, "dies-then-returns");
    let login = PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new("n"),
        verifier: PendingSecret::new("v"),
        authorization: None,
    });
    assert_eq!(
        store
            .put(key, login.clone(), Duration::from_millis(1))
            .await
            .unwrap(),
        PendingPut::Created
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let mut held = conn.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM \"{schema}\".pending_kinds WHERE kind = 0 FOR UPDATE"
    )))
    .execute(&mut *held)
    .await
    .unwrap();
    let replaced = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH dead AS (DELETE FROM \"{schema}\".pending WHERE kind = 0 RETURNING *) \
         INSERT INTO \"{schema}\".pending \
         (kind, key, issuer, subject, stale, fields, expires_s, expires_ns, created_s, created_ns) \
         SELECT kind, key, issuer, subject, stale, fields, expires_s + 3600, expires_ns, created_s, created_ns FROM dead"
    )))
    .execute(&mut *held)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(replaced, 1, "the dead row, replaced by a live one");

    let taker = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.take(key).await }
    });
    let mut watch = sqlx::PgConnection::connect(&url).await.unwrap();
    waiting_on(&mut watch, &schema).await;
    held.commit().await.unwrap();
    assert_eq!(taker.await.unwrap().unwrap(), PendingTake::Taken(login));
}

/// A live pending authorization, put under `key` in a fresh schema with the
/// stale mark `stale`, and the
/// store; then a second connection, returned with a transaction open on it
/// (a bare `BEGIN`, ended by the caller's `COMMIT`),
/// holding what a later `put` of the kind holds over its delete of the dead:
/// the kind's row of `pending_kinds` `FOR UPDATE`, and the row deleted and
/// inserted again under the same key, as that put's sweep and insert would
/// leave it had the row died by the put's `now()` (janiform#178).
async fn authorization_replaced_under_the_kind_lock(
    key: PendingKey,
    stale: bool,
) -> (Arc<dyn PendingStore>, String, sqlx::PgConnection) {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url)
        .with_schema(schema.clone())
        .with_max_connections(2);
    config.migrate().await.unwrap();
    let store: Arc<dyn PendingStore> = Arc::new(config.pending_store().await.unwrap());
    let row = PendingRow::Authorization(PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new("client"),
            redirect_uri: "https://client.test/cb".into(),
            client_state: None,
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        server_issuer: "https://app.test/oauth".into(),
        created: at(1_900_000_000),
        principal: None,
        stale,
        document: None,
    });
    assert_eq!(
        store
            .put(key, row, Duration::from_secs(3600))
            .await
            .unwrap(),
        PendingPut::Created
    );
    let mut held = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::query("BEGIN").execute(&mut held).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM \"{schema}\".pending_kinds WHERE kind = 1 FOR UPDATE"
    )))
    .execute(&mut held)
    .await
    .unwrap();
    let replaced = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH old AS (DELETE FROM \"{schema}\".pending WHERE kind = 1 RETURNING *) \
         INSERT INTO \"{schema}\".pending \
         (kind, key, issuer, subject, stale, fields, expires_s, expires_ns, created_s, created_ns) \
         SELECT kind, key, issuer, subject, stale, fields, expires_s + 60, expires_ns, created_s, created_ns FROM old"
    )))
    .execute(&mut held)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(replaced, 1, "the row, deleted and inserted again");
    (store, schema, held)
}

/// A `bind` beside a `put` that replaced its row reads the new row
/// (janiform#178). The row is alive at the bind's `now()`, so its delete of
/// the dead passes it by; without the kind's lock, its `SELECT … FOR UPDATE`
/// waited on the row the put deleted, found it gone and answered `Gone`,
/// though a live row was held under the key, which neither order gives.
#[tokio::test]
async fn a_bind_beside_a_put_that_replaced_its_row_reads_the_new_row() {
    use sqlx::Connection as _;
    let key = PendingKey::of(PendingKind::Authorization, "bound-while-replaced");
    let (store, schema, mut held) = authorization_replaced_under_the_kind_lock(key, false).await;
    let who = PendingPrincipal {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new("subject-a"),
    };
    let binder = tokio::spawn({
        let store = Arc::clone(&store);
        let who = who.clone();
        async move { store.bind(key, who).await }
    });
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    waiting_on(&mut watch, &schema).await;
    sqlx::query("COMMIT").execute(&mut held).await.unwrap();
    match binder.await.unwrap().unwrap() {
        PendingBind::Bound(a) => assert_eq!(a.principal, Some(who)),
        other => panic!("bind answered {other:?}, not Bound"),
    }
}

/// A `mark_stale` beside a `put` that replaced its row marks the new row
/// (janiform#178), for the reason the bind above reads it.
#[tokio::test]
async fn a_mark_stale_beside_a_put_that_replaced_its_row_marks_the_new_row() {
    use sqlx::Connection as _;
    let key = PendingKey::of(PendingKind::Authorization, "marked-while-replaced");
    let (store, schema, mut held) = authorization_replaced_under_the_kind_lock(key, false).await;
    let marker = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.mark_stale(key).await }
    });
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    waiting_on(&mut watch, &schema).await;
    sqlx::query("COMMIT").execute(&mut held).await.unwrap();
    assert_eq!(marker.await.unwrap().unwrap(), PendingMark::First);
}

/// An `unmark_stale` beside a `put` that replaced its row clears the new
/// row's mark (janiform#178). This pins an order choice, not an invariant:
/// without the kind's lock its `UPDATE` waits on the row the put deleted
/// and clears nothing, which is what unmark-then-put gives, also a legal
/// order. The lock keeps all four keyed calls under the rule `take` and
/// `bind` need.
#[tokio::test]
async fn an_unmark_stale_beside_a_put_that_replaced_its_row_clears_the_new_row() {
    use sqlx::Connection as _;
    let key = PendingKey::of(PendingKind::Authorization, "unmarked-while-replaced");
    let (store, schema, mut held) = authorization_replaced_under_the_kind_lock(key, true).await;
    let unmarker = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.unmark_stale(key).await }
    });
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    waiting_on(&mut watch, &schema).await;
    sqlx::query("COMMIT").execute(&mut held).await.unwrap();
    unmarker.await.unwrap().unwrap();
    assert_eq!(store.mark_stale(key).await.unwrap(), PendingMark::First);
}

/// A `remove` beside a `put` that replaced its row deletes the new row
/// (janiform#178). This pins an order choice, not an invariant: without the
/// kind's lock its `DELETE` waits on the row the put deleted and deletes
/// nothing, which is what remove-then-put gives, also a legal order. The
/// lock keeps all four keyed calls under the rule `take` and `bind` need.
#[tokio::test]
async fn a_remove_beside_a_put_that_replaced_its_row_deletes_the_new_row() {
    use sqlx::Connection as _;
    let key = PendingKey::of(PendingKind::Authorization, "removed-while-replaced");
    let (store, schema, mut held) = authorization_replaced_under_the_kind_lock(key, false).await;
    let remover = tokio::spawn({
        let store = Arc::clone(&store);
        async move { store.remove(key).await }
    });
    let mut watch = sqlx::PgConnection::connect(&url()).await.unwrap();
    waiting_on(&mut watch, &schema).await;
    sqlx::query("COMMIT").execute(&mut held).await.unwrap();
    remover.await.unwrap().unwrap();
    match store.take(key).await.unwrap() {
        PendingTake::Unknown => {}
        other => panic!("take after the remove answered {other:?}, not Unknown"),
    }
}

/// A take leaves a dead grant another call holds, and answers (janiform#106).
/// A `revoke_subject` takes its principal's lock, then that principal's
/// grants not yet revoked `FOR UPDATE`, a dead pending one among them. A
/// take forgets dead grants before it takes its own locks: when that waited
/// on the held row, a take whose principal the revocation then wanted made
/// a deadlock, ended only by 40P01 after `deadlock_timeout`. A second
/// connection here holds alice's dead pending grant as the revocation does;
/// the take of bob's code answers while it is held and leaves the row, and
/// a take after the hold ends forgets it.
#[tokio::test]
async fn a_take_leaves_a_dead_grant_another_call_holds() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    config.migrate().await.unwrap();
    let store = config.grant_store().await.unwrap();
    let t0 = 2_000_000_000;
    let later = t0 + 86_400;
    let code = |name: &str, subject: &str, t| CodeRecord {
        digest: TokenDigest::of(name),
        client_id: ClientId::new("c"),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new("https://idp.test"),
        scope: vec!["read".into()],
        resource: "https://app.test/mcp".into(),
        expires_at: at(t + 120),
        refresh_token: false,
    };
    let take = |name: &str, grant: &str, t| {
        let (digest, grant) = (TokenDigest::of(name), GrantId::new(grant));
        let store = &store;
        async move { store.take_code(&digest, &grant, at(t)).await.unwrap() }
    };
    let grants_named = |grant: &'static str| {
        let url = url.clone();
        let schema = schema.clone();
        async move {
            let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM \"{schema}\".grants WHERE id = $1"
            )))
            .bind(grant.as_bytes())
            .fetch_one(&mut conn)
            .await
            .unwrap()
        }
    };

    // Alice's pending grant, dead long before `later`.
    let put = store.put_code(code("dead-code", "alice", t0), at(t0));
    assert_eq!(put.await.unwrap(), CodePut::Stored);
    let took = take("dead-code", "dead-grant", t0).await;
    assert!(matches!(took, CodeTake::Fresh { .. }), "{took:?}");
    for (name, subject) in [("bob-code", "bob"), ("carol-code", "carol")] {
        let put = store.put_code(code(name, subject, later), at(later));
        assert_eq!(put.await.unwrap(), CodePut::Stored);
    }

    // What revoke_all holds of alice's grants.
    let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
    let mut held = conn.begin().await.unwrap();
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT id FROM \"{schema}\".grants WHERE state <> 2 ORDER BY id_h FOR UPDATE"
    )))
    .fetch_all(&mut *held)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "alice's pending grant, held");

    let took = tokio::time::timeout(
        Duration::from_secs(10),
        take("bob-code", "bob-grant", later),
    )
    .await
    .expect("the take answers while another call holds a dead grant");
    assert!(matches!(took, CodeTake::Fresh { .. }), "{took:?}");
    assert_eq!(grants_named("dead-grant").await, 1, "left while held");

    held.commit().await.unwrap();
    let took = take("carol-code", "carol-grant", later + 1).await;
    assert!(matches!(took, CodeTake::Fresh { .. }), "{took:?}");
    assert_eq!(grants_named("dead-grant").await, 0, "forgotten once free");
}

/// The Postgres grant store keeps at most 64 give-ways, the one made
/// longest ago dropped, as the memory store does (janiform#106).
#[tokio::test]
async fn the_postgres_grant_store_keeps_exactly_64_give_ways() {
    let url = url();
    let two = || async {
        let config = migrated(&url).await.expect("migrate a fresh schema");
        two_grant_stores(&config).await.expect("two grant stores")
    };
    give_way::exactly_64_are_kept_and_the_65th_drops_the_earliest(two().await).await;
    give_way::the_callers_give_way_is_never_the_one_dropped(two().await).await;
    give_way::the_one_dropped_is_the_first_made_not_the_furthest_behind(two().await).await;
}

/// A give-way a version-6 janiform made in the schema has no number, and
/// is the first dropped (janiform#191), though Postgres sorts `NULL` last
/// unless told otherwise.
#[tokio::test]
async fn the_postgres_grant_store_drops_a_give_way_with_no_number_first() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url).with_schema(&schema);
    let stores = two_grant_stores(&config).await.expect("two grant stores");
    let same = stores.clone();
    give_way::one_with_no_number_is_dropped_first(stores, async {
        let mut conn = sqlx::PgConnection::connect(&url).await.unwrap();
        let done = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE \"{schema}\".issuance_instances SET gave_way_n = NULL \
             WHERE gave_way_n = \
             (SELECT max(gave_way_n) FROM \"{schema}\".issuance_instances)"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1);
        same
    })
    .await;
}

// ----- The workspace store (ADR-0030) -----

#[cfg(feature = "workspaces")]
async fn open_workspaces(
    url: String,
) -> Result<ContractStores<dyn janiform::WorkspaceStore>, PostgresError> {
    async fn two(
        config: &PostgresConfig,
    ) -> Result<[Arc<dyn janiform::WorkspaceStore>; 2], PostgresError> {
        let a = Arc::new(config.workspace_store().await?);
        Ok([a, Arc::new(config.workspace_store().await?)])
    }
    let config = migrated_for_case(&url).await?;
    let handles = two(&config).await?;
    Ok(ContractStores::new(handles).with_reopen(move || async move { two(&config).await }))
}

/// The workspace store passes every case of its contract, the restart case
/// included. The two handles are two pools, so the two calls of a race run on
/// two connections at once.
#[cfg(feature = "workspaces")]
#[tokio::test]
async fn the_postgres_workspace_store_passes_the_workspace_store_contract() {
    let url = url();
    let got = janiform::workspace_store_contract(|| open_workspaces(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    assert!(got.unwrap().is_complete());
}

/// No answer depends on the connections' session defaults (invariant 56): the
/// contract passes where they would fail every write, answer races with
/// serialization failures, find the catalog's functions in another schema
/// ([`shadowing_schema`]), and give up a lock after a millisecond.
#[cfg(feature = "workspaces")]
#[tokio::test]
async fn the_workspace_contract_passes_whatever_the_session_defaults() {
    let plain = url();
    let shadow = shadowing_schema(&plain).await;
    let url = with_options(
        &plain,
        &format!(
            "-c default_transaction_isolation=serializable -c default_transaction_read_only=on \
             -c search_path={shadow},pg_catalog -c lock_timeout=1"
        ),
    );
    let got = janiform::workspace_store_contract(|| open_workspaces(url.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

// ----- A value that can't be written, and one that can't be read -----

/// The operation and the code of a store's error, reached as a host reaches
/// them: by the source of the trait's error.
fn code_of(e: &(dyn std::error::Error + 'static)) -> (&'static str, PostgresCode) {
    let source = e.source().and_then(|s| s.downcast_ref());
    match source.expect("the source is the store's own error") {
        PostgresError::Backend { operation, code } => (*operation, code.clone()),
        other => panic!("{other:?}"),
    }
}

/// A value the store is given and can't hold is out of range, and a stored
/// value it can't read is undecodable, so a host sends its operator after a
/// damaged row only where there is one.
#[tokio::test]
async fn a_value_too_large_to_write_is_told_from_a_damaged_row() {
    use sqlx::Connection as _;
    let url = url();
    let schema = fresh_schema();
    let config = PostgresConfig::new(&url)
        .with_schema(&schema)
        .with_max_connections(1);
    config.migrate().await.unwrap();
    let key = PendingKey::of(PendingKind::Login, "state");

    let pending = config.pending_store().await.unwrap();
    let put = pending.put(key, pending_login("a"), Duration::MAX).await;
    let e = put.unwrap_err();
    assert_eq!(code_of(&e), ("put", PostgresCode::OutOfRange("a lifetime")));
    let e = std::error::Error::source(&e).unwrap().to_string();
    assert_eq!(e, "postgres store: put failed: out of range: a lifetime");

    let export = GrantExport {
        subjects: vec![SubjectGeneration {
            digest: SubjectDigest::of(&IssuerId::new("https://idp.test"), &SubjectId::new("a")),
            generation: u64::MAX,
            live_until: None,
        }],
        ..GrantExport::default()
    };
    let grants = config.grant_store().await.unwrap();
    let e = grants.import(export, at(2_000_000_000)).await.unwrap_err();
    assert_eq!(code_of(&e), ("import", PostgresCode::OutOfRange("a count")));

    let put = pending.put(key, pending_login("a"), LIFETIME).await;
    assert_eq!(
        put.unwrap(),
        PendingPut::Created,
        "the refused put held nothing"
    );
    let mut side = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE \"{schema}\".pending SET fields = '{{}}'"
    )))
    .execute(&mut side)
    .await
    .unwrap();
    let e = pending.take(key).await.unwrap_err();
    let damaged = PostgresCode::Undecodable("a pending login's fields");
    assert_eq!(code_of(&e), ("take", damaged));
}
