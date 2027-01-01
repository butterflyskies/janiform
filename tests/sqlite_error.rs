//! `SqliteCode` is a plain enum, as every public enum is (AGENTS.md §3): a
//! host matches it with no wildcard arm, and its compiler names a new
//! variant. Failing to compile is the failure. And a host tells a store it
//! closed from any other failure by the variant, not by the text
//! (janiform#196).

#![cfg(feature = "sqlite")]

use janiform::{SqliteCode, SqliteConfig, SqliteError};

#[test]
fn a_host_matches_sqlite_code_with_no_wildcard() {
    fn name(code: &SqliteCode) -> &'static str {
        match code {
            SqliteCode::Extended(_) => "extended",
            SqliteCode::Database => "database",
            SqliteCode::Io(_) => "io",
            SqliteCode::Protocol => "protocol",
            SqliteCode::Configuration => "configuration",
            SqliteCode::WorkerCrashed => "worker crashed",
            SqliteCode::RowNotFound => "row not found",
            SqliteCode::Decode => "decode",
            SqliteCode::Undecodable(_) => "undecodable",
            SqliteCode::OutOfRange(_) => "out of range",
            SqliteCode::Encode => "encode",
            SqliteCode::BeginFailed => "begin failed",
            SqliteCode::Closed => "closed",
            SqliteCode::ConnectionLost => "connection lost",
            SqliteCode::TimedOut => "timed out",
            SqliteCode::Other => "other",
        }
    }
    assert_eq!(name(&SqliteCode::Extended(13)), "extended");
}

/// After `close`, a store's call carries the typed `Closed`, reached as a
/// host reaches it: from the store trait's error, by its source. The
/// message is the text it was before the code was typed.
#[tokio::test]
async fn a_host_tells_a_closed_store_by_its_code() {
    use janiform::SigningKeyStore as _;

    let dir = std::env::temp_dir().join(format!(
        "janiform-sqlite-error-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&dir).unwrap();
    let store = SqliteConfig::new(dir.join("store.db"))
        .open()
        .await
        .unwrap();
    let keys = store.signing_key_store();
    let before = keys.load().await;
    store.close().await.unwrap();
    let after = keys.load().await;
    std::fs::remove_dir_all(&dir).unwrap();

    before.expect("the open store answers");
    let e = after.expect_err("a closed store is an error, not a ring");
    let source = std::error::Error::source(&e)
        .and_then(|s| s.downcast_ref::<SqliteError>())
        .expect("the source is the store's own error");
    assert!(
        matches!(
            source,
            SqliteError::Backend {
                operation: "load",
                code: SqliteCode::Closed
            }
        ),
        "{source:?}"
    );
    assert_eq!(source.to_string(), "sqlite store: load failed: closed");
}
