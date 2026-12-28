//! `PostgresError` is a plain enum, as every public enum is (AGENTS.md
//! §3): a host matches it with no wildcard arm, and its compiler names a
//! new variant. Failing to compile is the failure. No database is needed.

#![cfg(feature = "postgres")]

use janiform::PostgresError;

#[test]
fn a_host_matches_postgres_error_with_no_wildcard() {
    fn name(e: &PostgresError) -> &'static str {
        match e {
            PostgresError::Backend { .. } => "backend",
            PostgresError::Url => "url",
            PostgresError::VerifyCaProviderMissing => "verify-ca provider missing",
            PostgresError::UrlParameter { .. } => "url parameter",
            PostgresError::SchemaName => "schema name",
            PostgresError::NotMigrated { .. } => "not migrated",
            PostgresError::CannotCreate { .. } => "cannot create",
            PostgresError::BelowFloor { .. } => "below floor",
            PostgresError::Behind { .. } => "behind",
        }
    }
    assert_eq!(name(&PostgresError::Url), "url");
    assert_eq!(
        name(&PostgresError::VerifyCaProviderMissing),
        "verify-ca provider missing"
    );
}
