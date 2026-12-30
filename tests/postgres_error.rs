//! `PostgresError` is a plain enum, as every public enum is (AGENTS.md
//! §3): a host matches it with no wildcard arm, and its compiler names a
//! new variant. Failing to compile is the failure. And the refusal of a
//! URL parameter repeats none of the URL (invariant 54). No database is
//! needed.

#![cfg(feature = "postgres")]

use janiform::{PostgresConfig, PostgresError};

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

/// A password holding a `&` that is not percent-encoded ends there, and
/// the rest of it reads as a parameter's name. The refusal gives that
/// parameter's position, from 1, and neither its `Display` nor its `Debug`
/// holds any of the password. `migrate` refuses the URL before it
/// connects.
#[tokio::test]
async fn a_refused_url_parameter_shows_no_piece_of_a_password() {
    for (query, at) in [
        ("password=FIRSTHALF&SECONDHALF", 2),
        ("user=u&password=FIRSTHALF&SECONDHALF&port=5432", 3),
        ("SECONDHALF=FIRSTHALF", 1),
    ] {
        let url = format!("postgres://db.test/jf?{query}");
        let e = PostgresConfig::new(url).migrate().await.unwrap_err();
        assert!(
            matches!(e, PostgresError::UrlParameter { position } if position == at),
            "{query}: {e:?}"
        );
        assert!(
            e.to_string().contains(&format!("parameter {at} ")),
            "{query}: {e}"
        );
        for shown in [e.to_string(), format!("{e:?}")] {
            assert!(
                !shown.contains("FIRSTHALF") && !shown.contains("SECONDHALF"),
                "{query}: {shown}"
            );
        }
    }
}

/// What the refusal shows depends on where the parameter is and on nothing
/// else: two passwords refused at one place read the same, and the same
/// piece one place on changes the number alone.
#[tokio::test]
async fn a_refused_url_parameter_is_told_apart_by_its_position_alone() {
    let shown = |query: &'static str| async move {
        let url = format!("postgres://db.test/jf?{query}");
        let e = PostgresConfig::new(url).migrate().await.unwrap_err();
        [e.to_string(), format!("{e:?}")]
    };
    let second = shown("password=a&ONEPIECE").await;
    assert_eq!(second, shown("password=a&another-piece%21").await);
    let third = shown("user=u&password=a&ONEPIECE").await;
    assert_ne!(second, third);
    assert_eq!(second.map(|s| s.replace('2', "3")), third);
}
