//! The SQLite store's schema, versions 1 to 8 (#72, #108, #122, #153,
//! #156, #361; ADR-0019, ADR-0021 D90, D91, ADR-0024, ADR-0030).
//! [`VERSIONS`] lists every version with its floor and its statements; a
//! file that does not exist yet is given every version when it first
//! opens, and [`super::SqliteConfig::migrate`] runs each version an older
//! file has not recorded, in order, each in one transaction, and never
//! drops or rewrites what is there.
//!
//! The logical shape is the Postgres store's (`src/postgres/schema.rs`),
//! in SQLite's dialect, and every table is `STRICT`, so a value of the
//! wrong type is refused rather than kept:
//!
//! - every instant is two columns, `_s` (seconds since the epoch,
//!   rounded down) and `_ns` (nanoseconds past them); both `NULL` is
//!   never;
//! - a key built from ids a host or a client chose is their SHA-256
//!   digest (`_h`, or `key`), and the ids a call reads back are kept
//!   beside it as their UTF-8 bytes, a `BLOB`, never `TEXT`: a `TEXT`
//!   value never equals a `BLOB`, and SQLite calls a string holding a NUL
//!   undefined (ADR-0019 D77). Every query binds an id as bytes;
//!   `subjects` and `consents` keep the digest alone;
//! - single rows (`id = 1`) hold the issuance clock and the deployment's
//!   bucket, the revocation list's counter and the key ring.
//!
//! A grant's `state` is 0 `Pending`, 1 `Active`, 2 `Revoked`; its
//! `forget` is the instant from which a store may forget it (D47), the
//! least integer for a revoked one. A list entry's `kind` is 0 a token's,
//! 1 a grant's, 2 a subject's; a token's and a subject's are one per key.
//! A boolean is an `INTEGER`, 0 or 1.
//!
//! Version 2 adds the session and policy stores (ADR-0021 D90), and only
//! adds: it keeps version 1's floor, so a version-1 janiform still runs on
//! a file at version 2. A session is kept under the digest of its id,
//! never the id (D92). The policies are one row, both sources as text,
//! and a generation the store moves on each replacement.
//!
//! Version 3 gives each session a person digest, `person_h`, the grant
//! stores' key of the same issuer and subject (`sql_encode::person_key`),
//! and an index on it, for the lookup by person (D90, card P2); its
//! migration fills it for the sessions already there, in Rust
//! ([`Backfill::SessionPersons`]), since SQLite has no SHA-256. It only
//! adds, and still raises the floor to 3: a janiform below 3 cannot keep
//! the person digest, so a session it saved on the file would have none.
//! No janiform below 3 opens a file at version 3, so every session on it
//! has a person digest. A version that only adds, and needs nothing kept
//! that an older janiform cannot keep, keeps the floor (D91), as version
//! 4 does.
//!
//! Version 4 adds the pending store's table (ADR-0024): a pending login or
//! pending authorization, by its kind (0 a login, 1 an authorization) and
//! the SHA-256 digest of the bearer value the browser holds, never the
//! value (Q4); the person it is bound to, as bytes, and its stale mark,
//! the two things the store reads; every other field of the row as one
//! JSON text it hands back as it was put; and `expires_at`, with an index
//! on it, so the delete of the dead each call makes reads only the dead
//! (Q2). It only adds: no version-3 janiform reads or writes the table, so
//! it keeps version 3's floor, and a version-3 janiform still runs on a
//! file at version 4 (D91).
//!
//! Version 5 gives each pending authorization the instant `/authorize`
//! accepted its request, `created_s` and `created_ns`, both `NULL` for a
//! login, which the consent page and answer measure freshness at (D18b;
//! ADR-0024 Q4). It only adds, and still raises the floor to 5, as
//! version 3 did: a janiform below 5 cannot keep the creation time, so a
//! pending authorization it put on the file would have none, and one with
//! none is undecodable. No janiform below 5 opens a file at version 5.
//! The migration fills nothing: nothing in a row says when its request
//! was made, so a pending authorization a janiform below 5 put is refused
//! as undecodable until it dies at `LOGIN_TTL`, and is then deleted with
//! the other dead.
//!
//! Version 6 adds an index on a session's expiry, so the delete of the
//! expired each `save` makes reads only them (janiform#123). It only adds,
//! and nothing of it needs keeping by an older janiform: it keeps version
//! 5's floor, and a version-5 janiform still runs on a file at version 6,
//! deleting no expired session.
//!
//! Version 7 numbers each give-way of the issuance limit in the order the
//! store made them, `gave_way_n`, so the one forgotten past the 64 kept is
//! the one made longest ago, not the one whose instance's clock is furthest
//! behind (janiform#191). It only adds. A give-way with no number, made
//! before the migration or by a janiform below version 7 after it, is
//! forgotten first; one such a janiform makes again for an instance that
//! has a number leaves the number as it was, so it keeps its older place;
//! and such a janiform still drops by the clocks. Each ends a cooldown
//! early at worst, as version 6 did. So it keeps version 5's floor, and a
//! version-6 janiform still runs on a file at version 7. The migration
//! fills nothing.
//!
//! Version 8 adds the workspace store's tables (ADR-0030 D127), in every
//! build, with the feature `workspaces` or without it: another dependency
//! can turn a feature on, and that must not change which files open (D137).
//! It only adds: no version-7 janiform reads or writes them, so it keeps
//! version 5's floor, and a version-7 janiform still runs on a file at
//! version 8.
//!
//! In those tables a person is their digest, `person_h`, with the issuer and
//! the subject beside it where a call reads them back. Words someone typed
//! (a title, a label, a message) are bytes, as ids are, since they can hold a
//! NUL. `roles` is a JSON list, `actor` and `change` are JSON objects
//! (`sql_encode::workspaces`), and an attribute's value is JSON text or a
//! JSON boolean. A generation and a floor are any `u64`, kept so that they
//! order and add up as they do outside: 0 is the least integer
//! (`sql_encode::workspaces::ordered`).

/// The tables of every version, by name: a file that holds any of them
/// and records no version is neither new nor migrated (ADR-0021 D91).
pub(super) const TABLES: &[&str] = &[
    "schema_version",
    "assertions",
    "issuance",
    "issuance_shares",
    "issuance_instances",
    "codes",
    "grants",
    "refresh",
    "subjects",
    "revocation_counter",
    "revocations",
    "consents",
    "key_ring",
    "sessions",
    "policies",
    "pending",
    "workspaces",
    "workspace_members",
    "workspace_rules",
    "workspace_blocks",
    "workspace_yeses",
    "workspace_invitations",
    "workspace_offers",
    "workspace_history",
    "attribute_generations",
    "everyones_generation",
    "attribute_floors",
    "event_receipts",
];

/// The table that records the file's version and its floor, the oldest
/// janiform version that can run on it (ADR-0021 D91).
pub(super) const VERSION_TABLE: &str = "CREATE TABLE IF NOT EXISTS schema_version (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL,
    floor INTEGER NOT NULL
) STRICT";

/// One version of the schema: its number, its floor, and the statements
/// that bring the version before it to this one.
#[derive(Debug, Clone, Copy)]
pub(super) struct SchemaVersion {
    pub(super) version: i32,
    /// The oldest janiform version that can run on this one. An ordinary
    /// version only adds, and keeps the floor of the one before; a
    /// breaking version raises it to itself.
    pub(super) floor: i32,
    pub(super) statements: &'static [&'static str],
    /// What the migration computes in Rust after the statements, in the
    /// same transaction, for a value SQLite cannot compute itself.
    pub(super) backfill: Option<Backfill>,
}

/// A step of a migration written in Rust, not SQL (ADR-0021 D91: a
/// version may fill new columns from old ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Backfill {
    /// Version 3: every session with no `person_h` is given the person
    /// digest of its issuer and subject.
    SessionPersons,
}

/// Every version, oldest first. The last is [`super::SQLITE_SCHEMA_VERSION`].
pub(super) const VERSIONS: &[SchemaVersion] = &[
    SchemaVersion {
        version: 1,
        floor: 1,
        statements: V1,
        backfill: None,
    },
    SchemaVersion {
        version: 2,
        floor: 1,
        statements: V2,
        backfill: None,
    },
    SchemaVersion {
        version: 3,
        floor: 3,
        statements: V3,
        backfill: Some(Backfill::SessionPersons),
    },
    SchemaVersion {
        version: 4,
        floor: 3,
        statements: V4,
        backfill: None,
    },
    SchemaVersion {
        version: 5,
        floor: 5,
        statements: V5,
        backfill: None,
    },
    SchemaVersion {
        version: 6,
        floor: 5,
        statements: V6,
        backfill: None,
    },
    SchemaVersion {
        version: 7,
        floor: 5,
        statements: V7,
        backfill: None,
    },
    SchemaVersion {
        version: 8,
        floor: 5,
        statements: V8,
        backfill: None,
    },
];

/// Whether `list` starts at 1, goes up by one, keeps each floor at most
/// its version and never lowers a floor, and ends at `code`.
pub(super) const fn well_formed(list: &[SchemaVersion], code: i32) -> bool {
    if list.is_empty() || list[list.len() - 1].version != code {
        return false;
    }
    let mut i = 0;
    while i < list.len() {
        let v = list[i];
        if v.version != i as i32 + 1 || v.floor < 1 || v.floor > v.version {
            return false;
        }
        if i > 0 && v.floor < list[i - 1].floor {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(well_formed(VERSIONS, super::SQLITE_SCHEMA_VERSION));

/// Version 1, statement by statement.
pub(super) const V1: &[&str] = &[
    // Used client assertions (D21): until `exp`, kept until `keep`.
    "CREATE TABLE assertions (
        key BLOB PRIMARY KEY,
        exp_s INTEGER NOT NULL, exp_ns INTEGER NOT NULL,
        keep_s INTEGER, keep_ns INTEGER
    ) STRICT",
    "CREATE INDEX assertions_keep ON assertions (keep_s, keep_ns)",
    // The issuance limit (D12a, D35): the store's clock and the
    // deployment's bucket in one row.
    "CREATE TABLE issuance (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        clock_s INTEGER, clock_ns INTEGER,
        deployment_s INTEGER, deployment_ns INTEGER
    ) STRICT",
    "INSERT INTO issuance (id) VALUES (1)",
    "CREATE TABLE issuance_shares (
        key BLOB PRIMARY KEY,
        full_s INTEGER NOT NULL, full_ns INTEGER NOT NULL
    ) STRICT",
    "CREATE INDEX issuance_shares_full ON issuance_shares (full_s, full_ns)",
    "CREATE TABLE issuance_instances (
        key BLOB PRIMARY KEY,
        since_s INTEGER, since_ns INTEGER,
        gave_way_s INTEGER, gave_way_ns INTEGER
    ) STRICT",
    "CREATE INDEX issuance_instances_since ON issuance_instances (since_s)
        WHERE since_s IS NOT NULL",
    // Codes, live or the tombstone of a taken one.
    "CREATE TABLE codes (
        digest BLOB PRIMARY KEY,
        redeemed INTEGER NOT NULL,
        grant_id BLOB,
        client_id BLOB NOT NULL, client_h BLOB NOT NULL,
        issuer BLOB NOT NULL, subject BLOB NOT NULL, principal_h BLOB NOT NULL,
        redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL,
        scope TEXT NOT NULL, resource BLOB NOT NULL,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL,
        keep_s INTEGER, keep_ns INTEGER,
        refresh_token INTEGER NOT NULL
    ) STRICT",
    "CREATE INDEX codes_principal_client ON codes (principal_h, client_h)",
    "CREATE INDEX codes_client ON codes (client_h)",
    "CREATE INDEX codes_keep ON codes (keep_s, keep_ns)",
    // Grants.
    "CREATE TABLE grants (
        id_h BLOB PRIMARY KEY,
        id BLOB NOT NULL,
        client_id BLOB NOT NULL, client_h BLOB NOT NULL,
        issuer BLOB NOT NULL, subject BLOB NOT NULL, principal_h BLOB NOT NULL,
        state INTEGER NOT NULL,
        until_s INTEGER, until_ns INTEGER,
        ends_s INTEGER, ends_ns INTEGER,
        forget_s INTEGER, forget_ns INTEGER,
        scope TEXT NOT NULL, resource BLOB NOT NULL,
        generation INTEGER NOT NULL
    ) STRICT",
    "CREATE INDEX grants_principal ON grants (principal_h)",
    "CREATE INDEX grants_client ON grants (client_h)",
    "CREATE INDEX grants_forget ON grants (forget_s, forget_ns)",
    // Refresh tokens, current and used, gone with their grant
    // (`foreign_keys` is on: the store sets it on its connection).
    "CREATE TABLE refresh (
        digest BLOB PRIMARY KEY,
        grant_h BLOB NOT NULL REFERENCES grants (id_h) ON DELETE CASCADE,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL,
        used INTEGER NOT NULL
    ) STRICT",
    "CREATE INDEX refresh_grant ON refresh (grant_h)",
    // Subjects' generation records (D12, D12a), kept for good, by the
    // digest of the issuer and subject alone: nothing reads them back.
    "CREATE TABLE subjects (
        principal_h BLOB PRIMARY KEY,
        generation INTEGER NOT NULL,
        live_until_s INTEGER, live_until_ns INTEGER
    ) STRICT",
    // The revocation list (D12) and its counter (invariant 51).
    "CREATE TABLE revocation_counter (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        last INTEGER NOT NULL
    ) STRICT",
    "INSERT INTO revocation_counter (id, last) VALUES (1, 0)",
    "CREATE TABLE revocations (
        seq INTEGER PRIMARY KEY,
        kind INTEGER NOT NULL,
        key BLOB NOT NULL,
        issuer BLOB, subject BLOB, jti BLOB, grant_id BLOB, below INTEGER,
        until_s INTEGER NOT NULL, until_ns INTEGER NOT NULL
    ) STRICT",
    "CREATE UNIQUE INDEX revocations_one_per_key ON revocations (kind, key)
        WHERE kind <> 1",
    "CREATE INDEX revocations_key ON revocations (kind, key)",
    "CREATE INDEX revocations_until ON revocations (until_s, until_ns)",
    // Remembered consents (D13), by the digest of the issuer, subject,
    // client and resource alone: nothing reads them back.
    "CREATE TABLE consents (
        key BLOB PRIMARY KEY,
        scope TEXT NOT NULL
    ) STRICT",
    // The key ring (ADR-0014), seeds included, as `KeyRing`'s serde form;
    // `NULL` before the first write, read as the empty ring. The
    // generation is the `u64`'s 64 bits (`sql_encode::bits`), bound as a
    // value and compared only for equality: SQL never computes on it
    // (ADR-0019 D80). The generation-0 row exists before the first
    // `replace`, so that one changes a row.
    "CREATE TABLE key_ring (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        generation INTEGER NOT NULL,
        ring TEXT
    ) STRICT",
    "INSERT INTO key_ring (id, generation) VALUES (1, 0)",
];

/// Version 2, statement by statement: the session and policy stores
/// (ADR-0021 D90). It creates two tables and changes nothing version 1
/// reads or writes.
pub(super) const V2: &[&str] = &[
    // Sessions, by the digest of the id (D92): the issuer and subject a
    // load reads back, as bytes; the expiry; the provider's `auth_time`,
    // `NULL` for none.
    "CREATE TABLE sessions (
        digest BLOB PRIMARY KEY,
        issuer BLOB NOT NULL, subject BLOB NOT NULL,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL,
        auth_s INTEGER, auth_ns INTEGER
    ) STRICT",
    // The policies in force: both sources, `NULL` before the first
    // replacement, read as no policies; the generation moves by one on
    // each, added in Rust and bound (ADR-0019 D80), so a handle parses the
    // sources again only when it has moved.
    "CREATE TABLE policies (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        generation INTEGER NOT NULL,
        policy TEXT,
        schema TEXT
    ) STRICT",
    "INSERT INTO policies (id, generation) VALUES (1, 0)",
];

/// Version 3, statement by statement: a person digest on every session,
/// and its index, for the lookup by person (ADR-0021 D90, card P2). The
/// column is `NULL` only until [`Backfill::SessionPersons`] fills it, in
/// the migration's transaction; nothing version 2 reads or writes changes.
pub(super) const V3: &[&str] = &[
    // `person_h` is the digest the grant stores already key a principal
    // under (`principal_h`, `grants::digest::key(Kind::Principal, ..)`), so a
    // person has one digest in every table and the lookup by person reads
    // one index.
    "ALTER TABLE sessions ADD COLUMN person_h BLOB",
    "CREATE INDEX sessions_person ON sessions (person_h)",
];

/// Version 4, statement by statement: the pending store's table and its
/// index (ADR-0024). It creates both and changes nothing version 3 reads
/// or writes.
pub(super) const V4: &[&str] = &[
    // Pending logins and pending authorizations (ADR-0024 Q4), one row
    // each, under the kind and the digest of the bearer value: the
    // login's `state` or the pending authorization's id, never the value.
    // `issuer` and `subject` are the person a pending authorization is
    // bound to, as bytes, both `NULL` for none and for every login;
    // `stale` is its stale mark (D53). `fields` is every other field of
    // the row, as JSON, handed back as it was put. `expires_s` and
    // `expires_ns` are its death on the store's clock (Q2).
    "CREATE TABLE pending (
        kind INTEGER NOT NULL,
        key BLOB NOT NULL,
        issuer BLOB, subject BLOB,
        stale INTEGER NOT NULL,
        fields TEXT NOT NULL,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL,
        PRIMARY KEY (kind, key)
    ) STRICT",
    // Every call deletes the rows dead at its `now` (Q2): through this
    // index, the delete reads only them.
    "CREATE INDEX pending_expires ON pending (expires_s, expires_ns)",
];

/// Version 5, statement by statement: a pending authorization's creation
/// time (D18b; ADR-0024 Q4). Two columns of `pending`, an instant's two,
/// `NULL` for every login; nothing earlier versions read or write changes.
pub(super) const V5: &[&str] = &[
    "ALTER TABLE pending ADD COLUMN created_s INTEGER",
    "ALTER TABLE pending ADD COLUMN created_ns INTEGER",
];

/// Version 6, one statement: an index on a session's expiry, through which
/// each `save` deletes the oldest of the expired (janiform#123).
pub(super) const V6: &[&str] =
    &["CREATE INDEX sessions_expires ON sessions (expires_s, expires_ns)"];

/// Version 7: the order of the give-ways (janiform#191). It adds a column
/// and changes nothing else.
pub(super) const V7: &[&str] = &["ALTER TABLE issuance_instances ADD COLUMN gave_way_n INTEGER"];

/// Version 8, statement by statement: the workspace store's tables and
/// their indexes (ADR-0030 D127, D140). It creates them and changes nothing
/// version 7 reads or writes.
pub(super) const V8: &[&str] = &[
    // Every workspace there was, so that no name or id is given twice
    // (D128). `title` is `NULL` once the workspace is deleted.
    "CREATE TABLE workspaces (
        id_h BLOB PRIMARY KEY,
        id BLOB NOT NULL,
        name TEXT NOT NULL UNIQUE,
        title BLOB
    ) STRICT",
    // `kind` is 0 a person, 1 an agent.
    "CREATE TABLE workspace_members (
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        person_h BLOB NOT NULL,
        issuer BLOB NOT NULL, subject BLOB NOT NULL,
        kind INTEGER NOT NULL,
        roles TEXT NOT NULL, manage INTEGER NOT NULL,
        label BLOB NOT NULL,
        PRIMARY KEY (workspace_h, person_h)
    ) STRICT",
    // One rule for each attribute and value, whose digest is `rule_h`. No
    // rule gives `Manage` (D138), so there is no column to say so.
    "CREATE TABLE workspace_rules (
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        rule_h BLOB NOT NULL,
        attribute BLOB NOT NULL, value TEXT NOT NULL,
        roles TEXT NOT NULL,
        PRIMARY KEY (workspace_h, rule_h)
    ) STRICT",
    "CREATE TABLE workspace_blocks (
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        person_h BLOB NOT NULL,
        issuer BLOB NOT NULL, subject BLOB NOT NULL,
        label BLOB NOT NULL,
        PRIMARY KEY (workspace_h, person_h)
    ) STRICT",
    // Who said yes to finding a workspace in their searches (D138), by the
    // digest alone: nothing reads the person back.
    "CREATE TABLE workspace_yeses (
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        person_h BLOB NOT NULL,
        PRIMARY KEY (workspace_h, person_h)
    ) STRICT",
    // Invitations by the digest of their secret, never the secret (D133).
    "CREATE TABLE workspace_invitations (
        digest BLOB PRIMARY KEY,
        id_h BLOB NOT NULL UNIQUE,
        id BLOB NOT NULL,
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        roles TEXT NOT NULL, manage INTEGER NOT NULL,
        label BLOB NOT NULL,
        actor TEXT NOT NULL,
        made_s INTEGER NOT NULL, made_ns INTEGER NOT NULL,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL
    ) STRICT",
    "CREATE INDEX workspace_invitations_workspace ON workspace_invitations (workspace_h)",
    "CREATE INDEX workspace_invitations_expires ON workspace_invitations (expires_s, expires_ns)",
    // One offer waits for each person in each workspace (D133).
    "CREATE TABLE workspace_offers (
        id_h BLOB PRIMARY KEY,
        id BLOB NOT NULL,
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        person_h BLOB NOT NULL,
        issuer BLOB NOT NULL, subject BLOB NOT NULL,
        roles TEXT NOT NULL, manage INTEGER NOT NULL,
        label BLOB NOT NULL,
        message BLOB,
        actor TEXT NOT NULL,
        made_s INTEGER NOT NULL, made_ns INTEGER NOT NULL,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL,
        UNIQUE (workspace_h, person_h)
    ) STRICT",
    "CREATE INDEX workspace_offers_person ON workspace_offers (person_h)",
    "CREATE INDEX workspace_offers_expires ON workspace_offers (expires_s, expires_ns)",
    // The history stays when its workspace is deleted (D135).
    "CREATE TABLE workspace_history (
        workspace_h BLOB NOT NULL REFERENCES workspaces (id_h),
        seq INTEGER NOT NULL,
        at_s INTEGER NOT NULL, at_ns INTEGER NOT NULL,
        actor TEXT NOT NULL,
        change TEXT NOT NULL,
        PRIMARY KEY (workspace_h, seq)
    ) STRICT",
    // Each person's generation once it has moved, everyone's from the start,
    // and the floors events have named (D140), never an attribute's value.
    "CREATE TABLE attribute_generations (
        person_h BLOB PRIMARY KEY,
        generation INTEGER NOT NULL
    ) STRICT",
    "CREATE TABLE everyones_generation (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        generation INTEGER NOT NULL
    ) STRICT",
    "INSERT INTO everyones_generation (id, generation) VALUES (1, -9223372036854775808)",
    "CREATE TABLE attribute_floors (
        person_h BLOB NOT NULL,
        attribute_h BLOB NOT NULL,
        attribute BLOB NOT NULL,
        revision INTEGER NOT NULL,
        PRIMARY KEY (person_h, attribute_h)
    ) STRICT",
    // The receipt of an event acted on, for whom it was acted on (D140).
    // `target_kind` is 0 for one person and 1 for everyone, who have an empty
    // issuer and subject. So can a person, who is still not everyone. No
    // column of the key is `NULL`, since two `NULL`s are never equal and the
    // key would hold nothing.
    "CREATE TABLE event_receipts (
        source BLOB NOT NULL,
        event_id BLOB NOT NULL,
        target_kind INTEGER NOT NULL CHECK (target_kind IN (0, 1)),
        issuer BLOB NOT NULL,
        subject BLOB NOT NULL,
        expires_s INTEGER NOT NULL, expires_ns INTEGER NOT NULL,
        PRIMARY KEY (source, event_id, target_kind, issuer, subject),
        CHECK (target_kind = 0 OR (length(issuer) = 0 AND length(subject) = 0))
    ) STRICT",
    "CREATE INDEX event_receipts_expires ON event_receipts (expires_s, expires_ns)",
];

#[cfg(test)]
mod tests {
    use super::*;

    const fn v(version: i32, floor: i32) -> SchemaVersion {
        SchemaVersion {
            version,
            floor,
            statements: &[],
            backfill: None,
        }
    }

    /// The list starts at 1, is in order, keeps each floor at most its
    /// version, never lowers a floor, and ends at the code's version
    /// (ADR-0021 D91).
    #[test]
    fn the_versions_are_in_order_and_end_at_the_code_s_version() {
        assert!(well_formed(VERSIONS, super::super::SQLITE_SCHEMA_VERSION));
        assert!(well_formed(&[v(1, 1), v(2, 1), v(3, 3), v(4, 3)], 4));
        assert!(well_formed(
            &[v(1, 1), v(2, 1), v(3, 3), v(4, 3), v(5, 5)],
            5
        ));
        for (bad, code) in [
            (&[][..], 0),
            (&[v(1, 1)][..], 2),
            (&[v(2, 1)][..], 2),
            (&[v(1, 1), v(3, 1)][..], 3),
            (&[v(1, 0)][..], 1),
            (&[v(1, 2)][..], 1),
            (&[v(1, 1), v(2, 2), v(3, 1)][..], 3),
        ] {
            assert!(!well_formed(bad, code), "{bad:?}");
        }
    }

    /// Every table every version creates is named in [`TABLES`], which is
    /// how a file holding some janiform tables and no version is told
    /// apart from an empty one.
    #[test]
    fn every_table_every_version_creates_is_named() {
        for statement in VERSIONS.iter().flat_map(|v| v.statements) {
            if let Some(rest) = statement.strip_prefix("CREATE TABLE ") {
                let name = rest.split_whitespace().next().unwrap();
                assert!(TABLES.contains(&name), "{name}");
            }
        }
        assert!(TABLES.contains(&"schema_version"));
    }

    /// Version 2 only adds, and so keeps version 1's floor: every
    /// statement creates a table or an index of its own, or fills a row of
    /// a table it created, and names no table of version 1 (ADR-0021 D91).
    #[test]
    fn version_2_only_adds_and_keeps_the_floor() {
        assert_eq!((VERSIONS[1].version, VERSIONS[1].floor), (2, 1));
        let mut made = Vec::new();
        for statement in V2 {
            let words: Vec<&str> = statement.split_whitespace().collect();
            match words[..] {
                ["CREATE", "TABLE", name, ..] | ["CREATE", "INDEX", _, "ON", name, ..] => {
                    made.push(name)
                }
                ["INSERT", "INTO", name, ..] => {
                    assert!(made.contains(&name), "{statement}")
                }
                _ => panic!("version 2 does more than add: {statement}"),
            }
        }
        for statement in V1 {
            if let Some(rest) = statement.strip_prefix("CREATE TABLE ") {
                let name = rest.split_whitespace().next().unwrap();
                assert!(!made.contains(&name), "version 2 makes {name} again");
            }
        }
    }

    /// Version 3's floor is 3: a store at version 3 opens a file at
    /// version 3, and a store at version 1 or 2 is refused it with
    /// `BelowFloor`, the floor the file records being the highest of
    /// the versions' floors. The version is a column of its own on
    /// `sessions`, an index on that column, and the Rust step that fills
    /// it (ADR-0021 D91).
    #[test]
    fn version_3_raises_the_floor_to_3() {
        use super::super::{admits_at, SqliteError};
        assert_eq!((VERSIONS[2].version, VERSIONS[2].floor), (3, 3));
        let floor = VERSIONS[..3].iter().map(|v| v.floor).max().unwrap();
        assert_eq!(floor, 3);
        assert!(admits_at(3, 3, floor).is_ok());
        for code in [1, 2] {
            let got = admits_at(code, 3, floor);
            assert!(
                matches!(
                    got,
                    Err(SqliteError::BelowFloor {
                        version: 3,
                        floor: 3
                    })
                ),
                "a store at version {code}: {got:?}"
            );
        }
        assert_eq!(VERSIONS[2].backfill, Some(Backfill::SessionPersons));
        for statement in V3 {
            let words: Vec<&str> = statement.split_whitespace().collect();
            match words[..] {
                ["ALTER", "TABLE", "sessions", "ADD", "COLUMN", "person_h", "BLOB"] => {}
                ["CREATE", "INDEX", "sessions_person", "ON", "sessions", "(person_h)"] => {}
                _ => panic!("version 3 does more than add: {statement}"),
            }
        }
        assert!(
            VERSIONS
                .iter()
                .filter(|v| v.version != 3)
                .all(|v| v.backfill.is_none()),
            "only version 3 computes in Rust"
        );
    }

    /// Version 4 only adds, and so keeps version 3's floor: a store at
    /// version 3 opens a file at version 4, and so does one at version 4,
    /// and a store at version 1 or 2 is still refused it. Its statements
    /// create the pending table and its index and nothing else, and name no
    /// table of an earlier version (ADR-0021 D91; ADR-0024).
    #[test]
    fn version_4_only_adds_and_keeps_version_3_s_floor() {
        use super::super::{admits_at, SqliteError};
        assert_eq!((VERSIONS[3].version, VERSIONS[3].floor), (4, 3));
        let floor = VERSIONS[..4].iter().map(|v| v.floor).max().unwrap();
        assert_eq!(floor, 3);
        for code in [3, 4] {
            assert!(
                admits_at(code, 4, floor).is_ok(),
                "a store at version {code}"
            );
        }
        for code in [1, 2] {
            let got = admits_at(code, 4, floor);
            assert!(
                matches!(
                    got,
                    Err(SqliteError::BelowFloor {
                        version: 4,
                        floor: 3
                    })
                ),
                "a store at version {code}: {got:?}"
            );
        }
        assert_eq!(VERSIONS[3].backfill, None);
        let mut made = Vec::new();
        for statement in V4 {
            let words: Vec<&str> = statement.split_whitespace().collect();
            match words[..] {
                ["CREATE", "TABLE", "pending", ..] => made.push("pending"),
                ["CREATE", "INDEX", "pending_expires", "ON", "pending", "(expires_s,", "expires_ns)"] =>
                    {}
                _ => panic!("version 4 does more than add: {statement}"),
            }
        }
        assert_eq!(made, ["pending"]);
        for statement in VERSIONS[..3].iter().flat_map(|v| v.statements) {
            if let Some(rest) = statement.strip_prefix("CREATE TABLE ") {
                let name = rest.split_whitespace().next().unwrap();
                assert_ne!(name, "pending", "an earlier version makes pending");
            }
        }
    }

    /// Version 5's floor is 5: a store at version 5 opens a file at
    /// version 5, and a store at any earlier version is refused it with
    /// `BelowFloor`, since it could put a pending authorization with no
    /// creation time. Its statements add the two columns of an instant to
    /// `pending` and nothing else, and compute nothing in Rust (ADR-0021
    /// D91; ADR-0024 Q4, D18b).
    #[test]
    fn version_5_raises_the_floor_to_5() {
        use super::super::{admits_at, SqliteError};
        assert_eq!((VERSIONS[4].version, VERSIONS[4].floor), (5, 5));
        let floor = VERSIONS.iter().map(|v| v.floor).max().unwrap();
        assert_eq!(floor, 5);
        assert!(admits_at(5, 5, floor).is_ok());
        for code in 1..5 {
            let got = admits_at(code, 5, floor);
            assert!(
                matches!(
                    got,
                    Err(SqliteError::BelowFloor {
                        version: 5,
                        floor: 5
                    })
                ),
                "a store at version {code}: {got:?}"
            );
        }
        assert_eq!(VERSIONS[4].backfill, None);
        assert_eq!(
            V5,
            [
                "ALTER TABLE pending ADD COLUMN created_s INTEGER",
                "ALTER TABLE pending ADD COLUMN created_ns INTEGER",
            ]
        );
    }

    /// Version 6 only adds an index, and so keeps version 5's floor: a
    /// store at version 5 still opens a file at version 6 (ADR-0021 D91;
    /// janiform#123).
    #[test]
    fn version_6_adds_an_index_and_keeps_the_floor() {
        use super::super::admits_at;
        assert_eq!((VERSIONS[5].version, VERSIONS[5].floor), (6, 5));
        assert!(admits_at(5, 6, 5).is_ok());
        assert_eq!(VERSIONS[5].backfill, None);
        assert_eq!(
            V6,
            ["CREATE INDEX sessions_expires ON sessions (expires_s, expires_ns)"]
        );
    }

    /// Version 7 only adds a column, and so keeps version 5's floor: a
    /// store at version 6 still runs beside it (ADR-0021 D91;
    /// janiform#191).
    #[test]
    fn version_7_adds_a_column_and_keeps_the_floor() {
        use super::super::admits_at;
        assert_eq!((VERSIONS[6].version, VERSIONS[6].floor), (7, 5));
        assert!(admits_at(6, 7, 5).is_ok());
        assert_eq!(VERSIONS[6].backfill, None);
        assert_eq!(
            V7,
            ["ALTER TABLE issuance_instances ADD COLUMN gave_way_n INTEGER"]
        );
    }

    /// Version 8 only adds, and so keeps version 5's floor: a store at
    /// version 7 still opens a file at version 8. Every statement creates a
    /// table no earlier version has, or an index on one, or fills a row of
    /// one (ADR-0021 D91; ADR-0030).
    #[test]
    fn version_8_only_adds_and_keeps_the_floor() {
        use super::super::admits_at;
        assert_eq!((VERSIONS[7].version, VERSIONS[7].floor), (8, 5));
        assert!(admits_at(7, 8, 5).is_ok());
        assert_eq!(VERSIONS[7].backfill, None);
        let earlier: Vec<&str> = VERSIONS[..7]
            .iter()
            .flat_map(|v| v.statements)
            .filter_map(|s| s.strip_prefix("CREATE TABLE ")?.split_whitespace().next())
            .collect();
        let mut made = Vec::new();
        for statement in V8 {
            let words: Vec<&str> = statement.split_whitespace().collect();
            match words[..] {
                ["CREATE", "TABLE", name, ..] => {
                    assert!(!earlier.contains(&name), "version 8 makes {name} again");
                    made.push(name);
                }
                ["CREATE", "INDEX", _, "ON", name, ..] | ["INSERT", "INTO", name, ..] => {
                    assert!(made.contains(&name), "{statement}")
                }
                _ => panic!("version 8 does more than add: {statement}"),
            }
        }
        assert_eq!(made, TABLES[TABLES.len() - made.len()..]);
    }
}
