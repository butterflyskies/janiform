//! Janiform's schema, versions 1 to 8 (#25 increment 6, the maintainer's
//! O4; #108, #122, ADR-0021 D90; ADR-0024; #156; #361, ADR-0030).
//! `$S` is the quoted schema name. [`VERSIONS`] lists every version with
//! its floor and its statements; [`super::PostgresConfig::migrate`] runs
//! each version the schema has not recorded, in order, each in one
//! transaction, and never drops or rewrites what is there (ADR-0021 D91).
//!
//! The logical shape, which a later SQLite store can keep in its own
//! dialect:
//!
//! - every instant is two columns, `_s` (`bigint` seconds since the
//!   epoch, rounded down) and `_ns` (`integer` nanoseconds past them);
//!   both `NULL` is never;
//! - a key built from ids a host or a client chose (a client id of up to
//!   2,048 bytes, a `jti`, an issuer and subject) is their SHA-256 digest
//!   (`_h`, or `key`), and the ids a call reads back are kept beside it
//!   as their UTF-8 bytes (`bytea`, `sql_encode::id_text`), not as text,
//!   which refuses a NUL (SQLSTATE 22021) that a `String` holds: a client
//!   id, an issuer, a subject, a resource, a grant id and a `jti` alike.
//!   `subjects` and `consents` keep the digest alone: no call reads their
//!   ids back, so a person's ids are not kept there in the clear;
//! - single rows (`id = 1`) hold the issuance clock and the deployment's
//!   bucket, the revocation list's counter and the key ring, each locked
//!   by the calls that change it.
//!
//! A grant's `state` is 0 `Pending`, 1 `Active`, 2 `Revoked`; its
//! `forget` is the instant from which a store may forget it (D47), the
//! least `bigint` for a revoked one. A list entry's `kind` is 0 a token's,
//! 1 a grant's, 2 a subject's; a token's and a subject's are one per key.
//!
//! Version 2 adds the session and policy stores (ADR-0021 D90), and only
//! adds: it keeps version 1's floor, so a version-1 janiform still runs on
//! a schema at version 2 while it is rolled out or back. A session is kept
//! under the digest of its id, never the id (D92). The policies are one
//! row, both sources as text, and a generation each replacement moves.
//!
//! Version 3 gives each session a person digest, `person_h`, the grant
//! store's key of the same issuer and subject (`sql_encode::person_key`),
//! and an index on it, for the lookup by person (D90, card P2); its
//! migration fills it for the sessions already there with `sha256()`, in
//! SQL, byte for byte what Rust computes. It only adds, and still raises
//! the floor to 3: a janiform below 3 cannot keep the person digest, so a
//! session it saved in the schema would have none. No janiform below 3
//! runs on a schema at version 3, so every session in it has a person
//! digest. A version that only adds, and needs nothing kept that an
//! older janiform cannot keep, keeps the floor (D91).
//!
//! Version 4 adds the pending store's table (ADR-0024), the shape of the
//! SQLite store's: a pending login or pending authorization by its kind
//! (0 a login, 1 an authorization) and the SHA-256 digest of the bearer
//! value the browser holds, never the value (Q4); the person it is bound
//! to, as bytes, and its stale mark, the two things the store reads;
//! every other field as one JSON text it hands back as it was put; and
//! `expires_at`, with an index on it, so the delete of the dead each call
//! makes reads only the dead (Q2). Beside it, `pending_kinds`, one row
//! per kind, which a `put` locks before it counts, so the count and the
//! insert are one step across connections (Q1). It only adds: no
//! version-3 janiform reads or writes either table, so it keeps version
//! 3's floor (D91).
//!
//! Version 5 gives each pending authorization the instant `/authorize`
//! accepted its request, `created_s` and `created_ns`, both `NULL` for a
//! login, which the consent page and answer measure freshness at (D18b;
//! ADR-0024 Q4), the SQLite store's version 5. It only adds, and still
//! raises the floor to 5, as version 3 did: a janiform below 5 cannot keep
//! the creation time, so a pending authorization it put in the schema
//! would have none, and one with none is undecodable. No janiform below 5
//! runs on a schema at version 5. The migration fills nothing: nothing in
//! a row says when its request was made, so a pending authorization a
//! janiform below 5 put is refused as undecodable until it dies at
//! `LOGIN_TTL`, and is then deleted with the other dead.
//!
//! Version 6 adds an index on a session's expiry, the SQLite store's
//! version 6, so the delete of the expired each `save` makes reads only
//! them (janiform#123). It only adds, and nothing of it needs keeping by an
//! older janiform: it keeps version 5's floor, and a version-5 janiform
//! still runs on a schema at version 6, deleting no expired session.
//!
//! Version 7 numbers each give-way of the issuance limit in the order the
//! store made them, `gave_way_n`, the SQLite store's version 7, so the one
//! forgotten past the 64 kept is the one made longest ago, not the one
//! whose instance's clock is furthest behind (janiform#191). It only adds.
//! A give-way with no number, made before the migration or by a janiform
//! below version 7 after it, is forgotten first; one such a janiform makes
//! again for an instance that has a number leaves the number as it was, so
//! it keeps its older place; and such a janiform still drops by the clocks.
//! Each ends a cooldown early at worst, as version 6 did. So it keeps
//! version 5's floor, and a version-6 janiform still runs on a schema at
//! version 7. The migration fills nothing.
//!
//! Version 8 adds the workspace store's tables (ADR-0030 D127), the SQLite
//! store's version 8, in every build, with the feature `workspaces` or
//! without it: another dependency can turn a feature on, and that must not
//! change which schemas a store runs on (D137). It only adds: no version-7
//! janiform reads or writes them, so it keeps version 5's floor, and a
//! version-7 janiform still runs on a schema at version 8.
//!
//! In those tables a person is their digest, `person_h`, with the issuer and
//! the subject beside it where a call reads them back. Words someone typed
//! (a title, a label, a message) are `bytea`, as ids are, since they can hold
//! a NUL. `roles` is a JSON list, `actor` and `change` are JSON objects
//! (`sql_encode::workspaces`), and an attribute's value is JSON text or a
//! JSON boolean. A generation and a floor are any `u64`, kept so that they
//! order and add up as they do outside: 0 is the least `bigint`
//! (`sql_encode::workspaces::ordered`). A receipt's key is one digest of its
//! five values, where SQLite's is the five themselves.

/// The tables of every version, by name: a schema that holds a relation
/// of any of these names and records no version is neither new nor
/// migrated, and one that holds none is empty, and a store gives it the
/// schema at its first connect (ADR-0021 D91).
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
    "pending_kinds",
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

/// The table that records the schema's version and its floor, the oldest
/// janiform version that can run on it (ADR-0021 D91).
pub(super) const VERSION_TABLE: &str = "CREATE TABLE IF NOT EXISTS $S.schema_version (
    id integer PRIMARY KEY CHECK (id = 1),
    version integer NOT NULL,
    floor integer NOT NULL
)";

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
}

/// Every version, oldest first. The last is [`super::POSTGRES_SCHEMA_VERSION`].
pub(super) const VERSIONS: &[SchemaVersion] = &[
    SchemaVersion {
        version: 1,
        floor: 1,
        statements: V1,
    },
    SchemaVersion {
        version: 2,
        floor: 1,
        statements: V2,
    },
    SchemaVersion {
        version: 3,
        floor: 3,
        statements: V3,
    },
    SchemaVersion {
        version: 4,
        floor: 3,
        statements: V4,
    },
    SchemaVersion {
        version: 5,
        floor: 5,
        statements: V5,
    },
    SchemaVersion {
        version: 6,
        floor: 5,
        statements: V6,
    },
    SchemaVersion {
        version: 7,
        floor: 5,
        statements: V7,
    },
    SchemaVersion {
        version: 8,
        floor: 5,
        statements: V8,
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

const _: () = assert!(well_formed(VERSIONS, super::POSTGRES_SCHEMA_VERSION));

/// Version 1, statement by statement.
pub(super) const V1: &[&str] = &[
    // Used client assertions (D21): until `exp`, kept until `keep`.
    "CREATE TABLE $S.assertions (
        key bytea PRIMARY KEY,
        exp_s bigint NOT NULL, exp_ns integer NOT NULL,
        keep_s bigint, keep_ns integer
    )",
    "CREATE INDEX assertions_keep ON $S.assertions (keep_s, keep_ns)",
    // The issuance limit (D12a, D35): the store's clock and the
    // deployment's bucket in one row, which serializes every charge.
    "CREATE TABLE $S.issuance (
        id integer PRIMARY KEY CHECK (id = 1),
        clock_s bigint, clock_ns integer,
        deployment_s bigint, deployment_ns integer
    )",
    "INSERT INTO $S.issuance (id) VALUES (1)",
    "CREATE TABLE $S.issuance_shares (
        key bytea PRIMARY KEY,
        full_s bigint NOT NULL, full_ns integer NOT NULL
    )",
    "CREATE INDEX issuance_shares_full ON $S.issuance_shares (full_s, full_ns)",
    "CREATE TABLE $S.issuance_instances (
        key bytea PRIMARY KEY,
        since_s bigint, since_ns integer,
        gave_way_s bigint, gave_way_ns integer
    )",
    "CREATE INDEX issuance_instances_since ON $S.issuance_instances (since_s)
        WHERE since_s IS NOT NULL",
    // Codes, live or the tombstone of a taken one.
    "CREATE TABLE $S.codes (
        digest bytea PRIMARY KEY,
        redeemed boolean NOT NULL,
        grant_id bytea,
        client_id bytea NOT NULL, client_h bytea NOT NULL,
        issuer bytea NOT NULL, subject bytea NOT NULL, principal_h bytea NOT NULL,
        redirect_uri text NOT NULL, code_challenge text NOT NULL,
        scope text NOT NULL, resource bytea NOT NULL,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL,
        keep_s bigint, keep_ns integer,
        refresh_token boolean NOT NULL
    )",
    "CREATE INDEX codes_principal_client ON $S.codes (principal_h, client_h)",
    "CREATE INDEX codes_client ON $S.codes (client_h)",
    "CREATE INDEX codes_keep ON $S.codes (keep_s, keep_ns)",
    // Grants.
    "CREATE TABLE $S.grants (
        id_h bytea PRIMARY KEY,
        id bytea NOT NULL,
        client_id bytea NOT NULL, client_h bytea NOT NULL,
        issuer bytea NOT NULL, subject bytea NOT NULL, principal_h bytea NOT NULL,
        state smallint NOT NULL,
        until_s bigint, until_ns integer,
        ends_s bigint, ends_ns integer,
        forget_s bigint, forget_ns integer,
        scope text NOT NULL, resource bytea NOT NULL,
        generation bigint NOT NULL
    )",
    "CREATE INDEX grants_principal ON $S.grants (principal_h)",
    "CREATE INDEX grants_client ON $S.grants (client_h)",
    "CREATE INDEX grants_forget ON $S.grants (forget_s, forget_ns)",
    // Refresh tokens, current and used, gone with their grant.
    "CREATE TABLE $S.refresh (
        digest bytea PRIMARY KEY,
        grant_h bytea NOT NULL REFERENCES $S.grants (id_h) ON DELETE CASCADE,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL,
        used boolean NOT NULL
    )",
    "CREATE INDEX refresh_grant ON $S.refresh (grant_h)",
    // Subjects' generation records (D12, D12a), kept for good, by the
    // digest of the issuer and subject alone: nothing reads them back.
    "CREATE TABLE $S.subjects (
        principal_h bytea PRIMARY KEY,
        generation bigint NOT NULL,
        live_until_s bigint, live_until_ns integer
    )",
    // The revocation list (D12) and its counter (invariant 51).
    "CREATE TABLE $S.revocation_counter (
        id integer PRIMARY KEY CHECK (id = 1),
        last bigint NOT NULL
    )",
    "INSERT INTO $S.revocation_counter (id, last) VALUES (1, 0)",
    "CREATE TABLE $S.revocations (
        seq bigint PRIMARY KEY,
        kind smallint NOT NULL,
        key bytea NOT NULL,
        issuer bytea, subject bytea, jti bytea, grant_id bytea, below bigint,
        until_s bigint NOT NULL, until_ns integer NOT NULL
    )",
    "CREATE UNIQUE INDEX revocations_one_per_key ON $S.revocations (kind, key)
        WHERE kind <> 1",
    "CREATE INDEX revocations_key ON $S.revocations (kind, key)",
    "CREATE INDEX revocations_until ON $S.revocations (until_s, until_ns)",
    // Remembered consents (D13), by the digest of the issuer, subject,
    // client and resource alone: nothing reads them back.
    "CREATE TABLE $S.consents (
        key bytea PRIMARY KEY,
        scope text NOT NULL
    )",
    // The key ring (ADR-0014), seeds included, as `KeyRing`'s serde form;
    // `NULL` before the first write, read as the empty ring. The
    // generation is the `u64`'s 64 bits (`sql_encode::bits`), compared
    // only for equality, so 0 is 0 and one past `i64::MAX` is negative.
    "CREATE TABLE $S.key_ring (
        id integer PRIMARY KEY CHECK (id = 1),
        generation bigint NOT NULL,
        ring text
    )",
    "INSERT INTO $S.key_ring (id, generation) VALUES (1, 0)",
];

/// Version 2, statement by statement: the session and policy stores
/// (ADR-0021 D90). It creates two tables and changes nothing version 1
/// reads or writes.
pub(super) const V2: &[&str] = &[
    // Sessions, by the digest of the id (D92): the issuer and subject a
    // load reads back, as bytes; the expiry; the provider's `auth_time`,
    // `NULL` for none.
    "CREATE TABLE $S.sessions (
        digest bytea PRIMARY KEY,
        issuer bytea NOT NULL, subject bytea NOT NULL,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL,
        auth_s bigint, auth_ns integer
    )",
    // The policies in force: both sources, `NULL` before the first
    // replacement, read as no policies; the generation moves by one on
    // each, added in Rust and bound, under the row's lock, so an instance
    // parses the sources again only when it has moved.
    "CREATE TABLE $S.policies (
        id integer PRIMARY KEY CHECK (id = 1),
        generation bigint NOT NULL,
        policy text,
        schema text
    )",
    "INSERT INTO $S.policies (id, generation) VALUES (1, 0)",
];

/// The person digest of a session's `issuer` and `subject` columns, in
/// SQL: SHA-256 of the byte 6 (`grants::digest::Kind::Principal`), then each
/// column's length in bytes as eight big-endian bytes (`int8send`) and its
/// bytes, which is `sql_encode::person_key`. Every function is
/// `pg_catalog`'s, named so (`migrate` runs with `search_path =
/// pg_catalog` as well). A macro, so version 3's statement and the test
/// that checks it against Rust (`pg_person_key_in_sql_is_the_rust_one`,
/// `src/postgres.rs`) are one text.
macro_rules! person_key_sql {
    () => {
        "pg_catalog.sha256(pg_catalog.decode('06', 'hex') \
         || pg_catalog.int8send(pg_catalog.length(issuer)::bigint) || issuer \
         || pg_catalog.int8send(pg_catalog.length(subject)::bigint) || subject)"
    };
}

/// `person_key_sql!` as a value, for the tests that run it.
#[cfg(test)]
pub(super) const PERSON_KEY_SQL: &str = person_key_sql!();

/// Version 3, statement by statement: a person digest on every session,
/// filled for the sessions already there, and its index, for the lookup
/// by person (ADR-0021 D90, card P2). The column is `NULL` only between
/// the first statement and the second, in the migration's transaction;
/// nothing version 2 reads or writes changes.
pub(super) const V3: &[&str] = &[
    // `person_h` is the digest the grant stores already key a principal
    // under (`principal_h`, `grants::digest::key(Kind::Principal, ..)`), so a
    // person has one digest in every table and the lookup by person reads
    // one index.
    "ALTER TABLE $S.sessions ADD COLUMN person_h bytea",
    concat!(
        "UPDATE $S.sessions SET person_h = ",
        person_key_sql!(),
        " WHERE person_h IS NULL"
    ),
    "CREATE INDEX sessions_person ON $S.sessions (person_h)",
];

/// Version 4, statement by statement: the pending store's table, its
/// index, and the row per kind a `put` locks (ADR-0024). It creates them
/// and changes nothing version 3 reads or writes.
pub(super) const V4: &[&str] = &[
    // Pending logins and pending authorizations (ADR-0024 Q4), one row
    // each, under the kind and the digest of the bearer value: the
    // login's `state` or the pending authorization's id, never the value.
    // `issuer` and `subject` are the person a pending authorization is
    // bound to, as bytes, both `NULL` for none and for every login;
    // `stale` is its stale mark (D53). `fields` is every other field of
    // the row, as JSON, handed back as it was put. `expires_s` and
    // `expires_ns` are its death on the store's clock (Q2).
    "CREATE TABLE $S.pending (
        kind smallint NOT NULL,
        key bytea NOT NULL,
        issuer bytea, subject bytea,
        stale boolean NOT NULL,
        fields text NOT NULL,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL,
        PRIMARY KEY (kind, key)
    )",
    // Every call deletes the rows dead at its `now` (Q2): through this
    // index, the delete reads only them.
    "CREATE INDEX pending_expires ON $S.pending (expires_s, expires_ns)",
    // One row per kind, which every `put` locks (`FOR UPDATE`) before it
    // counts that kind's rows, so two `put`s of one kind on two
    // connections count and insert one after the other, and the cap holds
    // across connections (Q1). It holds nothing but the lock.
    "CREATE TABLE $S.pending_kinds (
        kind smallint PRIMARY KEY CHECK (kind IN (0, 1))
    )",
    "INSERT INTO $S.pending_kinds (kind) VALUES (0), (1)",
];

/// Version 5, statement by statement: a pending authorization's creation
/// time (D18b; ADR-0024 Q4). Two columns of `pending`, an instant's two,
/// `NULL` for every login; nothing earlier versions read or write changes.
pub(super) const V5: &[&str] = &[
    "ALTER TABLE $S.pending ADD COLUMN created_s bigint",
    "ALTER TABLE $S.pending ADD COLUMN created_ns integer",
];

/// Version 6, one statement: an index on a session's expiry, through which
/// each `save` deletes the oldest of the expired (janiform#123).
pub(super) const V6: &[&str] =
    &["CREATE INDEX sessions_expires ON $S.sessions (expires_s, expires_ns)"];

/// Version 7: the order of the give-ways (janiform#191). It adds a column
/// and changes nothing else.
pub(super) const V7: &[&str] = &["ALTER TABLE $S.issuance_instances ADD COLUMN gave_way_n bigint"];

/// Version 8, statement by statement: the workspace store's tables and
/// their indexes (ADR-0030 D127, D140). It creates them and changes nothing
/// version 7 reads or writes.
pub(super) const V8: &[&str] = &[
    // Every workspace there was, so that no name or id is given twice
    // (D128). `title` is `NULL` once the workspace is deleted.
    "CREATE TABLE $S.workspaces (
        id_h bytea PRIMARY KEY,
        id bytea NOT NULL,
        name text NOT NULL UNIQUE,
        title bytea
    )",
    // `kind` is 0 a person, 1 an agent.
    "CREATE TABLE $S.workspace_members (
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        person_h bytea NOT NULL,
        issuer bytea NOT NULL, subject bytea NOT NULL,
        kind smallint NOT NULL,
        roles text NOT NULL, manage boolean NOT NULL,
        label bytea NOT NULL,
        PRIMARY KEY (workspace_h, person_h)
    )",
    // One rule for each attribute and value, whose digest is `rule_h`. No
    // rule gives `Manage` (D138), so there is no column to say so.
    "CREATE TABLE $S.workspace_rules (
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        rule_h bytea NOT NULL,
        attribute bytea NOT NULL, value text NOT NULL,
        roles text NOT NULL,
        PRIMARY KEY (workspace_h, rule_h)
    )",
    "CREATE TABLE $S.workspace_blocks (
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        person_h bytea NOT NULL,
        issuer bytea NOT NULL, subject bytea NOT NULL,
        label bytea NOT NULL,
        PRIMARY KEY (workspace_h, person_h)
    )",
    // Who said yes to finding a workspace in their searches (D138), by the
    // digest alone: nothing reads the person back.
    "CREATE TABLE $S.workspace_yeses (
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        person_h bytea NOT NULL,
        PRIMARY KEY (workspace_h, person_h)
    )",
    // Invitations by the digest of their secret, never the secret (D133).
    "CREATE TABLE $S.workspace_invitations (
        digest bytea PRIMARY KEY,
        id_h bytea NOT NULL UNIQUE,
        id bytea NOT NULL,
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        roles text NOT NULL, manage boolean NOT NULL,
        label bytea NOT NULL,
        actor text NOT NULL,
        made_s bigint NOT NULL, made_ns integer NOT NULL,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL
    )",
    "CREATE INDEX workspace_invitations_workspace ON $S.workspace_invitations
        (workspace_h, expires_s, expires_ns)",
    "CREATE INDEX workspace_invitations_expires ON $S.workspace_invitations (expires_s, expires_ns)",
    // One offer waits for each person in each workspace (D133).
    "CREATE TABLE $S.workspace_offers (
        id_h bytea PRIMARY KEY,
        id bytea NOT NULL,
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        person_h bytea NOT NULL,
        issuer bytea NOT NULL, subject bytea NOT NULL,
        roles text NOT NULL, manage boolean NOT NULL,
        label bytea NOT NULL,
        message bytea,
        actor text NOT NULL,
        made_s bigint NOT NULL, made_ns integer NOT NULL,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL,
        UNIQUE (workspace_h, person_h)
    )",
    "CREATE INDEX workspace_offers_person ON $S.workspace_offers (person_h)",
    "CREATE INDEX workspace_offers_workspace ON $S.workspace_offers
        (workspace_h, expires_s, expires_ns)",
    "CREATE INDEX workspace_offers_expires ON $S.workspace_offers (expires_s, expires_ns)",
    // The history stays when its workspace is deleted (D135).
    "CREATE TABLE $S.workspace_history (
        workspace_h bytea NOT NULL REFERENCES $S.workspaces (id_h),
        seq bigint NOT NULL,
        at_s bigint NOT NULL, at_ns integer NOT NULL,
        actor text NOT NULL,
        change text NOT NULL,
        PRIMARY KEY (workspace_h, seq)
    )",
    // Each person's generation once it has moved, everyone's from the start,
    // and the floors events have named (D140), never an attribute's value.
    "CREATE TABLE $S.attribute_generations (
        person_h bytea PRIMARY KEY,
        generation bigint NOT NULL
    )",
    "CREATE TABLE $S.everyones_generation (
        id integer PRIMARY KEY CHECK (id = 1),
        generation bigint NOT NULL
    )",
    "INSERT INTO $S.everyones_generation (id, generation) VALUES (1, -9223372036854775808)",
    "CREATE TABLE $S.attribute_floors (
        person_h bytea NOT NULL,
        attribute_h bytea NOT NULL,
        attribute bytea NOT NULL,
        revision bigint NOT NULL,
        PRIMARY KEY (person_h, attribute_h)
    )",
    // The receipt of an event acted on, for whom it was acted on (D140).
    // `target_kind` is 0 for one person and 1 for everyone, who have an empty
    // issuer and subject. So can a person, who is still not everyone.
    // `receipt_h` is the digest of the five values, since a source, an id, an
    // issuer and a subject together can be longer than an index entry may be.
    // The five are kept beside it, and none of them is ever `NULL`.
    "CREATE TABLE $S.event_receipts (
        receipt_h bytea PRIMARY KEY,
        source bytea NOT NULL,
        event_id bytea NOT NULL,
        target_kind smallint NOT NULL CHECK (target_kind IN (0, 1)),
        issuer bytea NOT NULL,
        subject bytea NOT NULL,
        expires_s bigint NOT NULL, expires_ns integer NOT NULL,
        CHECK (target_kind = 0 OR (length(issuer) = 0 AND length(subject) = 0))
    )",
    "CREATE INDEX event_receipts_expires ON $S.event_receipts (expires_s, expires_ns)",
];

#[cfg(test)]
mod tests {
    use super::*;

    const fn v(version: i32, floor: i32) -> SchemaVersion {
        SchemaVersion {
            version,
            floor,
            statements: &[],
        }
    }

    /// The list starts at 1, is in order, keeps each floor at most its
    /// version, never lowers a floor, and ends at the code's version
    /// (ADR-0021 D91).
    #[test]
    fn the_versions_are_in_order_and_end_at_the_code_s_version() {
        assert!(well_formed(VERSIONS, super::super::POSTGRES_SCHEMA_VERSION));
        assert_eq!(
            VERSIONS.last().map(|v| v.version),
            Some(super::super::POSTGRES_SCHEMA_VERSION)
        );
        // An ordinary version keeps the floor, a breaking one raises it.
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
            (&[v(1, 1), v(2, 1), v(1, 1)][..], 1),
            (&[v(1, 0)][..], 1),
            (&[v(1, 2)][..], 1),
            (&[v(1, 1), v(2, 2), v(3, 1)][..], 3),
        ] {
            assert!(!well_formed(bad, code), "{bad:?}");
        }
    }

    /// Every table every version creates is named in [`TABLES`], which is
    /// how a schema holding some janiform tables and no version is told
    /// apart from an empty one.
    #[test]
    fn every_table_every_version_creates_is_named() {
        for statement in VERSIONS.iter().flat_map(|v| v.statements) {
            if let Some(rest) = statement.strip_prefix("CREATE TABLE $S.") {
                let name = rest.split_whitespace().next().unwrap();
                assert!(TABLES.contains(&name), "{name}");
            }
        }
        assert!(VERSION_TABLE.starts_with("CREATE TABLE IF NOT EXISTS $S.schema_version "));
        assert!(TABLES.contains(&"schema_version"));
    }

    /// Version 2 only adds, and so keeps version 1's floor: every
    /// statement creates a table of its own, or fills a row of a table it
    /// created, and names no table of version 1 (ADR-0021 D91).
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

    /// Version 3's floor is 3: a store at version 3 runs on a schema at
    /// version 3, and a store at version 1 or 2 is refused it with
    /// `BelowFloor`, the floor `migrate` records being the highest of the
    /// versions' floors. The version is a column of its own on
    /// `sessions`, filled from that row's own issuer and subject, and an
    /// index on it (ADR-0021 D91). Its fill is `PERSON_KEY_SQL`, the
    /// expression the Rust check runs.
    #[test]
    fn version_3_raises_the_floor_to_3() {
        use super::super::{admits_at, PostgresError};
        assert_eq!((VERSIONS[2].version, VERSIONS[2].floor), (3, 3));
        let floor = VERSIONS[..3].iter().map(|v| v.floor).max().unwrap();
        assert_eq!(floor, 3);
        assert!(admits_at(3, "jf", 3, floor).is_ok());
        for code in [1, 2] {
            let got = admits_at(code, "jf", 3, floor);
            assert!(
                matches!(
                    got,
                    Err(PostgresError::BelowFloor {
                        version: 3,
                        floor: 3,
                        ..
                    })
                ),
                "a store at version {code}: {got:?}"
            );
        }
        assert_eq!(V3.len(), 3);
        assert_eq!(V3[0], "ALTER TABLE $S.sessions ADD COLUMN person_h bytea");
        assert_eq!(
            V3[1],
            format!("UPDATE $S.sessions SET person_h = {PERSON_KEY_SQL} WHERE person_h IS NULL")
        );
        assert_eq!(
            V3[2],
            "CREATE INDEX sessions_person ON $S.sessions (person_h)"
        );
    }

    /// Version 4 only adds, and so keeps version 3's floor: every
    /// statement creates a table of its own, or an index or a row of one
    /// it created, and names no table of an earlier version (ADR-0021
    /// D91; ADR-0024).
    #[test]
    fn version_4_only_adds_and_keeps_the_floor() {
        assert_eq!((VERSIONS[3].version, VERSIONS[3].floor), (4, 3));
        let mut made = Vec::new();
        for statement in V4 {
            let words: Vec<&str> = statement.split_whitespace().collect();
            match words[..] {
                ["CREATE", "TABLE", name, ..] => made.push(name),
                ["CREATE", "INDEX", _, "ON", name, ..] | ["INSERT", "INTO", name, ..] => {
                    assert!(made.contains(&name), "{statement}")
                }
                _ => panic!("version 4 does more than add: {statement}"),
            }
        }
        assert_eq!(made, ["$S.pending", "$S.pending_kinds"]);
        for statement in V1.iter().chain(V2).chain(V3) {
            if let Some(rest) = statement.strip_prefix("CREATE TABLE ") {
                let name = rest.split_whitespace().next().unwrap();
                assert!(!made.contains(&name), "version 4 makes {name} again");
            }
        }
    }

    /// Version 5's floor is 5: a store at version 5 runs on a schema at
    /// version 5, and a store at any earlier version is refused it with
    /// `BelowFloor`, since it could put a pending authorization with no
    /// creation time. Its statements add the two columns of an instant to
    /// `pending` and nothing else (ADR-0021 D91; ADR-0024 Q4, D18b).
    #[test]
    fn version_5_raises_the_floor_to_5() {
        use super::super::{admits_at, PostgresError};
        assert_eq!((VERSIONS[4].version, VERSIONS[4].floor), (5, 5));
        let floor = VERSIONS.iter().map(|v| v.floor).max().unwrap();
        assert_eq!(floor, 5);
        assert!(admits_at(5, "jf", 5, floor).is_ok());
        for code in 1..5 {
            let got = admits_at(code, "jf", 5, floor);
            assert!(
                matches!(
                    got,
                    Err(PostgresError::BelowFloor {
                        version: 5,
                        floor: 5,
                        ..
                    })
                ),
                "a store at version {code}: {got:?}"
            );
        }
        assert_eq!(
            V5,
            [
                "ALTER TABLE $S.pending ADD COLUMN created_s bigint",
                "ALTER TABLE $S.pending ADD COLUMN created_ns integer",
            ]
        );
    }

    /// Version 6 only adds an index, and so keeps version 5's floor: a
    /// store at version 5 still runs on a schema at version 6 (ADR-0021
    /// D91; janiform#123).
    #[test]
    fn version_6_adds_an_index_and_keeps_the_floor() {
        use super::super::admits_at;
        assert_eq!((VERSIONS[5].version, VERSIONS[5].floor), (6, 5));
        assert!(admits_at(5, "jf", 6, 5).is_ok());
        assert_eq!(
            V6,
            ["CREATE INDEX sessions_expires ON $S.sessions (expires_s, expires_ns)"]
        );
    }

    /// Version 7 only adds a column, and so keeps version 5's floor: a
    /// store at version 6 still runs beside it (ADR-0021 D91;
    /// janiform#191).
    #[test]
    fn version_7_adds_a_column_and_keeps_the_floor() {
        use super::super::admits_at;
        assert_eq!((VERSIONS[6].version, VERSIONS[6].floor), (7, 5));
        assert!(admits_at(6, "jf", 7, 5).is_ok());
        assert_eq!(
            V7,
            ["ALTER TABLE $S.issuance_instances ADD COLUMN gave_way_n bigint"]
        );
    }

    /// Version 8 only adds, and so keeps version 5's floor: a store at
    /// version 7 still runs on a schema at version 8. Every statement creates
    /// a table no earlier version has, or an index on one, or fills a row of
    /// one (ADR-0021 D91; ADR-0030).
    #[test]
    fn version_8_only_adds_and_keeps_the_floor() {
        use super::super::admits_at;
        assert_eq!((VERSIONS[7].version, VERSIONS[7].floor), (8, 5));
        assert!(admits_at(7, "jf", 8, 5).is_ok());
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
        let made: Vec<&str> = made.iter().map(|t| t.trim_start_matches("$S.")).collect();
        assert_eq!(made, TABLES[TABLES.len() - made.len()..]);
    }
}
