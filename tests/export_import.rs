//! `Janiform::export` and `Janiform::import` (janiform#128; ADR-0023 D99
//! to D104), on memory stores, from a source whose state was made through
//! the handle's flows (`tests/common/export.rs`):
//!
//! - the ring's seeds are out of an export unless asked for, searched for
//!   as base64url computed here; an import without them leaves the target's
//!   ring empty, the target signs with a key of its own, a source access
//!   token is refused there and its refresh token works; with them the same
//!   token verifies (D101);
//! - sessions are out unless asked for, and with `with_sessions` a source
//!   cookie signs in at the target (D101);
//! - a damaged, foreign or invalid export is refused by `Export::decode`,
//!   each kind as itself, and every store of the target is as it was (D103;
//!   D104, step 1); an export with a section for a store the handle lacks
//!   is refused before any write;
//! - a ring with keys at generation 0 is refused at export
//!   (`UnwrittenRing`) and at decode, and a target holding one refuses an
//!   import; a policy store holding no set exports no policy section, and
//!   that export imports;
//! - a set the target's probe refuses, its `Refused` holding none of the
//!   probe's values in its text or sources, and a target whose ring, grants or
//!   sessions are not empty, each alone, are refused with every store as it
//!   was: the ring among them, for a target whose grants are all forgotten
//!   and for an export without seeds (D104, steps 2 and 3);
//! - a failure after the first write is `Partial`, naming the policy store:
//!   a grant store failing its step, and a second handle's write between
//!   the emptiness read and the grant store's step, which is never merged
//!   (D104, steps 4 and 5);
//! - under `AuditMode::Required` with a failing sink, export returns
//!   `AuditUnacknowledged` and no export; import returns it with its
//!   `Imported` inside; each record names the act, the actor and the
//!   export's contents (ADR-0020 D85);
//! - a workspace made while the stores are read refuses the export, since
//!   the stores are asked after the last read; a store that was read and
//!   can't say whether its database holds any fails the export as
//!   `WorkspaceCheck`, naming the store and holding its error, and one that
//!   fails its read does so with its own variant;
//!   the refusal is audited and its record holds no contents; with
//!   `without_workspaces` no store is asked. Each rule's mutant fails its
//!   test: asked before the reads, or asked with `without_workspaces` too,
//!   an error taken as a no, and the refusal tagged `Error`. The SQL stores'
//!   answers are in `tests/export_round_trip.rs`;
//! - no `DecodeError`, `ImportError` or `janiform::audit` event of these
//!   cases holds a seed, digest, id or `jti` of the fixture, its used
//!   assertion's digest among them (invariant 54).
//!
//! Every test installs the audit event collector, so no callsite's
//! interest is cached as off.

mod common;

use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::audit::{required, Decide, Gate, Sink};
use common::authorize::{host, session, whoami_with, Opts, Upstream, ALICE};
use common::export::{
    assert_holds_none, b64, memory_stores, needles, rewrite, ring, signs_in, source, split, state,
    target, Source, Stores, JOB, SEED_A, SEED_B, SEED_C, SOURCE_POLICY, TARGET_POLICY,
};
use common::policy;
use common::refresh::{clients, refresh, tokens, WEB, WEB_CB};
use common::sentinel::{
    LeakCause, SentinelGrantStore, SentinelKeyStore, SentinelPolicyStore, LEAK_CODE,
};
use common::token::MCP;
use common::trace::{install, Collect};
use janiform::{
    ActorEvidence, AuditMode, AuditOutcome, AuditPoint, BoxFut, ClientId, Clock, CodeRecord,
    CompareAndSet, Decision, DecodeError, Export, ExportError, ExportScope, ExportSection, Facts,
    GrantStoreError, ImportError, IssuerId, KeyRing, KeyStoreError, MemoryPolicyStore,
    MemorySigningKeyStore, OnFail, PartialCause, Policies, PolicyStore, PolicyStoreError, Probe,
    SessionDigest, SigningKeyCounts, SigningKeyStore, StoreError, SubjectDigest, SubjectId,
    TokenDigest,
};
use serde_json::json;

/// Whether `haystack` holds `needle`'s bytes.
fn holds(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// No `janiform::audit` event of an export or an import, and no error
/// text in `errors`, holds a value of the source (invariant 54).
async fn assert_clean(src: &Source, collect: &Collect, errors: &[String]) {
    let needles = needles(src).await;
    for e in errors {
        assert_holds_none("an error", e, &needles);
    }
    let events = collect.0.lock().unwrap().clone();
    let acts: Vec<_> = events
        .iter()
        .filter(|e| {
            e.get("point")
                .is_some_and(|p| p == "export" || p == "import")
        })
        .collect();
    assert!(!acts.is_empty(), "the acts were traced");
    for e in acts {
        assert_holds_none("an audit event", &format!("{e:?}"), &needles);
    }
}

fn text(e: &impl std::fmt::Display, d: &impl std::fmt::Debug) -> String {
    format!("{e} {d:?}")
}

/// The key ids of `ring`, sorted.
fn kids(ring: &KeyRing) -> Vec<String> {
    let mut kids: Vec<String> = ring.keys().iter().map(|k| k.kid().to_string()).collect();
    kids.sort();
    kids
}

/// An export without seeds holds none of them, as base64url computed
/// here; its import leaves the target's ring empty, the target signs with
/// a key of its own, a source access token is refused there, and its
/// refresh token works. With the seeds, the same access token verifies at
/// the target, which holds the source's ring.
#[tokio::test]
async fn seeds_are_out_by_default_and_a_target_without_them_signs_with_a_key_of_its_own() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let plain = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap();
    let plain_bytes = plain.encode();
    let seeded = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_signing_key_seeds())
        .await
        .unwrap();
    let seeded_bytes = seeded.encode();
    for seed in [SEED_A, SEED_B] {
        assert!(!holds(&plain_bytes, &b64(&seed)), "no seed by default");
        assert!(holds(&seeded_bytes, &b64(&seed)), "the seeds when asked");
    }
    assert_eq!(
        plain.contents().signing_keys,
        Some(SigningKeyCounts {
            keys: 2,
            seeds: false
        })
    );
    assert_eq!(split(&plain_bytes).0["signing_key_seeds"], json!(false));
    assert_eq!(split(&seeded_bytes).0["signing_key_seeds"], json!(true));
    assert!(
        !format!("{seeded:?}").contains(&b64(&SEED_A)),
        "Debug shows no seed"
    );

    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let imported =
        t.h.jf
            .import(&JOB, Export::decode(&plain_bytes).unwrap())
            .await
            .unwrap();
    assert_eq!(
        imported.written,
        vec![ExportSection::Policies, ExportSection::Grants]
    );
    assert_eq!(t.keys.load().await.unwrap(), KeyRing::default());
    // The refresh first: the validator's reload for a key id it lacks is
    // spent once per interval (ADR-0008), so the source token presented
    // first would spend it before the target's own key exists.
    let fresh = tokens(&refresh(&t.h.router, WEB, &src.kept.refresh).await);
    assert_eq!(
        whoami_with(&t.h, &fresh.access).await.map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
    assert_eq!(whoami_with(&t.h, &src.kept.access).await, Err(401));
    let source_kids = kids(&src.keys.load().await.unwrap());
    let made = t.keys.load().await.unwrap();
    assert!(!made.keys().is_empty(), "the target made a key");
    for kid in kids(&made) {
        assert!(!source_kids.contains(&kid), "a key of the target's own");
    }

    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let imported =
        t.h.jf
            .import(&JOB, Export::decode(&seeded_bytes).unwrap())
            .await
            .unwrap();
    assert_eq!(
        imported.written,
        vec![
            ExportSection::Policies,
            ExportSection::Grants,
            ExportSection::SigningKeys
        ]
    );
    let moved = t.keys.load().await.unwrap();
    assert_eq!(kids(&moved), source_kids);
    assert_eq!(
        moved.generation(),
        src.keys.load().await.unwrap().generation()
    );
    assert_eq!(
        whoami_with(&t.h, &src.kept.access)
            .await
            .map(|(sub, _)| sub),
        Ok(ALICE.to_string())
    );
    assert_clean(&src, &collect, &[]).await;
}

/// An export without `with_sessions` holds no session, by digest searched
/// here, and its import signs nobody in at the target; with it, both
/// source cookies sign in there.
#[tokio::test]
async fn sessions_are_out_by_default_and_in_when_asked() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let digests: Vec<String> = [&src.cookie, &src.bob_cookie]
        .iter()
        .map(|c| b64(SessionDigest::of(&janiform::SessionId::new(c.as_str())).as_bytes()))
        .collect();
    let plain = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap();
    let with = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_sessions())
        .await
        .unwrap();
    assert_eq!(plain.contents().sessions, None);
    assert_eq!(with.contents().sessions, Some(2));
    let (plain_bytes, with_bytes) = (plain.encode(), with.encode());
    for d in &digests {
        assert!(!holds(&plain_bytes, d), "no session by default");
        assert!(holds(&with_bytes, d), "the sessions when asked");
    }

    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    t.h.jf.import(&JOB, plain).await.unwrap();
    assert_eq!(signs_in(&t.h, &src.cookie).await, None);
    assert!(state(&t).await.sessions.is_empty());

    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let imported = t.h.jf.import(&JOB, with).await.unwrap();
    assert!(imported.written.contains(&ExportSection::Sessions));
    assert_eq!(signs_in(&t.h, &src.cookie).await, Some(ALICE.to_string()));
    assert_eq!(
        signs_in(&t.h, &src.bob_cookie).await,
        Some("bob".to_string())
    );
    assert_clean(&src, &collect, &[]).await;
}

/// Each kind of damaged, foreign or invalid export is refused by `decode`
/// as itself, and the target's four stores are as they were; an export
/// with a policy section, onto a handle with no policy store, is refused
/// before any write.
#[tokio::test]
async fn a_damaged_foreign_or_invalid_export_is_refused_and_every_store_is_as_it_was() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let bytes = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap()
        .encode();
    let seeded = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_signing_key_seeds())
        .await
        .unwrap()
        .encode();
    let with_sessions = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_sessions())
        .await
        .unwrap()
        .encode();
    Export::decode(&bytes).expect("the export as written decodes");
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let before = state(&t).await;
    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 0x01;
    let two_current = |_: &mut serde_json::Value, b: &mut serde_json::Value| {
        for k in b["signing_keys"]["keys"].as_array_mut().unwrap() {
            if let Some(at) = k["state"].get("retired").map(|r| r["at"].clone()) {
                k["state"] = json!({ "current": { "since": at } });
            }
        }
    };
    let cases: Vec<(&str, Vec<u8>, DecodeError)> = vec![
        (
            "a newer version",
            rewrite(&bytes, |h, _| h["version"] = json!(4)),
            DecodeError::Version { version: 4 },
        ),
        (
            "another format",
            rewrite(&bytes, |h, _| h["format"] = json!("another-export")),
            DecodeError::Format,
        ),
        ("a digest that does not match", flipped, DecodeError::Digest),
        (
            "a body cut short",
            bytes[..bytes.len() - 7].to_vec(),
            DecodeError::Length,
        ),
        (
            "an unknown field in a grant",
            rewrite(&bytes, |_, b| b["grants"]["grants"][0]["note"] = json!(1)),
            DecodeError::Malformed { part: "grants" },
        ),
        (
            "an unknown field in the header",
            rewrite(&bytes, |h, _| h["note"] = json!(1)),
            DecodeError::Malformed { part: "header" },
        ),
        (
            "an unknown section",
            rewrite(&bytes, |_, b| b["notes"] = json!([])),
            DecodeError::Malformed { part: "body" },
        ),
        (
            "counts that disagree with the header",
            rewrite(&bytes, |h, _| h["sections"]["grants"]["codes"] = json!(9)),
            DecodeError::Count {
                section: ExportSection::Grants,
            },
        ),
        (
            "a policy set the target's Cedar refuses",
            rewrite(&bytes, |_, b| {
                b["policies"]["policy"] =
                    json!(r#"permit(principal, action == Action::"nope", resource);"#)
            }),
            DecodeError::Invalid {
                section: ExportSection::Policies,
            },
        ),
        (
            "a ring with two Current keys",
            rewrite(&bytes, two_current),
            DecodeError::Invalid {
                section: ExportSection::SigningKeys,
            },
        ),
        (
            "a seeded ring with two Current keys",
            rewrite(&seeded, two_current),
            DecodeError::Invalid {
                section: ExportSection::SigningKeys,
            },
        ),
        (
            "a seed that is not its key's",
            rewrite(&seeded, |_, b| {
                b["signing_keys"]["keys"][0]["seed"] = json!(b64(&SEED_C))
            }),
            DecodeError::Invalid {
                section: ExportSection::SigningKeys,
            },
        ),
        (
            "a subject's generation past i64::MAX",
            rewrite(&bytes, |_, b| {
                b["grants"]["subjects"][0]["generation"] = json!(1u64 << 63)
            }),
            DecodeError::OutOfRange {
                section: ExportSection::Grants,
            },
        ),
        // Two records under one key: refused at decode, so an import never
        // writes the policies before meeting it as a store's `Partial`
        // (D104: checked whole before the first write). Each adds the
        // duplicate's count to the header, so the count check passes.
        (
            "a consent held twice",
            rewrite(&bytes, |h, b| {
                let consents = b["grants"]["consents"].as_array_mut().unwrap();
                assert!(!consents.is_empty(), "the source remembers a consent");
                consents.push(consents[0].clone());
                let n = h["sections"]["grants"]["consents"].as_u64().unwrap();
                h["sections"]["grants"]["consents"] = json!(n + 1);
            }),
            DecodeError::Invalid {
                section: ExportSection::Grants,
            },
        ),
        (
            "a session held twice",
            rewrite(&with_sessions, |h, b| {
                let sessions = b["sessions"].as_array_mut().unwrap();
                assert!(!sessions.is_empty(), "the source holds a session");
                sessions.push(sessions[0].clone());
                let n = h["sections"]["sessions"].as_u64().unwrap();
                h["sections"]["sessions"] = json!(n + 1);
            }),
            DecodeError::Invalid {
                section: ExportSection::Sessions,
            },
        ),
    ];
    let mut errors = Vec::new();
    for (what, bytes, want) in cases {
        let got = Export::decode(&bytes).expect_err(what);
        assert_eq!(got, want, "{what}");
        errors.push(text(&got, &got));
        assert_eq!(state(&t).await, before, "{what}: every store as it was");
    }
    // A subject's generation at i64::MAX is one every store holds.
    let at_max = rewrite(&bytes, |_, b| {
        b["grants"]["subjects"][0]["generation"] = json!(i64::MAX)
    });
    Export::decode(&at_max).expect("i64::MAX is in range");

    // A handle with no policy store holds no store for the policies.
    let bare = host(
        Upstream::Fake(&src.s.idp),
        Opts {
            clients: Some(clients()),
            clock: Some(src.s.h.clock.clone()),
            ..Opts::default()
        },
    )
    .await;
    let err = bare
        .jf
        .import(&JOB, Export::decode(&bytes).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, ImportError::NoStore(ExportSection::Policies)),
        "{err:?}"
    );
    assert!(bare
        .grants
        .export(bare.clock.now())
        .await
        .unwrap()
        .is_empty());
    errors.push(text(&err, &err));
    assert_clean(&src, &collect, &errors).await;
}

/// A set the target's own probe refuses refuses the import, and nothing is
/// written: the grant, session and key stores are still empty and the
/// target's set is the one it held.
#[tokio::test]
async fn a_set_the_target_s_probe_refuses_leaves_every_store_as_it_was() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let export = src
        .s
        .h
        .jf
        .export(
            &JOB,
            ExportScope::default()
                .with_signing_key_seeds()
                .with_sessions(),
        )
        .await
        .unwrap();
    let probe = Probe::new(
        "folders stay closed",
        policy::person("carol"),
        policy::read(),
        policy::folder("f"),
        Facts::new(),
    )
    .must_hold(Decision::Deny);
    let probed = MemoryPolicyStore::new(policy::policies(TARGET_POLICY))
        .with_probes(vec![probe])
        .unwrap();
    let t = target(
        &src,
        Stores {
            policies: Arc::new(probed),
            ..memory_stores()
        },
        AuditMode::DiagnosticOnly,
    )
    .await;
    let before = state(&t).await;
    let err = t.h.jf.import(&JOB, export).await.unwrap_err();
    assert!(matches!(err, ImportError::Refused), "{err:?}");
    let after = state(&t).await;
    assert_eq!(after, before);
    assert!(after.is_empty());
    assert_eq!(after.policies.map(|p| p.0), Some(TARGET_POLICY.to_string()));
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}

/// A probe refusal names no probe and quotes no value (invariant 54): the
/// store's own refusal holds the probe's name and a fact's value, and the
/// import's `Refused`, its Display, Debug and every source below it hold
/// none of the probe's name, caller, resource, facts or context.
#[tokio::test]
async fn a_probe_refusal_holds_none_of_the_probe_s_values() {
    const NAME: &str = "probe-name-needle-5e1c";
    const WHO: &str = "caller-needle-a93f";
    const NOTE: &str = "note-needle-07bd";
    const TENANT: &str = "tenant-needle-c4e2";
    const LEVEL: i64 = 7_316_204_559;
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let bytes = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap()
        .encode();
    // A set whose evaluation of the probe overflows on the note's level.
    let erroring = format!(
        "{SOURCE_POLICY}\nforbid(principal, action, resource) when {{ resource is Notes::Note && resource.level + 9223372036854775807 > 0 }};"
    );
    let bytes = rewrite(&bytes, |_, b| {
        b["policies"]["policy"] = json!(erroring.clone())
    });
    let export = Export::decode(&bytes).unwrap();
    let probed = || {
        MemoryPolicyStore::new(policy::policies(TARGET_POLICY))
            .with_probes(vec![Probe::new(
                NAME,
                policy::person(WHO),
                policy::read(),
                policy::note(NOTE),
                Facts::new()
                    .attr("owner", Facts::entity_of(&policy::person(WHO)))
                    .attr("level", LEVEL)
                    .context("tenant", TENANT),
            )])
            .unwrap()
    };
    // The store's own refusal carries the probe's values, as ADR-0022 D97
    // has it.
    let raw = probed().replace(policy::policies(&erroring)).unwrap_err();
    let raw = format!("{raw} {raw:?}");
    assert!(raw.contains(NAME), "{raw}");
    assert!(raw.contains(&LEVEL.to_string()), "{raw}");

    let t = target(
        &src,
        Stores {
            policies: Arc::new(probed()),
            ..memory_stores()
        },
        AuditMode::DiagnosticOnly,
    )
    .await;
    let err = t.h.jf.import(&JOB, export).await.unwrap_err();
    assert!(matches!(err, ImportError::Refused), "{err:?}");
    let mut chain = text(&err, &err);
    let mut next = std::error::Error::source(&err);
    while let Some(s) = next {
        chain.push_str(&format!(" {s} {s:?}"));
        next = s.source();
    }
    assert_holds_none(
        "a refusal",
        &chain,
        &[NAME, WHO, NOTE, TENANT, &LEVEL.to_string()].map(String::from),
    );
    assert!(state(&t).await.is_empty());
    assert_clean(&src, &collect, &[chain]).await;
}

/// A target whose ring, grants or sessions, each alone, are not empty
/// refuses the import with that store named, and every store is as it
/// was. The ring is read first: a target whose grants are all forgotten
/// and whose ring was written is refused before its grants or sessions
/// are written, and so is an export without seeds onto a target that
/// holds a ring, though it would write no ring.
#[tokio::test]
async fn each_store_alone_that_is_not_empty_refuses_the_import() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let full = src
        .s
        .h
        .jf
        .export(
            &JOB,
            ExportScope::default()
                .with_signing_key_seeds()
                .with_sessions(),
        )
        .await
        .unwrap();
    let plain = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap();
    let now = src.s.h.clock.now();
    let carol = SubjectId::new("carol");
    let mut errors = Vec::new();

    let refused = |err: ImportError, store: ExportSection, errors: &mut Vec<String>| {
        assert!(
            matches!(&err, ImportError::NotEmpty(s) if *s == store),
            "{store}: {err:?}"
        );
        errors.push(text(&err, &err));
    };

    // The ring alone.
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    t.keys.replace(0, ring(now, SEED_C, None)).await.unwrap();
    let before = state(&t).await;
    let err = t.h.jf.import(&JOB, full.clone()).await.unwrap_err();
    refused(err, ExportSection::SigningKeys, &mut errors);
    assert_eq!(state(&t).await, before);

    // The grants alone: a subject's generation record.
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    t.h.jf
        .revoke_subject(&JOB, &IssuerId::new(&t.h.upstream), &carol)
        .await
        .unwrap();
    let before = state(&t).await;
    let err = t.h.jf.import(&JOB, full.clone()).await.unwrap_err();
    refused(err, ExportSection::Grants, &mut errors);
    assert_eq!(state(&t).await, before);

    // The sessions alone.
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    session(&t.h, "carol", None).await;
    let before = state(&t).await;
    let err = t.h.jf.import(&JOB, full.clone()).await.unwrap_err();
    refused(err, ExportSection::Sessions, &mut errors);
    assert_eq!(state(&t).await, before);

    // Grants all forgotten by now, and a ring written.
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let long_ago = now - Duration::from_secs(3600);
    t.h.grants
        .put_code(
            CodeRecord {
                digest: TokenDigest::of("a code long dead"),
                client_id: ClientId::new(WEB),
                redirect_uri: WEB_CB.to_string(),
                code_challenge: "challenge".to_string(),
                subject: carol.clone(),
                issuer: IssuerId::new(&t.h.upstream),
                scope: vec!["notes:read".to_string()],
                resource: MCP.to_string(),
                expires_at: long_ago,
                refresh_token: true,
            },
            long_ago - Duration::from_secs(60),
        )
        .await
        .unwrap();
    t.keys.replace(0, ring(now, SEED_C, None)).await.unwrap();
    let before = state(&t).await;
    assert!(before.grants.is_empty(), "the code is forgotten by now");
    let err = t.h.jf.import(&JOB, full.clone()).await.unwrap_err();
    refused(err, ExportSection::SigningKeys, &mut errors);
    assert_eq!(state(&t).await, before);

    // An export without seeds, onto a target that holds a ring.
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    t.keys.replace(0, ring(now, SEED_C, None)).await.unwrap();
    let before = state(&t).await;
    let err = t.h.jf.import(&JOB, plain.clone()).await.unwrap_err();
    refused(err, ExportSection::SigningKeys, &mut errors);
    assert_eq!(state(&t).await, before);

    assert_clean(&src, &collect, &errors).await;
}

/// A grant store whose import step fails answers `Partial`, naming the
/// policy store as written and the grant store as failed; the grant,
/// session and key stores hold nothing.
#[tokio::test]
async fn a_grant_store_failing_its_step_answers_partial_naming_the_policy_store() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let export = src
        .s
        .h
        .jf
        .export(
            &JOB,
            ExportScope::default()
                .with_signing_key_seeds()
                .with_sessions(),
        )
        .await
        .unwrap();
    let grants = Arc::new(SentinelGrantStore::default());
    grants.fail("import");
    let t = target(
        &src,
        Stores {
            grants: grants.clone(),
            ..memory_stores()
        },
        AuditMode::DiagnosticOnly,
    )
    .await;
    let err = t.h.jf.import(&JOB, export).await.unwrap_err();
    match &err {
        ImportError::Partial {
            written,
            failed,
            cause,
        } => {
            assert_eq!(written, &vec![ExportSection::Policies]);
            assert_eq!(*failed, ExportSection::Grants);
            assert!(matches!(cause, PartialCause::GrantStore(_)), "{cause:?}");
        }
        other => panic!("not Partial: {other:?}"),
    }
    assert_eq!(grants.failed("import"), 1);
    let after = state(&t).await;
    assert!(after.is_empty(), "{after:?}");
    assert_eq!(after.policies.map(|p| p.0), Some(SOURCE_POLICY.to_string()));
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}

/// A policy store that holds each replacement until the test releases it:
/// the import's step 3, between its emptiness read and its grant step.
struct HeldPolicies {
    inner: MemoryPolicyStore,
    gate: Arc<Gate>,
}

impl PolicyStore for HeldPolicies {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        PolicyStore::current(&self.inner)
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        Box::pin(async move {
            self.gate.enter_and_wait().await;
            PolicyStore::replace(&self.inner, policies).await
        })
    }
}

/// A second handle on the target's grant store writes to it between the
/// import's emptiness read and its grant step: the step answers
/// `NotEmpty`, the import `Partial` naming the policy store, and the grant
/// store holds the second handle's write and nothing of the export.
#[tokio::test]
async fn a_write_between_the_emptiness_read_and_the_step_answers_partial_and_never_merges() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let export = src
        .s
        .h
        .jf
        .export(
            &JOB,
            ExportScope::default()
                .with_signing_key_seeds()
                .with_sessions(),
        )
        .await
        .unwrap();
    let gate = Arc::new(Gate::default());
    let t = target(
        &src,
        Stores {
            policies: Arc::new(HeldPolicies {
                inner: MemoryPolicyStore::new(policy::policies(TARGET_POLICY)),
                gate: gate.clone(),
            }),
            ..memory_stores()
        },
        AuditMode::DiagnosticOnly,
    )
    .await;
    let second = host(
        Upstream::Fake(&src.s.idp),
        Opts {
            clients: Some(clients()),
            grants: Some(t.h.grants.clone()),
            clock: Some(src.s.h.clock.clone()),
            ..Opts::default()
        },
    )
    .await;
    let issuer = IssuerId::new(&second.upstream);
    let carol = SubjectId::new("carol");
    let (done, ()) = tokio::join!(t.h.jf.import(&JOB, export), async {
        gate.entered().await;
        second
            .jf
            .revoke_subject(&JOB, &issuer, &carol)
            .await
            .unwrap();
        gate.release();
    });
    let err = done.unwrap_err();
    match &err {
        ImportError::Partial {
            written,
            failed,
            cause,
        } => {
            assert_eq!(written, &vec![ExportSection::Policies]);
            assert_eq!(*failed, ExportSection::Grants);
            assert!(matches!(cause, PartialCause::NotEmpty), "{cause:?}");
        }
        other => panic!("not Partial: {other:?}"),
    }
    let after = state(&t).await;
    assert!(after.grants.codes.is_empty() && after.grants.tombstones.is_empty());
    assert!(after.grants.grants.is_empty() && after.grants.consents.is_empty());
    assert_eq!(after.grants.subjects.len(), 1, "the second handle's write");
    assert_eq!(
        after.grants.subjects[0].digest,
        SubjectDigest::of(&issuer, &carol)
    );
    assert!(after.sessions.is_empty() && after.ring == KeyRing::default());
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}

/// Under `AuditMode::Required`, an export whose record the sink refuses is
/// withheld; an import whose record the sink refuses answers
/// `AuditUnacknowledged` carrying its `Imported`, with every store
/// written. Each record names the act, the actor as asserted, and the
/// export's contents; a refused import's record is `Rejected`.
#[tokio::test]
async fn a_failing_sink_withholds_an_export_and_an_import_carries_its_result_inside() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let on_fail = Decide::new(OnFail::Proceed);

    let sink = Sink::failing_at(&[AuditPoint::Export]);
    let audited = source(required(&sink, &on_fail)).await;
    let err = audited
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, ExportError::AuditUnacknowledged(_)),
        "{err:?}"
    );
    let rec = sink
        .records()
        .into_iter()
        .rfind(|r| r.point == AuditPoint::Export)
        .expect("an Export record");
    assert_eq!(rec.outcome, AuditOutcome::Ok);
    assert_eq!(rec.act, Some("export"));
    assert_eq!(rec.actor, Some(JOB));
    assert_eq!(rec.actor_evidence, Some(ActorEvidence::Asserted));
    let contents = rec.export.expect("the record names the contents");
    assert_eq!(contents.sessions, None);
    assert_eq!(
        contents.signing_keys,
        Some(SigningKeyCounts {
            keys: 2,
            seeds: false
        })
    );
    assert!(contents.policies);
    // Alice's three grants, `indexer-web`'s among them; Bob's was revoked,
    // and no store exports it. `indexer-web`'s assertion is held.
    let grants = contents.grants.expect("the record counts the grants");
    assert_eq!((grants.grants, grants.assertions), (3, 1));

    let src = source(AuditMode::DiagnosticOnly).await;
    let export = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_signing_key_seeds())
        .await
        .unwrap();
    let sink = Sink::failing_at(&[AuditPoint::Import]);
    let t = target(&src, memory_stores(), required(&sink, &on_fail)).await;
    let err = t.h.jf.import(&JOB, export.clone()).await.unwrap_err();
    match &err {
        ImportError::AuditUnacknowledged { imported, .. } => assert_eq!(
            imported.written,
            vec![
                ExportSection::Policies,
                ExportSection::Grants,
                ExportSection::SigningKeys
            ]
        ),
        other => panic!("not AuditUnacknowledged: {other:?}"),
    }
    assert!(!state(&t).await.grants.is_empty(), "the import was written");
    let imports: Vec<_> = sink
        .records()
        .into_iter()
        .filter(|r| r.point == AuditPoint::Import)
        .collect();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].outcome, AuditOutcome::Ok);
    assert_eq!(imports[0].act, Some("import"));
    assert_eq!(imports[0].actor, Some(JOB));
    assert_eq!(imports[0].export.as_ref(), Some(export.contents()));

    // A second import onto it is refused, and recorded so.
    let again = t.h.jf.import(&JOB, export).await.unwrap_err();
    assert!(
        matches!(again, ImportError::NotEmpty(ExportSection::SigningKeys)),
        "{again:?}"
    );
    let last = sink.records().pop().unwrap();
    assert_eq!(
        (last.point, last.outcome, last.reason),
        (
            AuditPoint::Import,
            AuditOutcome::Rejected,
            Some("not_empty")
        )
    );
    assert_clean(&src, &collect, &[text(&err, &err), text(&again, &again)]).await;
}

/// A whole export's header names the format, the version, what is in it
/// and the body's length and SHA-256, computed here; its sections are
/// sorted, so two exports of one state at one `now` are the same bytes.
#[tokio::test]
async fn two_exports_of_one_state_at_one_now_are_the_same_bytes() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let scope = ExportScope::default()
        .with_signing_key_seeds()
        .with_sessions();
    let one = src.s.h.jf.export(&JOB, scope).await.unwrap().encode();
    let two = src.s.h.jf.export(&JOB, scope).await.unwrap().encode();
    assert_eq!(one, two);
    let (header, body) = split(&one);
    assert_eq!(header["format"], json!("janiform-export"));
    assert_eq!(header["version"], json!(3));
    assert_eq!(header["body_length"], json!(body.len()));
    assert_eq!(
        header["body_sha256"],
        json!(b64(&common::export::sha256_bytes(body)))
    );
    assert_eq!(header["sections"]["sessions"], json!(2));
    assert_eq!(header["sections"]["policies"], json!(1));
    let decoded = Export::decode(&one).unwrap();
    assert_eq!(
        decoded.encode(),
        one,
        "decode then encode is the same bytes"
    );
    assert_clean(&src, &collect, &[]).await;
}

/// A ring of one key at generation 0, which a ring's deserialization lets
/// in.
fn unwritten_ring(at: std::time::SystemTime) -> KeyRing {
    let mut stored = serde_json::to_value(ring(at, SEED_C, None)).unwrap();
    stored["generation"] = json!(0);
    let unwritten: KeyRing = serde_json::from_value(stored).unwrap();
    assert_eq!((unwritten.generation(), unwritten.keys().len()), (0, 1));
    unwritten
}

/// A target whose signing key store holds a key at generation 0 is not
/// empty: the import, whose compare-and-set from generation 0 would
/// replace that key, is refused before any write, and every store is as it
/// was.
#[tokio::test]
async fn a_target_holding_keys_at_generation_0_refuses_the_import() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let export = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_signing_key_seeds())
        .await
        .unwrap();
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let held = unwritten_ring(src.s.h.clock.now());
    t.keys.replace(0, held.clone()).await.unwrap();
    let before = state(&t).await;
    assert_eq!(before.ring, held);
    let err = t.h.jf.import(&JOB, export).await.unwrap_err();
    assert!(
        matches!(err, ImportError::NotEmpty(ExportSection::SigningKeys)),
        "{err:?}"
    );
    assert_eq!(state(&t).await, before);
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}

/// A target whose signing key store was written and holds no key is not
/// empty either: its generation is past 0, so the import's compare-and-set
/// would conflict after other stores were written. It is refused before any
/// write, and every store is as it was.
#[tokio::test]
async fn a_target_written_to_and_holding_no_keys_refuses_the_import() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let export = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_signing_key_seeds())
        .await
        .unwrap();
    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let held: KeyRing = serde_json::from_value(json!({"generation": 1, "keys": []})).unwrap();
    t.keys.replace(0, held.clone()).await.unwrap();
    let before = state(&t).await;
    assert_eq!(before.ring, held);
    let err = t.h.jf.import(&JOB, export).await.unwrap_err();
    assert!(
        matches!(err, ImportError::NotEmpty(ExportSection::SigningKeys)),
        "{err:?}"
    );
    assert_eq!(state(&t).await, before);
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}

/// A signing key store holding keys at generation 0, which its own
/// deserialization lets in, is refused at export as `UnwrittenRing`, no
/// export is made and the refusal is audited; `decode` refuses such a ring
/// too, so no export is made that its decoder refuses (D103).
#[tokio::test]
async fn a_ring_with_keys_at_generation_0_is_refused_at_export() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let keys = Arc::new(janiform::MemorySigningKeyStore::default());
    keys.replace(0, unwritten_ring(src.s.h.clock.now()))
        .await
        .unwrap();
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let t = target(
        &src,
        Stores {
            keys,
            ..memory_stores()
        },
        required(&sink, &on_fail),
    )
    .await;
    let err =
        t.h.jf
            .export(&JOB, ExportScope::default().with_signing_key_seeds())
            .await
            .unwrap_err();
    assert!(matches!(err, ExportError::UnwrittenRing), "{err:?}");
    let rec = sink
        .records()
        .into_iter()
        .rfind(|r| r.point == AuditPoint::Export)
        .expect("an Export record");
    assert_eq!(
        (rec.outcome, rec.reason, rec.export),
        (AuditOutcome::Error, Some("unwritten_ring"), None)
    );
    assert_holds_none("the refusal", &text(&err, &err), &[b64(&SEED_C)]);

    // The same ring, written as an export would carry it, does not decode.
    let bytes = src
        .s
        .h
        .jf
        .export(&JOB, ExportScope::default().with_signing_key_seeds())
        .await
        .unwrap()
        .encode();
    let at_0 = rewrite(&bytes, |_, b| b["signing_keys"]["generation"] = json!(0));
    assert_eq!(
        Export::decode(&at_0).unwrap_err(),
        DecodeError::Invalid {
            section: ExportSection::SigningKeys
        }
    );
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}

/// A policy store that holds no set.
struct NoPolicies;

impl PolicyStore for NoPolicies {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Empty) })
    }

    fn replace(&self, _policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Backend("read-only".into())) })
    }
}

/// A policy store holding no set exports no policy section, and the
/// export imports, leaving the target's set as it was.
#[tokio::test]
async fn a_policy_store_holding_no_set_exports_no_policy_section() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let bare = target(
        &src,
        Stores {
            policies: Arc::new(NoPolicies),
            ..memory_stores()
        },
        AuditMode::DiagnosticOnly,
    )
    .await;
    let export = bare
        .h
        .jf
        .export(&JOB, ExportScope::default())
        .await
        .unwrap();
    assert!(!export.contents().policies);
    let bytes = export.encode();
    let (header, body) = split(&bytes);
    assert_eq!(header["sections"].get("policies"), None, "{header}");
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body.get("policies"), None, "{body}");

    let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
    let imported =
        t.h.jf
            .import(&JOB, Export::decode(&bytes).unwrap())
            .await
            .unwrap();
    assert!(!imported.written.contains(&ExportSection::Policies));
    assert_eq!(
        state(&t).await.policies.map(|p| p.0),
        Some(TARGET_POLICY.to_string())
    );
    assert_clean(&src, &collect, &[]).await;
}

/// A key store whose database holds a workspace once `made` is set.
struct KeysBesideWorkspaces {
    inner: MemorySigningKeyStore,
    made: Arc<AtomicBool>,
}

impl SigningKeyStore for KeysBesideWorkspaces {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        self.inner.load()
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        self.inner.replace(expected_generation, ring)
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, KeyStoreError>> {
        Box::pin(async { Ok(self.made.load(Ordering::SeqCst)) })
    }
}

/// A policy store whose read, the last of an export, sets `made`: someone
/// makes a workspace while it runs.
struct PoliciesReadAsOneIsMade {
    inner: MemoryPolicyStore,
    made: Arc<AtomicBool>,
}

impl PolicyStore for PoliciesReadAsOneIsMade {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        self.made.store(true, Ordering::SeqCst);
        PolicyStore::current(&self.inner)
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        PolicyStore::replace(&self.inner, policies)
    }
}

/// Stores that hold no workspace until an export's last read, and then one,
/// in the key store's database.
fn stores_as_one_is_made() -> Stores {
    let made = Arc::new(AtomicBool::new(false));
    Stores {
        keys: Arc::new(KeysBesideWorkspaces {
            inner: MemorySigningKeyStore::default(),
            made: made.clone(),
        }),
        policies: Arc::new(PoliciesReadAsOneIsMade {
            inner: MemoryPolicyStore::new(policy::policies(TARGET_POLICY)),
            made,
        }),
        ..memory_stores()
    }
}

/// A workspace made during the last read, in the database of a store that
/// was read before it, refuses the export: every store is asked after the
/// last read, and not after its own.
#[tokio::test]
async fn a_workspace_made_while_the_stores_are_read_refuses_the_export() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let t = target(&src, stores_as_one_is_made(), AuditMode::DiagnosticOnly).await;
    let got = t.h.jf.export(&JOB, ExportScope::default()).await;
    assert!(
        matches!(got, Err(ExportError::WorkspacesLeftOut)),
        "{got:?}"
    );
}

/// A store that is read and then can't say whether its database holds
/// workspaces fails the export as `WorkspaceCheck`, never as a failed read:
/// its text names the check and the store, and its source is the store's
/// own error, whole. The record has the reason a failed read of that store
/// has. With `without_workspaces` the same store is not asked and the
/// export is made, which shows that its read succeeds.
#[tokio::test]
async fn a_store_that_cannot_say_whether_it_holds_workspaces_fails_the_export() {
    const ASKED: &str = "holds_workspaces";
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let grants = Arc::new(SentinelGrantStore::default());
    grants.fail(ASKED);
    let keys = Arc::new(SentinelKeyStore::default());
    keys.fail(ASKED);
    let policies = Arc::new(SentinelPolicyStore::new(policy::policies(TARGET_POLICY)));
    policies.fail(ASKED);
    let cases = [
        (
            "grant_store",
            ExportSection::Grants,
            "couldn't check the grant store for workspaces",
            Stores {
                grants: grants.clone(),
                ..memory_stores()
            },
        ),
        (
            "key_store",
            ExportSection::SigningKeys,
            "couldn't check the signing key store for workspaces",
            Stores {
                keys: keys.clone(),
                ..memory_stores()
            },
        ),
        (
            "session_store",
            ExportSection::Sessions,
            "couldn't check the session store for workspaces",
            memory_stores(),
        ),
        (
            "policy_store",
            ExportSection::Policies,
            "couldn't check the policy store for workspaces",
            Stores {
                policies: policies.clone(),
                ..memory_stores()
            },
        ),
    ];
    let scope = ExportScope::default().with_sessions();
    for (failing, section, says, stores) in cases {
        let sink = Sink::acking();
        let on_fail = Decide::new(OnFail::Proceed);
        let t = target(&src, stores, required(&sink, &on_fail)).await;
        if failing == "session_store" {
            t.h.sessions.fail_holds_workspaces();
        }
        let asked = || {
            (
                grants.failed(ASKED),
                keys.failed(ASKED),
                policies.failed(ASKED),
            )
        };
        let before = asked();
        t.h.jf
            .export(&JOB, scope.without_workspaces())
            .await
            .unwrap_or_else(|e| panic!("{failing}: {e:?}"));
        assert_eq!(asked(), before, "{failing}: not asked");

        let err = t.h.jf.export(&JOB, scope).await.unwrap_err();
        match &err {
            ExportError::WorkspaceCheck { store, .. } => assert_eq!(*store, section),
            other => panic!("{failing}: {other:?}"),
        }
        assert_eq!(err.to_string(), says);
        let source = err.source().expect("the store's error");
        let own = match section {
            ExportSection::Grants => source.is::<GrantStoreError>(),
            ExportSection::SigningKeys => source.is::<KeyStoreError>(),
            ExportSection::Sessions => source.is::<StoreError>(),
            ExportSection::Policies => source.is::<PolicyStoreError>(),
        };
        assert!(own, "{failing}: {source:?}");
        let cause = std::iter::successors(Some(source), |e| (**e).source())
            .find_map(|e| e.downcast_ref::<LeakCause>())
            .unwrap_or_else(|| panic!("{failing}: the backend's error is lost: {err:?}"));
        assert_eq!(cause.code, LEAK_CODE);
        assert!(!cause.to_string().contains(&LEAK_CODE.to_string()));
        let rec = sink.records().pop().unwrap();
        assert_eq!(
            (rec.point, rec.outcome, rec.reason, rec.export),
            (AuditPoint::Export, AuditOutcome::Error, Some(failing), None)
        );
    }
}

/// A store that fails its read fails the export with its own variant, and
/// not as a workspace check, which comes after the reads.
#[tokio::test]
async fn a_store_that_fails_its_read_fails_the_export_with_its_own_variant() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    for failing in ["grant_store", "key_store", "session_store", "policy_store"] {
        let grants = Arc::new(SentinelGrantStore::default());
        let keys = Arc::new(SentinelKeyStore::default());
        let policies = Arc::new(SentinelPolicyStore::new(policy::policies(TARGET_POLICY)));
        let stores = Stores {
            grants: grants.clone(),
            keys: keys.clone(),
            policies: policies.clone(),
            ..memory_stores()
        };
        let sink = Sink::acking();
        let on_fail = Decide::new(OnFail::Proceed);
        let t = target(&src, stores, required(&sink, &on_fail)).await;
        match failing {
            "grant_store" => grants.fail("export"),
            "key_store" => keys.fail("load"),
            "session_store" => t.h.sessions.fail_exports(),
            _ => policies.fail("current"),
        }
        let scope = ExportScope::default().with_sessions();
        let own = match t.h.jf.export(&JOB, scope).await {
            Err(ExportError::GrantStore(_)) => "grant_store",
            Err(ExportError::KeyStore(_)) => "key_store",
            Err(ExportError::SessionStore(_)) => "session_store",
            Err(ExportError::PolicyStore(_)) => "policy_store",
            other => panic!("{failing}: {other:?}"),
        };
        assert_eq!(own, failing);
        let rec = sink.records().pop().unwrap();
        assert_eq!(
            (rec.point, rec.outcome, rec.reason, rec.export),
            (AuditPoint::Export, AuditOutcome::Error, Some(failing), None)
        );
    }
}

/// An export refused over workspaces writes one record: rejected, tagged
/// `workspaces_left_out`, with the actor and no contents, and the event
/// says the same.
#[tokio::test]
async fn an_export_refused_over_workspaces_is_recorded_with_its_actor_and_no_contents() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let src = source(AuditMode::DiagnosticOnly).await;
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let t = target(&src, stores_as_one_is_made(), required(&sink, &on_fail)).await;
    let err =
        t.h.jf
            .export(&JOB, ExportScope::default())
            .await
            .unwrap_err();
    assert!(matches!(err, ExportError::WorkspacesLeftOut), "{err:?}");
    let recs: Vec<_> = sink
        .records()
        .into_iter()
        .filter(|r| r.point == AuditPoint::Export)
        .collect();
    assert_eq!(recs.len(), 1);
    let rec = &recs[0];
    assert_eq!(
        (rec.outcome, rec.reason),
        (AuditOutcome::Rejected, Some("workspaces_left_out"))
    );
    assert_eq!((rec.act, rec.actor.clone()), (Some("export"), Some(JOB)));
    assert_eq!(rec.actor_evidence, Some(ActorEvidence::Asserted));
    assert_eq!(rec.export, None);

    let events = collect.0.lock().unwrap().clone();
    let event = events
        .iter()
        .rfind(|e| e.get("point").is_some_and(|p| p == "export"))
        .expect("the refusal was traced");
    assert_eq!(event["outcome"], "rejected");
    assert_eq!(event["reason"], "workspaces_left_out");
    for count in ["grants", "signing_keys", "sessions"] {
        assert_eq!(event.get(count), None, "{event:?}");
    }
    assert_clean(&src, &collect, &[text(&err, &err)]).await;
}
