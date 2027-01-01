//! The embedded SQLite stores (#72, increment 6b of #25; ADR-0019), against
//! files in a temporary directory, with no outside service:
//!
//! - `SqliteGrantStore` passes `grant_store_contract`,
//!   `SqliteSigningKeyStore` passes `signing_key_store_contract`,
//!   `SqliteSessionStore` passes `session_store_contract` and
//!   `SqlitePolicyStore` passes `policy_store_contract`, every case, the
//!   restart case included: it closes the store, awaits that, and opens
//!   the same file again (invariants 8, 10, 11, 20, 21, 23, 30, 31, 43,
//!   45, 46, 51, 52 and 55, the store halves; ADR-0021 D90), and
//!   `SqlitePendingStore` passes `pending_store_contract`, the restart
//!   case included (ADR-0024); with the feature `workspaces`,
//!   `SqliteWorkspaceStore` passes `workspace_store_contract` the same way,
//!   and a second run on its file goes on from the first (ADR-0030);
//! - a fresh file's policy store answers `Empty`, and its probes refuse a
//!   candidate and leave the set in force;
//! - the `sessions` table has the columns it should, and its row is
//!   keyed by the session's digest (ADR-0021 D92); the `pending` table
//!   has the columns it should and an index on `expires_at`, and its rows
//!   are keyed by the digest of the login's `state` and of the pending
//!   authorization's id, neither of which it holds (ADR-0024 Q4);
//! - a second opener in a separate process, after the holder has opened,
//!   written and loaded, is refused at open with `HeldElsewhere`, at once,
//!   and `migrate` with it; once the holder has gone, the same open reads
//!   what the holder wrote (D81);
//! - a holder killed with SIGKILL leaves its `-wal`, and a reopen reads
//!   the write the holder had answered (D82);
//! - a path that begins `file:` is refused with `NotAPath` and nothing is
//!   made or opened; `file:<path>?immutable=1` against an open holder is
//!   refused the same way, where sqlx itself, given that name, opens the
//!   file and reads it past the holder's lock; and `FILE:` and `File:`,
//!   which SQLite does not read as URIs, never reach the holder's file
//!   (invariant 56);
//! - under umask 022 a fresh open leaves the database and the `-wal` at
//!   mode 0600 and no `-shm`; a database, or a `-wal`, that its group or
//!   others may read is refused with `Mode`, and so is such a `-wal`
//!   beside the target of a path given as a symlink (D82);
//! - a file not there is created, only where its parent directory exists,
//!   and its creation is logged once with the path and the version, and
//!   it records the version and its floor; a file on an older schema is refused at open and names `migrate`,
//!   which brings it up; one whose floor is above the store is refused and
//!   left alone; one newer above its floor is opened; one holding
//!   janiform tables and no version is refused (ADR-0021 D91);
//! - ids are kept as `BLOB`s, and `subjects` and `consents` keep no id in
//!   the clear;
//! - a value too large to write has the code `OutOfRange`, and a stored row
//!   that can't be read `Undecodable`.
//!
//! The cases that need the crate's insides (the pragmas read back, no
//! bare `BEGIN`, the structural guard, the deadline, a full disk) are in
//! `src/sqlite/tests.rs`. A separate process is this test binary run
//! again on `child_holds_the_file`, which is ignored when the suite runs.

#![cfg(feature = "sqlite")]

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

use janiform::{
    grant_store_contract, pending_store_contract, policy_store_contract, session_store_contract,
    signing_key_store_contract, Action, AuthorizationRequest, ClientId, CodePut, CodeRecord,
    ContractCaps, ContractRun, ContractStores, Decision, Facts, GrantExport, GrantStore, IssuerId,
    KeyRing, PendingAuthorization, PendingContractCaps, PendingKey, PendingKind, PendingLogin,
    PendingPrincipal, PendingPut, PendingRow, PendingSecret, PendingStore, Policies, PolicyStore,
    PolicyStoreError, Principal, Probe, ReplaceError, Resource, SessionDigest, SessionId,
    SessionRecord, SessionStore, SigningKeyStore, SqliteCode, SqliteConfig, SqliteError,
    SqliteStore, SubjectDigest, SubjectGeneration, SubjectId, TokenDigest, SQLITE_SCHEMA_VERSION,
};
use sqlx::ConnectOptions as _;

#[path = "common/give_way.rs"]
mod give_way;

/// The connection deadline the contract stores open with. A racing case
/// waits for the connection behind the other caller, and on a loaded runner
/// that wait can pass the 5 s default (janiform#117, run 430). The deadline
/// itself is checked by `a_call_past_its_deadline_for_the_connection_is_an_error`.
const CONTRACT_DEADLINE: Duration = Duration::from_secs(120);

/// The caps the contract runs the grant store with, as
/// `tests/postgres_store.rs` does.
const CAPS: ContractCaps = ContractCaps {
    codes_per_client: 6,
    codes_per_principal: 3,
    codes_per_principal_total: 4,
    grants: 5,
};

/// A directory of the test's own under the system's temporary directory,
/// removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "janiform-sqlite-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    /// A path in it no other case uses.
    fn file(&self) -> PathBuf {
        self.0.join(format!("{:016x}.db", rand::random::<u64>()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// `path` with `suffix` added to its name: its `-wal` or `-shm`.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

async fn open_grants(dir: PathBuf) -> Result<ContractStores<dyn GrantStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    let handles = |store: &SqliteStore| -> [Arc<dyn GrantStore>; 2] {
        let one = || {
            Arc::new(
                store
                    .grant_store()
                    .with_caps(CAPS.codes_per_client, CAPS.grants)
                    .with_principal_code_cap(CAPS.codes_per_principal)
                    .with_principal_total_code_cap(CAPS.codes_per_principal_total),
            ) as Arc<dyn GrantStore>
        };
        [one(), one()]
    };
    let first = handles(&store);
    // The restart: the file closed, the close awaited, the file opened
    // again (ADR-0019 D79).
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

async fn open_keys(dir: PathBuf) -> Result<ContractStores<dyn SigningKeyStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    let handles = |store: &SqliteStore| -> [Arc<dyn SigningKeyStore>; 2] {
        [
            Arc::new(store.signing_key_store()),
            Arc::new(store.signing_key_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

async fn open_sessions(dir: PathBuf) -> Result<ContractStores<dyn SessionStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    let handles = |store: &SqliteStore| -> [Arc<dyn SessionStore>; 2] {
        [
            Arc::new(store.session_store()),
            Arc::new(store.session_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// The caps the pending store is opened with, and the contract told, as
/// `tests/pending_store_contract.rs` runs the memory store.
const PENDING_CAPS: PendingContractCaps = PendingContractCaps {
    logins: 3,
    authorizations: 4,
};

async fn open_pending(dir: PathBuf) -> Result<ContractStores<dyn PendingStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    let handles = |store: &SqliteStore| -> [Arc<dyn PendingStore>; 2] {
        let one = || {
            Arc::new(
                store
                    .pending_store()
                    .with_caps(PENDING_CAPS.logins, PENDING_CAPS.authorizations),
            ) as Arc<dyn PendingStore>
        };
        [one(), one()]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

async fn open_policies(dir: PathBuf) -> Result<ContractStores<dyn PolicyStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    let handles = |store: &SqliteStore| -> [Arc<dyn PolicyStore>; 2] {
        [
            Arc::new(store.policy_store()),
            Arc::new(store.policy_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// The session store passes every case of its contract, the restart case
/// included.
#[tokio::test]
async fn the_sqlite_session_store_passes_the_session_store_contract() {
    let dir = Scratch::new();
    let got = session_store_contract(|| open_sessions(dir.0.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// The policy store passes every case of its contract, the restart case
/// included.
#[tokio::test]
async fn the_sqlite_policy_store_passes_the_policy_store_contract() {
    let dir = Scratch::new();
    let got = policy_store_contract(|| open_policies(dir.0.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

const POLICY_SCHEMA: &str =
    "entity Doc; action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };";

/// A fresh file's policy store holds nothing, and says so, so a check
/// reading it makes no decision; once a set is put in force it is read.
#[tokio::test]
async fn a_fresh_policy_store_is_empty_until_a_set_is_put_in_force() {
    let dir = Scratch::new();
    let store = SqliteConfig::new(dir.file()).open().await.unwrap();
    let policies = store.policy_store();
    let got = policies.current().await;
    assert!(matches!(got, Err(PolicyStoreError::Empty)), "{got:?}");
    let set = Policies::parse("permit(principal, action, resource);", POLICY_SCHEMA).unwrap();
    policies.replace(set).await.unwrap();
    assert_eq!(
        policies.current().await.unwrap().policy_source(),
        "permit(principal, action, resource);"
    );
    store.close().await.unwrap();
}

/// A probe named `name`: alice reading `Doc::"d1"` must be allowed.
fn probe(name: &str) -> Probe {
    let alice = Principal {
        subject: SubjectId::new("alice"),
        issuer: IssuerId::new(ISSUER),
        session: None,
    };
    Probe::new(
        name,
        alice,
        Action::new("read"),
        Resource::new("Doc", "d1"),
        Facts::new(),
    )
    .must_hold(Decision::Allow)
}

/// A probe that must hold Allow refuses, through the handle it is
/// registered on, a candidate that denies it: the refusal is `Refused`,
/// and after a restart the set in force is still the one before it. A
/// sibling handle on the same open, and so the same connection,
/// replaces the same candidate: probes gate only the replacements made
/// through the handle that holds them (ADR-0022 D97).
#[tokio::test]
async fn a_probe_refuses_a_candidate_and_the_set_in_force_stays() {
    let dir = Scratch::new();
    let config = SqliteConfig::new(dir.file());
    let store = config.open().await.unwrap();
    let gated = store.policy_store().with_probes(vec![probe("alice reads")]);
    let allow = Policies::parse("permit(principal, action, resource);", POLICY_SCHEMA).unwrap();
    gated.replace(allow).await.unwrap();
    let deny = Policies::parse("", POLICY_SCHEMA).unwrap();
    let got = gated.replace(deny).await;
    assert!(
        matches!(
            &got,
            Err(PolicyStoreError::Refused(ReplaceError::ProbeChanged { probe, .. })) if probe == "alice reads"
        ),
        "{got:?}"
    );
    store.close().await.unwrap();
    let again = config.open().await.unwrap();
    assert_eq!(
        again
            .policy_store()
            .current()
            .await
            .unwrap()
            .policy_source(),
        "permit(principal, action, resource);"
    );
    // A sibling of a probed handle, on the same open and so the same
    // connection, is not gated by its probes: they are the handle's, not
    // the file's (review 3222, P2-3).
    let gated = again.policy_store().with_probes(vec![probe("alice reads")]);
    let other = again.policy_store();
    let refused = gated
        .replace(Policies::parse("", POLICY_SCHEMA).unwrap())
        .await;
    assert!(
        matches!(refused, Err(PolicyStoreError::Refused(_))),
        "{refused:?}"
    );
    other
        .replace(Policies::parse("", POLICY_SCHEMA).unwrap())
        .await
        .expect("a sibling handle without the probe is not gated by it");
    assert_eq!(gated.current().await.unwrap().policy_source(), "");
    again.close().await.unwrap();
}

/// The grant store passes every case of the contract, the restart case
/// included.
#[tokio::test]
async fn the_sqlite_grant_store_passes_the_host_contract() {
    let dir = Scratch::new();
    let got = grant_store_contract(|| open_grants(dir.0.clone()), CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    assert!(got.unwrap().is_complete());
}

/// The key store passes every case of its contract, the restart case
/// included.
#[tokio::test]
async fn the_sqlite_key_store_passes_the_key_store_contract() {
    let dir = Scratch::new();
    let got = signing_key_store_contract(|| open_keys(dir.0.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    assert!(got.unwrap().is_complete());
}

/// The pending store passes every case of its contract, the restart case
/// included: a row held when the file is closed is held, bound and marked
/// as it was, when it is opened again, and a row taken before stays taken
/// (ADR-0024). The contract lets rows die on the store's own clock, the
/// machine's, by waiting on tokio's timer.
#[tokio::test]
async fn the_sqlite_pending_store_passes_the_pending_store_contract() {
    let dir = Scratch::new();
    let got = pending_store_contract(|| open_pending(dir.0.clone()), PENDING_CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    assert!(got.unwrap().is_complete());
}

// The model tests of the pending store and the workspace store are in
// `src/sqlite/tests.rs` and beside it, where each store can be given the
// `ManualClock` the model test advances.

#[cfg(feature = "workspaces")]
async fn open_workspaces(
    dir: PathBuf,
) -> Result<ContractStores<dyn janiform::WorkspaceStore>, SqliteError> {
    let config = SqliteConfig::new(dir.join(format!("{:016x}.db", rand::random::<u64>())))
        .with_connection_deadline(CONTRACT_DEADLINE);
    let store = config.open().await?;
    let handles = |store: &SqliteStore| -> [Arc<dyn janiform::WorkspaceStore>; 2] {
        [
            Arc::new(store.workspace_store()),
            Arc::new(store.workspace_store()),
        ]
    };
    let first = handles(&store);
    Ok(ContractStores::new(first).with_reopen(move || async move {
        store.close().await?;
        let again = config.open().await?;
        Ok::<_, SqliteError>(handles(&again))
    }))
}

/// The workspace store passes every case of its contract, the restart case
/// included (ADR-0030 D127).
#[cfg(feature = "workspaces")]
#[tokio::test]
async fn the_sqlite_workspace_store_passes_the_workspace_store_contract() {
    let dir = Scratch::new();
    let got = janiform::workspace_store_contract(|| open_workspaces(dir.0.clone())).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
    assert!(got.unwrap().is_complete());
}

/// Two runs of an app, one after the other, on one file. In the first, two
/// events about one person arrive at once, and each moves the generation. In
/// the second both are sent again and are repeats, and the workspace made in
/// the first is there, with its one history, to be changed.
#[cfg(feature = "workspaces")]
#[tokio::test]
async fn a_second_run_on_the_file_goes_on_from_the_first() {
    use janiform::{
        Actor, AttributeEvent, AttributesChange, EventReceipt, MemberKind, NewWorkspace,
        SqliteWorkspaceStore, Workspace, WorkspaceCreate, WorkspaceDelete, WorkspaceGrant,
        WorkspaceId, WorkspaceMember, WorkspaceName, WorkspacePerson, WorkspaceStore as _,
        EVENT_RECEIPT_LIFETIME,
    };
    let person = |subject: &str| WorkspacePerson {
        issuer: IssuerId::new(ISSUER),
        subject: SubjectId::new(subject),
    };
    let send = |store: SqliteWorkspaceStore, id: &'static str| {
        let event = AttributeEvent {
            source: "directory".into(),
            id: id.into(),
        };
        let receipt = EventReceipt {
            event,
            lifetime: EVENT_RECEIPT_LIFETIME,
        };
        let bob = person("bob");
        async move { store.move_generation(bob, Some(receipt)).await.unwrap() }
    };
    let host = Actor::Host("host");
    let work = || WorkspaceId::new("w");
    let new = NewWorkspace {
        workspace: Workspace {
            id: work(),
            name: WorkspaceName::new("work").unwrap(),
            title: "Work".into(),
        },
        manager: person("alice"),
        roles: Default::default(),
        label: "Alice".into(),
    };

    let dir = Scratch::new();
    let config = SqliteConfig::new(dir.file());
    let first = config.open().await.unwrap();
    let made = first
        .workspace_store()
        .create(new.clone(), host.clone())
        .await;
    assert_eq!(made.unwrap(), WorkspaceCreate::Created);
    let both = tokio::join!(
        send(first.workspace_store(), "1"),
        send(first.workspace_store(), "2")
    );
    assert_eq!(both, (AttributesChange::Applied, AttributesChange::Applied));
    first.close().await.unwrap();

    let second = config.open().await.unwrap();
    let store = second.workspace_store();
    for id in ["1", "2"] {
        let again = send(second.workspace_store(), id).await;
        assert_eq!(again, AttributesChange::Repeat, "the event {id}");
    }
    assert_eq!(store.freshness(person("bob")).await.unwrap().person, 2);
    let made = store.create(new, host.clone()).await.unwrap();
    assert_eq!(made, WorkspaceCreate::IdTaken);
    let carol = WorkspaceMember {
        who: person("carol"),
        kind: MemberKind::Person,
        grant: WorkspaceGrant::default(),
        label: "Carol".into(),
    };
    store.add_member(work(), carol, "host").await.unwrap();
    let gone = store.delete(work(), host).await.unwrap();
    assert_eq!(gone, WorkspaceDelete::Deleted);
    let rows = store.history(work(), None, 10).await.unwrap();
    let seqs: Vec<u64> = rows.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [3, 2, 1]);
    second.close().await.unwrap();
}

// ----- A holder in a separate process -----

/// What the child writes, and the parent reads back.
const ISSUER: &str = "https://idp.test";
const SUBJECT: &str = "alice";
const CLIENT: &str = "client-c";
const RESOURCE: &str = "https://app.test/mcp";

fn scope() -> Vec<String> {
    vec!["notes:read".to_string()]
}

async fn consent(store: &SqliteStore) -> Option<Vec<String>> {
    store
        .grant_store()
        .consent(
            &IssuerId::new(ISSUER),
            &SubjectId::new(SUBJECT),
            &ClientId::new(CLIENT),
            RESOURCE,
        )
        .await
        .unwrap()
}

/// The child's path, from the parent.
const CHILD_PATH: &str = "JANIFORM_SQLITE_CHILD_PATH";
/// The line the child prints once it holds the file, has written and has
/// loaded.
const HELD: &str = "janiform-sqlite-child: held";

/// Not a case of its own: the holder the cases below start as a separate
/// process, this test binary run again on this test alone. It opens the
/// file named by `JANIFORM_SQLITE_CHILD_PATH`, writes a consent, loads it
/// back, says so on stdout, and holds the file until its stdin closes.
/// Run without the variable, as by `--include-ignored`, it does nothing.
#[tokio::test]
#[ignore = "a helper the tests in this file run as a separate process"]
async fn child_holds_the_file() {
    let Ok(path) = std::env::var(CHILD_PATH) else {
        return;
    };
    // Each step on stderr, which the parent captures and shows when it
    // gives up waiting, so a hang shows how far the child got (#72, run 414).
    eprintln!("janiform-sqlite-child: opening {path}");
    let store = SqliteConfig::new(&path).open().await.unwrap();
    eprintln!("janiform-sqlite-child: opened");
    store
        .grant_store()
        .put_consent(
            &IssuerId::new(ISSUER),
            &SubjectId::new(SUBJECT),
            &ClientId::new(CLIENT),
            RESOURCE,
            &scope(),
        )
        .await
        .unwrap();
    eprintln!("janiform-sqlite-child: put_consent answered");
    assert_eq!(consent(&store).await, Some(scope()));
    eprintln!("janiform-sqlite-child: consent loaded, printing {HELD:?}");
    // A line of its own: under `--test-threads 1` libtest has printed
    // `test child_holds_the_file ... ` with no newline before the test runs.
    println!("\n{HELD}");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    store.close().await.unwrap();
}

/// How long the parent waits for the holder to say it holds the file, or
/// to end once released, before it kills it and fails with what it saw
/// (#72: on CI run 414 these cases hung for over 35 minutes).
const HOLDER_DEADLINE: Duration = Duration::from_secs(30);

/// A holder process, killed if the case ends without releasing it.
struct Holder {
    child: Child,
    stdin: Option<ChildStdin>,
    /// The lines it printed before it held the file.
    before: Vec<String>,
    /// Its stderr so far, drained on a thread of its own so the holder
    /// never blocks on it.
    err: Arc<std::sync::Mutex<String>>,
}

/// Reads `from` to its end on a thread of its own, sending each line.
/// The thread drains the pipe to the end, so the holder's last lines
/// never meet a closed pipe (SIGPIPE), whether or not anyone receives.
fn lines_of(from: ChildStdout) -> mpsc::Receiver<String> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines() {
            let Ok(line) = line else { break };
            let _ = send.send(line);
        }
    });
    receive
}

/// Gathers `from` into a string on a thread of its own, and echoes each
/// line to this process's stderr, so nextest shows it with the case.
fn gather(from: ChildStderr) -> Arc<std::sync::Mutex<String>> {
    let text = Arc::new(std::sync::Mutex::new(String::new()));
    let into = text.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines() {
            let Ok(line) = line else { break };
            eprintln!("holder stderr: {line}");
            let mut text = into.lock().unwrap_or_else(|e| e.into_inner());
            text.push_str(&line);
            text.push('\n');
        }
    });
    text
}

/// Polls `child` until it ends or `within` has passed; `None` if it has
/// not ended by then.
fn wait_within(child: &mut Child, within: Duration) -> Option<ExitStatus> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(e) => {
                eprintln!("holder: try_wait failed: {e}");
                return None;
            }
        }
        if started.elapsed() >= within {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// SIGKILL, and a bounded wait for it; the status, if it came.
fn kill_and_wait(child: &mut Child) -> Option<ExitStatus> {
    let _ = child.kill();
    wait_within(child, Duration::from_secs(5))
}

fn stderr_so_far(err: &std::sync::Mutex<String>) -> String {
    // A moment for the drain thread to read what a dying child wrote.
    std::thread::sleep(Duration::from_millis(200));
    err.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

impl Holder {
    /// Starts the holder on `path`, under `umask` when given, and waits
    /// until it says it holds the file.
    fn start(path: &Path, umask: Option<&str>) -> Self {
        let exe = std::env::current_exe().unwrap();
        let test = [
            "child_holds_the_file",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ];
        let mut command = match umask {
            None => {
                let mut c = Command::new(exe);
                c.args(test);
                c
            }
            Some(mask) => {
                // The umask is the process's: the shell sets it, prints
                // it, and becomes the test binary.
                let mut c = Command::new("/bin/sh");
                c.arg("-c")
                    .arg(format!("umask {mask} && umask && exec \"$0\" \"$@\""))
                    .arg(exe)
                    .args(test);
                c
            }
        };
        let mut child = command
            .env(CHILD_PATH, path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        eprintln!("holder: spawned pid {} on {}", child.id(), path.display());
        let stdin = child.stdin.take();
        let out = lines_of(child.stdout.take().unwrap());
        let err = gather(child.stderr.take().unwrap());
        let mut before = Vec::new();
        let deadline = Instant::now() + HOLDER_DEADLINE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match out.recv_timeout(left) {
                Ok(line) => {
                    let line = line.trim_end().to_string();
                    eprintln!("holder stdout: {line:?}");
                    if line == HELD {
                        break;
                    }
                    before.push(line);
                }
                Err(why) => {
                    let ended = match why {
                        mpsc::RecvTimeoutError::Timeout => "did not say it held the file within",
                        mpsc::RecvTimeoutError::Disconnected => {
                            "closed its stdout before it held the file, within"
                        }
                    };
                    let status = kill_and_wait(&mut child);
                    let stderr = stderr_so_far(&err);
                    panic!(
                        "the holder {ended} {HOLDER_DEADLINE:?}; \
                         its stdout lines: {before:?}; \
                         its exit status after SIGKILL: {status:?}; \
                         its stderr:\n{stderr}"
                    );
                }
            }
        }
        eprintln!("holder: held, after {} other lines", before.len());
        Self {
            child,
            stdin,
            before,
            err,
        }
    }

    /// Closes its stdin, so it closes the store and ends, and waits, for
    /// at most `HOLDER_DEADLINE`.
    fn release(mut self) {
        drop(self.stdin.take());
        eprintln!("holder: stdin closed");
        let Some(status) = wait_within(&mut self.child, HOLDER_DEADLINE) else {
            let status = kill_and_wait(&mut self.child);
            let stderr = stderr_so_far(&self.err);
            panic!(
                "the holder did not end within {HOLDER_DEADLINE:?} of its stdin closing; \
                 its exit status after SIGKILL: {status:?}; its stderr:\n{stderr}"
            );
        };
        eprintln!("holder: waited, {status}");
        assert!(
            status.success(),
            "the holder ended {status}; its stderr:\n{}",
            stderr_so_far(&self.err)
        );
    }

    /// SIGKILL, and a bounded wait for it.
    fn kill(mut self) {
        self.child.kill().unwrap();
        eprintln!("holder: SIGKILL sent");
        let status = wait_within(&mut self.child, HOLDER_DEADLINE);
        assert!(
            status.is_some(),
            "the holder did not end within {HOLDER_DEADLINE:?} of SIGKILL"
        );
        eprintln!("holder: waited, {status:?}");
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        // No panic here: a drop in a failing case is already unwinding.
        if let Ok(None) = self.child.try_wait() {
            eprintln!("holder: still running at drop; SIGKILL");
            let status = kill_and_wait(&mut self.child);
            eprintln!("holder: waited at drop, {status:?}");
        }
    }
}

/// A second janiform, in a process apart from the holder's, after the
/// holder has opened, written and loaded, is refused at open with
/// `HeldElsewhere`, at once, and so is `migrate`; the control: once the
/// holder has closed and gone, the same open succeeds and reads what the
/// holder wrote (ADR-0019 D81).
#[tokio::test]
async fn a_second_opener_in_another_process_is_refused_at_open_at_once() {
    let dir = Scratch::new();
    let path = dir.file();
    let holder = Holder::start(&path, None);
    let config = SqliteConfig::new(&path);
    let started = Instant::now();
    let got = config.open().await;
    let took = started.elapsed();
    assert!(
        matches!(got, Err(SqliteError::HeldElsewhere)),
        "{:?}",
        got.map(|_| ())
    );
    assert!(took < Duration::from_secs(1), "refused after {took:?}");
    let got = config.migrate().await;
    assert!(matches!(got, Err(SqliteError::HeldElsewhere)), "{got:?}");

    holder.release();
    let store = config.open().await.unwrap();
    assert_eq!(consent(&store).await, Some(scope()));
    store.close().await.unwrap();
}

/// A holder killed with SIGKILL, never closing, leaves its `-wal`; a
/// reopen reads the write the holder had answered (ADR-0019 D82).
#[tokio::test]
async fn a_holder_killed_leaves_its_wal_and_a_reopen_reads_its_answered_write() {
    let dir = Scratch::new();
    let path = dir.file();
    let holder = Holder::start(&path, None);
    holder.kill();
    assert!(beside(&path, "-wal").exists(), "the -wal was left");
    let store = SqliteConfig::new(&path).open().await.unwrap();
    assert_eq!(consent(&store).await, Some(scope()));
    store.close().await.unwrap();
}

/// A path that begins `file:` is refused with `NotAPath`, by `open` and by
/// `migrate`, before anything is looked at: nothing is made at the path
/// it names, and its directory stays empty (invariant 56).
#[tokio::test]
async fn a_path_beginning_file_is_refused_and_nothing_is_made() {
    let dir = Scratch::new();
    let named = dir.file();
    let uri = format!("file:{}", named.display());
    let got = SqliteConfig::new(&uri).open().await;
    assert!(
        matches!(got, Err(SqliteError::NotAPath)),
        "{:?}",
        got.map(|_| ())
    );
    let got = SqliteConfig::new(&uri).migrate().await;
    assert!(matches!(got, Err(SqliteError::NotAPath)), "{got:?}");
    // In a directory that does not exist, the same: the name is refused
    // before the file is looked at, not as a file not found.
    let got = SqliteConfig::new("file:/nonexistent-janiform-dir/x.db")
        .open()
        .await;
    assert!(
        matches!(got, Err(SqliteError::NotAPath)),
        "{:?}",
        got.map(|_| ())
    );
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

/// `file:<path>?immutable=1` against a file another process holds: sqlx
/// itself, given that name, opens it with no lock and reads it, past the
/// holder's exclusive lock (the control, and what the refusal is for:
/// sqlx-sqlite opens every name with `SQLITE_OPEN_URI`); janiform refuses
/// it with `NotAPath`, at once; and the holder still holds the file, so a
/// plain open is `HeldElsewhere` (invariant 56: a URI query cannot set
/// the open past the lock).
#[tokio::test]
async fn file_immutable_against_an_open_holder_is_refused_with_no_connection() {
    let dir = Scratch::new();
    let path = dir.file();
    let holder = Holder::start(&path, None);
    let uri = format!("file:{}?immutable=1", path.display());

    let mut past_the_lock = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&uri)
        .busy_timeout(Duration::ZERO)
        .connect()
        .await
        .expect("sqlx opens file:...?immutable=1 beside an exclusive holder");
    let tables: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_schema")
        .fetch_one(&mut past_the_lock)
        .await
        .expect("and reads it");
    eprintln!("sqlx read the held file through immutable=1: sqlite_schema has {tables} rows");
    sqlx::Connection::close(past_the_lock).await.unwrap();

    let started = Instant::now();
    let got = SqliteConfig::new(&uri).open().await;
    assert!(
        matches!(got, Err(SqliteError::NotAPath)),
        "{:?}",
        got.map(|_| ())
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    let got = SqliteConfig::new(&path).open().await;
    assert!(
        matches!(got, Err(SqliteError::HeldElsewhere)),
        "the holder still holds the file: {:?}",
        got.map(|_| ())
    );
    holder.release();
}

/// SQLite matches `file:` case-sensitively, so `FILE:<path>?immutable=1`
/// and `File:...` are plain names: each is refused, or opens the file of
/// that literal name, and never the holder's (invariant 56: a prefix
/// SQLite does not read as a URI is a plain path, and reads nothing past
/// the lock). Here a
/// relative name is made absolute against the current directory, where
/// no directory `FILE:` or `File:` exists, so each is refused as a file
/// not found; were one opened, it would hold none of the holder's data.
/// Either way the holder still holds its file.
#[tokio::test]
async fn file_in_capitals_is_a_plain_name_and_never_the_holder_s_file() {
    let dir = Scratch::new();
    let path = dir.file();
    let holder = Holder::start(&path, None);
    for prefix in ["FILE:", "File:"] {
        let name = format!("{prefix}{}?immutable=1", path.display());
        match SqliteConfig::new(&name).open().await {
            Err(SqliteError::File { .. }) => {}
            Err(e) => panic!("{prefix}: {e:?}"),
            Ok(store) => {
                assert_eq!(
                    consent(&store).await,
                    None,
                    "{prefix} reached the holder's file"
                );
                store.close().await.unwrap();
            }
        }
    }
    let got = SqliteConfig::new(&path).open().await;
    assert!(
        matches!(got, Err(SqliteError::HeldElsewhere)),
        "{:?}",
        got.map(|_| ())
    );
    holder.release();
}

/// Under umask 022, a fresh open leaves the database and the `-wal` at
/// mode 0600 and makes no `-shm`, read while the holder holds the file;
/// the holder's shell printed its umask first, the control that it was
/// 022 (ADR-0019 D82).
#[tokio::test]
async fn under_umask_022_a_fresh_store_is_mode_0600_with_no_shm() {
    let dir = Scratch::new();
    let path = dir.file();
    let holder = Holder::start(&path, Some("022"));
    assert_eq!(holder.before.first().map(String::as_str), Some("0022"));
    assert_eq!(mode(&path), 0o600, "the database");
    assert_eq!(mode(&beside(&path, "-wal")), 0o600, "the -wal");
    assert!(!beside(&path, "-shm").exists(), "a -shm was made");
    holder.release();
}

/// A database, or a `-wal` beside it, that its group or others may read
/// or write (a write bit alone included) is refused with `Mode`, checked
/// with `stat` before SQLite opens it; the control: the same file at 0600
/// opens (ADR-0019 D82).
#[tokio::test]
async fn a_database_or_wal_others_may_read_is_refused() {
    let dir = Scratch::new();
    let path = dir.file();
    let config = SqliteConfig::new(&path);
    config.open().await.unwrap().close().await.unwrap();
    for bits in [0o644, 0o640, 0o604, 0o620, 0o602] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bits)).unwrap();
        let got = config.open().await;
        assert!(
            matches!(got, Err(SqliteError::Mode { file: "database" })),
            "{bits:o}: {:?}",
            got.map(|_| ())
        );
        assert!(matches!(
            config.migrate().await,
            Err(SqliteError::Mode { file: "database" })
        ));
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let wal = beside(&path, "-wal");
    std::fs::write(&wal, b"").unwrap();
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();
    let got = config.open().await;
    assert!(
        matches!(got, Err(SqliteError::Mode { file: "-wal" })),
        "{:?}",
        got.map(|_| ())
    );
    std::fs::remove_file(&wal).unwrap();
    config.open().await.unwrap().close().await.unwrap();
}

/// A path given as a symlink to a 0600 database with a non-empty 0644
/// `-wal` beside the target, where SQLite would look for it, is refused
/// with `Mode` for the `-wal`, by `open` and `migrate`, though no `-wal`
/// is beside the link; the control: through the real path it is refused
/// the same way, and once the `-wal` is gone the link opens (ADR-0019
/// D82).
#[tokio::test]
async fn a_wal_others_may_read_beside_a_symlink_s_target_is_refused() {
    let dir = Scratch::new();
    let target = dir.file();
    let link = dir.file();
    SqliteConfig::new(&target)
        .open()
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let wal = beside(&target, "-wal");
    std::fs::write(&wal, b"a -wal left by a crash or a restored copy").unwrap();
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(mode(&target), 0o600);
    assert!(!beside(&link, "-wal").exists(), "a -wal beside the link");

    for (what, path) in [("the link", &link), ("the real path", &target)] {
        let config = SqliteConfig::new(path);
        let got = config.open().await;
        assert!(
            matches!(got, Err(SqliteError::Mode { file: "-wal" })),
            "{what}: {:?}",
            got.map(|_| ())
        );
        let got = config.migrate().await;
        assert!(
            matches!(got, Err(SqliteError::Mode { file: "-wal" })),
            "{what}: {got:?}"
        );
    }
    std::fs::remove_file(&wal).unwrap();
    SqliteConfig::new(&link)
        .open()
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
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

/// A file not there is created by the open, which logs one line naming
/// the path and the version it made, and records that version and its
/// floor, 5, the floor of version 5; a second open of it logs none and
/// leaves both as they were (ADR-0021 D91).
#[tokio::test]
async fn a_new_file_is_created_and_its_creation_logged_once() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    let logged = Logged::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(logged.clone()));
    let dir = Scratch::new();
    let path = dir.file();
    let config = SqliteConfig::new(&path);
    config.open().await.unwrap().close().await.unwrap();
    assert_eq!(recorded(&path).await, (SQLITE_SCHEMA_VERSION, 5));
    let text = logged.0.lock().unwrap().clone();
    assert_eq!(
        text.matches("created a new SQLite store").count(),
        1,
        "{text}"
    );
    assert!(text.contains(&path.display().to_string()), "{text}");
    assert!(
        text.contains(&format!("version={SQLITE_SCHEMA_VERSION}")),
        "{text}"
    );
    config.open().await.unwrap().close().await.unwrap();
    assert_eq!(recorded(&path).await, (SQLITE_SCHEMA_VERSION, 5));
    let text = logged.0.lock().unwrap().clone();
    assert_eq!(
        text.matches("created a new SQLite store").count(),
        1,
        "{text}"
    );
}

/// The store creates a file only where its parent directory exists, and
/// `migrate` never creates one: each is `File`, `NotFound`, and nothing is
/// made (ADR-0021 D91).
#[tokio::test]
async fn no_file_is_made_without_its_directory_or_by_migrate() {
    let dir = Scratch::new();
    let missing = dir.0.join("no-such-dir").join("store.db");
    let got = SqliteConfig::new(&missing).open().await;
    assert!(
        matches!(
            got,
            Err(SqliteError::File {
                operation: "open",
                kind: std::io::ErrorKind::NotFound
            })
        ),
        "{:?}",
        got.map(|_| ())
    );
    let path = dir.file();
    let got = SqliteConfig::new(&path).migrate().await;
    assert!(
        matches!(
            got,
            Err(SqliteError::File {
                operation: "migrate",
                kind: std::io::ErrorKind::NotFound
            })
        ),
        "{got:?}"
    );
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

/// A plain connection to `path`, as an outside tool would make one, for a
/// file no store in this process holds.
async fn outside(path: &Path) -> sqlx::SqliteConnection {
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .busy_timeout(Duration::ZERO)
        .connect()
        .await
        .unwrap()
}

async fn recorded(path: &Path) -> (i32, i32) {
    let mut conn = outside(path).await;
    let got = sqlx::query_as("SELECT version, floor FROM schema_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    got
}

async fn set_version(path: &Path, version: i32, floor: i32) {
    let mut conn = outside(path).await;
    sqlx::query("UPDATE schema_version SET version = $1, floor = $2")
        .bind(version)
        .bind(floor)
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
}

/// An empty file at mode 0600 made by the test, with `sql` run in it.
async fn made_by_hand(path: &Path, sql: &'static str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    let mut conn = outside(path).await;
    sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
    sqlx::Connection::close(conn).await.unwrap();
}

/// A file on an older schema is refused at open, naming the call that
/// migrates, and the version it is at; `migrate` brings it up, records
/// the version and floor, and then the store opens. The older file here
/// is a version table at 0 and nothing else (ADR-0021 D91); a file at
/// version 1 is `a_file_at_version_1_migrates_to_the_latest_and_keeps_what_it_held`
/// (`src/sqlite/tests.rs`).
#[tokio::test]
async fn a_file_on_an_older_schema_is_refused_until_migrate_brings_it_up() {
    let dir = Scratch::new();
    let path = dir.file();
    made_by_hand(
        &path,
        "CREATE TABLE schema_version (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             version INTEGER NOT NULL,
             floor INTEGER NOT NULL
         ) STRICT;
         INSERT INTO schema_version (id, version, floor) VALUES (1, 0, 0)",
    )
    .await;
    let config = SqliteConfig::new(&path);
    let got = config.open().await;
    let e = got.map(|_| ()).unwrap_err();
    assert!(matches!(e, SqliteError::Behind { version: 0 }), "{e:?}");
    assert!(e.to_string().contains("SqliteConfig::migrate()"), "{e}");
    config.migrate().await.unwrap();
    assert_eq!(recorded(&path).await, (SQLITE_SCHEMA_VERSION, 5));
    let store = config.open().await.unwrap();
    assert_eq!(
        store.signing_key_store().load().await.unwrap(),
        KeyRing::default()
    );
    store.close().await.unwrap();
    // A second `migrate` changes nothing.
    config.migrate().await.unwrap();
    assert_eq!(recorded(&path).await, (SQLITE_SCHEMA_VERSION, 5));
}

/// A file whose floor is above the store's version is refused by the
/// store and by `migrate`, which leaves it as it is; a newer file whose
/// floor the store is not below is opened and used, and `migrate` leaves
/// it as it is too (ADR-0021 D91).
#[tokio::test]
async fn the_floor_refuses_an_older_store_and_admits_one_above_it() {
    let dir = Scratch::new();
    let path = dir.file();
    let config = SqliteConfig::new(&path);
    config.open().await.unwrap().close().await.unwrap();
    let code = SQLITE_SCHEMA_VERSION;

    set_version(&path, code + 1, code + 1).await;
    let got = config.open().await.map(|_| ()).unwrap_err();
    assert!(
        matches!(got, SqliteError::BelowFloor { version, floor } if version == code + 1 && floor == code + 1),
        "{got:?}"
    );
    let got = config.migrate().await.unwrap_err();
    assert!(matches!(got, SqliteError::BelowFloor { .. }), "{got:?}");
    assert_eq!(recorded(&path).await, (code + 1, code + 1));

    set_version(&path, code + 1, code).await;
    let store = config.open().await.unwrap();
    assert_eq!(
        store.signing_key_store().load().await.unwrap(),
        KeyRing::default()
    );
    store.close().await.unwrap();
    config.migrate().await.unwrap();
    assert_eq!(recorded(&path).await, (code + 1, code));
}

/// A file holding some of janiform's tables and no recorded version is
/// neither new nor migrated: the store refuses it, and so does `migrate`
/// (ADR-0021 D91).
#[tokio::test]
async fn a_file_with_janiform_tables_and_no_version_is_refused() {
    let dir = Scratch::new();
    let path = dir.file();
    made_by_hand(
        &path,
        "CREATE TABLE consents (key BLOB PRIMARY KEY, scope TEXT NOT NULL)",
    )
    .await;
    let config = SqliteConfig::new(&path);
    let got = config.open().await.map(|_| ()).unwrap_err();
    assert!(matches!(got, SqliteError::NotMigrated), "{got:?}");
    let got = config.migrate().await.unwrap_err();
    assert!(matches!(got, SqliteError::NotMigrated), "{got:?}");
}

/// Every id is kept as a `BLOB`, so an id holding a NUL is kept whole
/// (ADR-0019 D77); `subjects` and `consents` keep a person's ids only as
/// the digest that keys them, and none of the ids written is in their
/// rows, in the clear or as hex.
#[tokio::test]
async fn ids_are_blobs_and_subjects_and_consents_keep_none_in_the_clear() {
    let dir = Scratch::new();
    let path = dir.file();
    let store = SqliteConfig::new(&path).open().await.unwrap();
    let grants = store.grant_store();
    let (issuer, subject, client, resource) = (
        IssuerId::new("https://idp.clear.test"),
        SubjectId::new("carol-in-the-clear"),
        ClientId::new("client-in-the-clear"),
        "https://resource-in-the-clear.test/mcp",
    );
    // Another person's code, so the revocation below leaves it in place.
    let code = CodeRecord {
        digest: TokenDigest::of("blob-code"),
        client_id: ClientId::new("client-d"),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new("dave"),
        issuer: issuer.clone(),
        scope: vec!["read".into()],
        resource: "https://app.test/mcp".into(),
        expires_at: at(2_000_000_120),
        refresh_token: false,
    };
    assert_eq!(
        grants.put_code(code, at(2_000_000_000)).await.unwrap(),
        CodePut::Stored
    );
    let scope = vec!["notes:read".to_string()];
    grants
        .issue_service(&issuer, &subject, at(2_000_000_400))
        .await
        .unwrap();
    grants
        .revoke_subject(&issuer, &subject, at(2_000_000_000))
        .await
        .unwrap();
    grants
        .put_consent(&issuer, &subject, &client, resource, &scope)
        .await
        .unwrap();
    store.close().await.unwrap();

    let mut conn = outside(&path).await;
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT typeof(client_id) FROM codes UNION ALL SELECT typeof(issuer) FROM codes \
         UNION ALL SELECT typeof(subject) FROM codes UNION ALL SELECT typeof(resource) FROM codes \
         UNION ALL SELECT typeof(subject) FROM revocations",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(kinds, ["blob"; 5]);
    for (table, columns) in [
        (
            "subjects",
            &["principal_h", "generation", "live_until_s", "live_until_ns"][..],
        ),
        ("consents", &["key", "scope"][..]),
    ] {
        let names: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(names, columns, "{table}");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT quote({}) FROM {table}",
            columns.join(") || quote(")
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(rows.len(), 1, "{table}: {rows:?}");
        for id in ["idp.clear", "carol", "client-in", "resource-in"] {
            let hex: String = id.bytes().map(|b| format!("{b:02X}")).collect();
            assert!(
                !rows[0].contains(id) && !rows[0].contains(&hex),
                "{table} holds {id}: {}",
                rows[0]
            );
        }
    }
    sqlx::Connection::close(conn).await.unwrap();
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
    let dir = Scratch::new();
    let path = dir.file();
    let store = SqliteConfig::new(&path).open().await.unwrap();
    let cookie = SessionId::new("cookie-value-in-the-clear");
    let rec = SessionRecord {
        digest: SessionDigest::of(&cookie),
        subject: SubjectId::new("erin"),
        issuer: IssuerId::new(ISSUER),
        expires_at: at(2_000_003_600),
        auth_time: Some(at(2_000_000_000)),
    };
    store
        .session_store()
        .save(rec.clone(), at(2_000_000_000))
        .await
        .unwrap();
    assert_eq!(
        store
            .session_store()
            .load(SessionDigest::of(&cookie))
            .await
            .unwrap(),
        Some(rec)
    );
    store.close().await.unwrap();

    let mut conn = outside(&path).await;
    let names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('sessions') ORDER BY cid")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(
        names,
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
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT quote(digest) || quote(issuer) || quote(subject) || quote(expires_s) \
         || quote(expires_ns) || quote(auth_s) || quote(auth_ns) || quote(person_h) \
         FROM sessions",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let digest: String = SessionDigest::of(&cookie)
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert!(
        rows[0].contains(&digest),
        "the digest is the key: {}",
        rows[0]
    );
    let person: String = person_digest(ISSUER.as_bytes(), b"erin")
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert!(
        rows[0].contains(&person),
        "the person digest is kept: {}",
        rows[0]
    );
    sqlx::Connection::close(conn).await.unwrap();
}

/// SHA-256 of `value`'s bytes, computed here with `ring`, not by the code
/// under test.
fn sha256(value: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, value.as_bytes())
        .as_ref()
        .to_vec()
}

/// The `pending` table (schema versions 4 and 5) has the columns it should and an
/// index on `expires_at`, and each row is keyed by its kind and the
/// SHA-256 of the bearer value, computed here with `ring`: the login's
/// `state` and the pending authorization's id. The login names its pending
/// authorization by that digest too. Neither value is anywhere in either
/// row, in the clear or as hex, in any column (ADR-0024 Q4).
#[tokio::test]
async fn the_pending_table_holds_each_key_s_digest_never_the_bearer_value() {
    let dir = Scratch::new();
    let path = dir.file();
    let store = SqliteConfig::new(&path).open().await.unwrap();
    let pending = store.pending_store();
    let state = "login-state-in-the-clear";
    let id = "authorization-id-in-the-clear";
    let login = PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new("a-nonce"),
        verifier: PendingSecret::new("a-verifier"),
        authorization: Some(PendingKey::of(PendingKind::Authorization, id)),
    });
    let authorization = PendingRow::Authorization(PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new(CLIENT),
            redirect_uri: "https://client.test/cb".into(),
            client_state: Some("the-client-s-own-state".into()),
            code_challenge: "c".repeat(43),
            resource: RESOURCE.into(),
            scope: scope(),
        },
        server_issuer: "https://app.test/oauth".into(),
        created: at(1_900_000_000),
        principal: Some(PendingPrincipal {
            issuer: IssuerId::new(ISSUER),
            subject: SubjectId::new(SUBJECT),
        }),
        stale: false,
        document: None,
    });
    let hour = Duration::from_secs(3_600);
    for (key, row) in [
        (PendingKey::of(PendingKind::Login, state), login),
        (
            PendingKey::of(PendingKind::Authorization, id),
            authorization,
        ),
    ] {
        assert_eq!(
            pending.put(key, row, hour).await.unwrap(),
            PendingPut::Created
        );
    }
    store.close().await.unwrap();

    let mut conn = outside(&path).await;
    let names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('pending') ORDER BY cid")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(
        names,
        [
            "kind",
            "key",
            "issuer",
            "subject",
            "stale",
            "fields",
            "expires_s",
            "expires_ns",
            "created_s",
            "created_ns"
        ]
    );
    let indexed: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_index_info('pending_expires') ORDER BY seqno")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(indexed, ["expires_s", "expires_ns"]);
    let rows: Vec<(i64, Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT kind, key, fields, quote(kind) || quote(key) || quote(issuer) \
         || quote(subject) || quote(stale) || quote(fields) || quote(expires_s) \
         || quote(expires_ns) || quote(created_s) || quote(created_ns) \
         FROM pending ORDER BY kind",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!((rows[0].0, &rows[0].1), (0, &sha256(state)), "the login");
    assert_eq!(
        (rows[1].0, &rows[1].1),
        (1, &sha256(id)),
        "the authorization"
    );
    let id_hex: String = sha256(id).iter().map(|b| format!("{b:02x}")).collect();
    assert!(
        rows[0].2.contains(&id_hex),
        "the login names its authorization by the digest: {}",
        rows[0].2
    );
    for (_, _, _, whole) in &rows {
        for value in [state, id] {
            let upper: String = value.bytes().map(|b| format!("{b:02X}")).collect();
            let lower = upper.to_ascii_lowercase();
            assert!(
                !whole.contains(value) && !whole.contains(&upper) && !whole.contains(&lower),
                "a row holds {value}: {whole}"
            );
        }
    }
}

/// The SQLite grant store keeps at most 64 give-ways, the one made longest
/// ago dropped, as the memory store does (janiform#106).
#[tokio::test]
async fn the_sqlite_grant_store_keeps_exactly_64_give_ways() {
    let dir = Scratch::new();
    let two = || async {
        let path = dir.0.join(format!("{:016x}.db", rand::random::<u64>()));
        let store = SqliteConfig::new(path).open().await.expect("open the file");
        let one = || Arc::new(store.grant_store()) as Arc<dyn GrantStore>;
        [one(), one()]
    };
    give_way::exactly_64_are_kept_and_the_65th_drops_the_earliest(two().await).await;
    give_way::the_callers_give_way_is_never_the_one_dropped(two().await).await;
    give_way::the_one_dropped_is_the_first_made_not_the_furthest_behind(two().await).await;
}

/// A give-way a version-6 janiform made on the file has no number, and is
/// the first dropped (janiform#191). An open store holds its file alone,
/// so it is closed for the edit and opened again.
#[tokio::test]
async fn the_sqlite_grant_store_drops_a_give_way_with_no_number_first() {
    let dir = Scratch::new();
    let path = dir.0.join("unnumbered.db");
    let config = SqliteConfig::new(&path);
    let two = |store: &janiform::SqliteStore| -> [Arc<dyn GrantStore>; 2] {
        [Arc::new(store.grant_store()), Arc::new(store.grant_store())]
    };
    let store = config.open().await.expect("open the file");
    give_way::one_with_no_number_is_dropped_first(two(&store), async {
        store.close().await.unwrap();
        let mut conn = outside(&path).await;
        let done = sqlx::query(
            "UPDATE issuance_instances SET gave_way_n = NULL \
             WHERE gave_way_n = (SELECT max(gave_way_n) FROM issuance_instances)",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        assert_eq!(done.rows_affected(), 1);
        sqlx::Connection::close(conn).await.unwrap();
        two(&config.open().await.expect("open the file again"))
    })
    .await;
}

// ----- A value that can't be written, and one that can't be read -----

/// The operation and the code of a store's error, reached as a host reaches
/// them: by the source of the trait's error.
fn code_of(e: &(dyn std::error::Error + 'static)) -> (&'static str, SqliteCode) {
    let source = e.source().and_then(|s| s.downcast_ref());
    match source.expect("the source is the store's own error") {
        SqliteError::Backend { operation, code } => (*operation, code.clone()),
        other => panic!("{other:?}"),
    }
}

/// A value the store is given and can't hold is out of range, and a stored
/// value it can't read is undecodable, so a host sends its operator after a
/// damaged row only where there is one.
#[tokio::test]
async fn a_value_too_large_to_write_is_told_from_a_damaged_row() {
    let dir = Scratch::new();
    let path = dir.file();
    let config = SqliteConfig::new(&path);
    let store = config.open().await.unwrap();
    let login = || {
        PendingRow::Login(PendingLogin {
            nonce: PendingSecret::new("a-nonce"),
            verifier: PendingSecret::new("a-verifier"),
            authorization: None,
        })
    };
    let key = PendingKey::of(PendingKind::Login, "state");

    let pending = store.pending_store();
    let e = pending.put(key, login(), Duration::MAX).await.unwrap_err();
    assert_eq!(code_of(&e), ("put", SqliteCode::OutOfRange("a lifetime")));
    let e = std::error::Error::source(&e).unwrap().to_string();
    assert_eq!(e, "sqlite store: put failed: out of range: a lifetime");

    let export = GrantExport {
        subjects: vec![SubjectGeneration {
            digest: SubjectDigest::of(&IssuerId::new(ISSUER), &SubjectId::new(SUBJECT)),
            generation: u64::MAX,
            live_until: None,
        }],
        ..GrantExport::default()
    };
    let now = at(2_000_000_000);
    let e = store.grant_store().import(export, now).await.unwrap_err();
    assert_eq!(code_of(&e), ("import", SqliteCode::OutOfRange("a count")));

    let hour = Duration::from_secs(3_600);
    let put = pending.put(key, login(), hour).await.unwrap();
    assert_eq!(put, PendingPut::Created, "the refused put held nothing");
    store.close().await.unwrap();
    let mut conn = outside(&path).await;
    sqlx::query("UPDATE pending SET fields = '{}'")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    let store = config.open().await.unwrap();
    let e = store.pending_store().take(key).await.unwrap_err();
    let damaged = SqliteCode::Undecodable("a pending login's fields");
    assert_eq!(code_of(&e), ("take", damaged));
    store.close().await.unwrap();
}
