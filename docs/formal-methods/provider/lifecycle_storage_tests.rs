// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise lifecycle transaction boundaries against the real SQLite provider.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use reallyme_wallet_lifecycle::{
    apply_wallet_lifecycle_event, new_wallet_lifecycle, WalletLifecycleEvent,
    WalletLifecycleEvidenceKind, WalletLifecycleEvidenceRecord, WalletLifecycleRecord,
};
use reallyme_wallet_proto_codec::decode::decode_wallet_lifecycle_evidence_record;
use reallyme_wallet_storage::{StorageErrorReason, WalletLifecycleStore};
use reallyme_wallet_store::{
    open_protected_record, wallet_v1_primary_storage_configuration, RecordProtectionContext,
    WalletLifecycleSqliteStore, WalletRecordDescriptor, WalletRecordProtector,
    WalletRecordSchemaV1,
};
use reallyme_wallet_types::{NonEmptyIdentifier, RecordRevision, UnixTimestamp};
use rusqlite::Connection;
use tempfile::TempDir;
use thiserror::Error;
use vault_types::{ApplicationNamespaceId, SyncDatasetId, SyncPartitionId, SyncWriterStreamId};
use vaultkit_core::{EngineReplicaId, SyncDatasetIdentity, SyncWriterBinding};
use vaultwallet_sqlite_vaultkit::SqliteVaultWalletStore;
use zeroize::Zeroizing;

const WALLET: &str = "wallet-unit";
const DATABASE_ENV: &str = "WALLET_LIFECYCLE_TEST_DATABASE";
const CRASH_ENV: &str = "WALLET_LIFECYCLE_TEST_CRASH_POINT";
const WALLET_DATABASE: &str = "lifecycle.sqlite";
const OUTBOX_TABLE: &str = "vaultwallet_outbox";
const REJECT_EVIDENCE_APPEND: &str = "
    CREATE TRIGGER reject_evidence_append
    BEFORE INSERT ON vaultwallet_operation_profiles
    WHEN NEW.schema_commitment = (
        SELECT commitment FROM lifecycle_test_rejected_schema WHERE singleton = 1
    )
    BEGIN
        SELECT RAISE(ABORT, 'injected evidence append failure');
    END;";
const WAIT_LIMIT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Error, Clone, Copy)]
enum TestError {
    #[error("fixture setup failed")]
    Fixture,
    #[error("provider operation failed")]
    Provider,
    #[error("crash worker failed")]
    Worker,
    #[error("crash worker timed out")]
    Timeout,
}

struct FixtureProtector;

const FIXTURE_PROTECTION_PREFIX: [u8; 16] = [0xa5; 16];

// This reversible fixture is only for synthetic data. The prefix satisfies
// the provider's minimum protection overhead while testing its transaction.
impl WalletRecordProtector for FixtureProtector {
    type Error = TestError;

    fn seal(
        &self,
        _context: RecordProtectionContext,
        canonical: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TestError> {
        let capacity = canonical
            .len()
            .checked_add(FIXTURE_PROTECTION_PREFIX.len())
            .ok_or(TestError::Fixture)?;
        let mut protected = Zeroizing::new(Vec::new());
        protected
            .try_reserve_exact(capacity)
            .map_err(|_| TestError::Fixture)?;
        protected.extend_from_slice(&FIXTURE_PROTECTION_PREFIX);
        protected.extend(canonical.iter().map(|byte| byte ^ 0x5a));
        Ok(protected)
    }

    fn open(
        &self,
        _context: RecordProtectionContext,
        protected: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TestError> {
        let body = protected
            .strip_prefix(&FIXTURE_PROTECTION_PREFIX)
            .ok_or(TestError::Fixture)?;
        let mut canonical = Zeroizing::new(Vec::new());
        canonical
            .try_reserve_exact(body.len())
            .map_err(|_| TestError::Fixture)?;
        canonical.extend(body.iter().map(|byte| byte ^ 0x5a));
        Ok(canonical)
    }
}

fn open_store(path: &Path) -> Result<SqliteVaultWalletStore, TestError> {
    let identity = SyncDatasetIdentity::new(
        [0x20; 32],
        ApplicationNamespaceId::new([0x21; 32]),
        SyncDatasetId::new([0x22; 32]),
    )
    .map_err(|_| TestError::Fixture)?;
    let binding = SyncWriterBinding::new(
        EngineReplicaId::new([0x23; 32]).map_err(|_| TestError::Fixture)?,
        SyncWriterStreamId::new([0x24; 32]),
    )
    .map_err(|_| TestError::Fixture)?;
    let (profile, selection) = wallet_v1_primary_storage_configuration()
        .map_err(|_| TestError::Fixture)?
        .into_parts();
    SqliteVaultWalletStore::open(
        path,
        identity,
        binding,
        SyncPartitionId::new([0x25; 32]),
        profile,
        selection,
    )
    .map_err(|_| TestError::Provider)
}

fn id(value: &str) -> Result<NonEmptyIdentifier, TestError> {
    NonEmptyIdentifier::new(value.to_owned()).map_err(|_| TestError::Fixture)
}

fn timestamp(seconds: i64) -> Result<UnixTimestamp, TestError> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| TestError::Fixture)
}

fn seed(path: &Path) -> Result<(WalletLifecycleRecord, RecordRevision), TestError> {
    let store = open_store(path)?;
    let initial = new_wallet_lifecycle(id(WALLET)?, timestamp(1)?);
    let revision = WalletLifecycleSqliteStore::new(&store, &FixtureProtector)
        .create_wallet_lifecycle(initial.clone())
        .map_err(|_| TestError::Provider)?;
    Ok((initial, revision))
}

fn successor(
    current: WalletLifecycleRecord,
    event: WalletLifecycleEvent,
    evidence_id: &str,
    seconds: i64,
) -> Result<(WalletLifecycleRecord, WalletLifecycleEvidenceRecord), TestError> {
    let evidence = WalletLifecycleEvidenceRecord {
        id: id(evidence_id)?,
        wallet_instance_id: current.wallet_instance_id().clone(),
        kind: WalletLifecycleEvidenceKind::Provisioning,
        event,
        occurred_at: timestamp(seconds)?,
        authority_id: id("authority")?,
        evidence_ref: id("provider-reference")?,
        evidence_digest: vec![0x31; 32],
    };
    let record =
        apply_wallet_lifecycle_event(current, event, evidence.occurred_at, Some(&evidence))
            .map_err(|_| TestError::Fixture)?;
    Ok((record, evidence))
}

fn read_evidence(
    store: &SqliteVaultWalletStore,
    evidence_id: &str,
) -> Result<Option<WalletLifecycleEvidenceRecord>, TestError> {
    let descriptor = WalletRecordDescriptor::derive(
        WalletRecordSchemaV1::WalletLifecycleEvidence,
        evidence_id.as_bytes(),
    )
    .map_err(|_| TestError::Fixture)?;
    let Some(operation) = store
        .read_current_value(descriptor.record_id())
        .map_err(|_| TestError::Provider)?
    else {
        return Ok(None);
    };
    let bytes = open_protected_record(&operation, descriptor, &FixtureProtector)
        .map_err(|_| TestError::Provider)?;
    decode_wallet_lifecycle_evidence_record(&bytes)
        .map(Some)
        .map_err(|_| TestError::Provider)
}

fn assert_snapshot(
    path: &Path,
    expected_record: &WalletLifecycleRecord,
    expected_revision: RecordRevision,
    operations: u64,
) -> Result<SqliteVaultWalletStore, TestError> {
    let store = open_store(path)?;
    let (record, revision) = WalletLifecycleSqliteStore::new(&store, &FixtureProtector)
        .get_wallet_lifecycle(expected_record.wallet_instance_id())
        .map_err(|_| TestError::Provider)?
        .into_parts();
    assert!(record == *expected_record);
    assert!(revision == expected_revision);
    assert_eq!(
        store.operation_count().map_err(|_| TestError::Provider)?,
        operations
    );
    let db = Connection::open(path).map_err(|_| TestError::Provider)?;
    let outbox: i64 = db
        .query_row("SELECT COUNT(*) FROM vaultwallet_outbox", [], |row| {
            row.get(0)
        })
        .map_err(|_| TestError::Provider)?;
    assert_eq!(
        u64::try_from(outbox).map_err(|_| TestError::Provider)?,
        operations
    );
    Ok(store)
}

#[test]
fn competing_connections_at_one_revision_commit_only_the_winning_pair() -> Result<(), TestError> {
    let directory = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = directory.path().join(WALLET_DATABASE);
    let (initial, revision) = seed(&path)?;
    let first = open_store(&path)?;
    let second = open_store(&path)?;
    let (record_a, evidence_a) = successor(
        initial.clone(),
        WalletLifecycleEvent::BeginProvisioning,
        "event-a",
        2,
    )?;
    let (record_b, evidence_b) = successor(
        initial,
        WalletLifecycleEvent::BeginProvisioning,
        "event-b",
        2,
    )?;
    let ready = Barrier::new(2);
    let write =
        |store, record: &WalletLifecycleRecord, evidence: &WalletLifecycleEvidenceRecord| {
            ready.wait();
            WalletLifecycleSqliteStore::new(store, &FixtureProtector)
                .compare_and_swap_wallet_lifecycle(revision, record.clone(), evidence.clone())
        };
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| write(&first, &record_a, &evidence_a));
        let b = scope.spawn(|| write(&second, &record_b, &evidence_b));
        Ok::<_, TestError>((
            a.join().map_err(|_| TestError::Worker)?,
            b.join().map_err(|_| TestError::Worker)?,
        ))
    })?;
    let (winner_revision, record, evidence, loser_id) = match (a, b) {
        (Ok(next), Err(error)) if error.reason == StorageErrorReason::RevisionConflict => {
            (next, &record_a, &evidence_a, &evidence_b.id)
        }
        (Err(error), Ok(next)) if error.reason == StorageErrorReason::RevisionConflict => {
            (next, &record_b, &evidence_b, &evidence_a.id)
        }
        _ => return Err(TestError::Provider),
    };
    assert!(winner_revision > revision);
    let reopened = assert_snapshot(&path, record, winner_revision, 3)?;
    assert!(read_evidence(&reopened, evidence.id.as_str())?.as_ref() == Some(evidence));
    assert!(read_evidence(&reopened, loser_id.as_str())?.is_none());
    Ok(())
}

#[test]
fn recycled_evidence_at_the_latest_revision_rolls_back_both_writes() -> Result<(), TestError> {
    let directory = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = directory.path().join(WALLET_DATABASE);
    let (mut current, mut revision) = seed(&path)?;
    let store = open_store(&path)?;
    let mut lifecycle = WalletLifecycleSqliteStore::new(&store, &FixtureProtector);
    for (event, evidence_id, seconds) in [
        (WalletLifecycleEvent::BeginProvisioning, "first-evidence", 2),
        (WalletLifecycleEvent::MarkFailed, "failure", 3),
        (WalletLifecycleEvent::RetryProvisioning, "retry", 4),
    ] {
        let (record, evidence) = successor(current, event, evidence_id, seconds)?;
        revision = lifecycle
            .compare_and_swap_wallet_lifecycle(revision, record.clone(), evidence)
            .map_err(|_| TestError::Provider)?;
        current = record;
    }
    let first = read_evidence(&store, "first-evidence")?.ok_or(TestError::Provider)?;
    let (record, duplicate) = successor(
        current.clone(),
        WalletLifecycleEvent::CompleteProvisioning,
        "first-evidence",
        5,
    )?;
    assert!(matches!(
        lifecycle.compare_and_swap_wallet_lifecycle(revision, record, duplicate),
        Err(error) if error.reason == StorageErrorReason::RevisionConflict
    ));
    drop(store);
    let reopened = assert_snapshot(&path, &current, revision, 7)?;
    assert!(read_evidence(&reopened, "first-evidence")?.as_ref() == Some(&first));
    let (record, fresh) = successor(
        current,
        WalletLifecycleEvent::CompleteProvisioning,
        "fresh",
        5,
    )?;
    let next = WalletLifecycleSqliteStore::new(&reopened, &FixtureProtector)
        .compare_and_swap_wallet_lifecycle(revision, record.clone(), fresh.clone())
        .map_err(|_| TestError::Provider)?;
    let reopened = assert_snapshot(&path, &record, next, 9)?;
    assert!(read_evidence(&reopened, "fresh")?.as_ref() == Some(&fresh));
    Ok(())
}

#[test]
fn evidence_write_failure_rolls_back_record_and_outbox() -> Result<(), TestError> {
    let directory = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = directory.path().join(WALLET_DATABASE);
    let (initial, revision) = seed(&path)?;
    let (record, evidence) = successor(
        initial.clone(),
        WalletLifecycleEvent::BeginProvisioning,
        "failed-append",
        2,
    )?;
    let descriptor = WalletRecordDescriptor::derive(
        WalletRecordSchemaV1::WalletLifecycleEvidence,
        evidence.id.as_str().as_bytes(),
    )
    .map_err(|_| TestError::Fixture)?;
    let db = Connection::open(&path).map_err(|_| TestError::Provider)?;
    db.execute_batch(
        "CREATE TABLE lifecycle_test_rejected_schema (
           singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
           commitment BLOB NOT NULL
         );",
    )
    .map_err(|_| TestError::Fixture)?;
    db.execute(
        "INSERT INTO lifecycle_test_rejected_schema (singleton, commitment) VALUES (1, ?1)",
        [descriptor.schema_commitment().as_bytes().as_slice()],
    )
    .map_err(|_| TestError::Fixture)?;
    db.execute_batch(REJECT_EVIDENCE_APPEND)
        .map_err(|_| TestError::Fixture)?;

    let store = open_store(&path)?;
    assert!(matches!(
        WalletLifecycleSqliteStore::new(&store, &FixtureProtector)
            .compare_and_swap_wallet_lifecycle(revision, record.clone(), evidence.clone()),
        Err(error) if error.reason == StorageErrorReason::WriteRejected
    ));
    drop(store);
    let reopened = assert_snapshot(&path, &initial, revision, 1)?;
    assert!(read_evidence(&reopened, evidence.id.as_str())?.is_none());

    db.execute_batch(
        "DROP TRIGGER reject_evidence_append; DROP TABLE lifecycle_test_rejected_schema;",
    )
    .map_err(|_| TestError::Fixture)?;
    let committed = WalletLifecycleSqliteStore::new(&reopened, &FixtureProtector)
        .compare_and_swap_wallet_lifecycle(revision, record.clone(), evidence.clone())
        .map_err(|_| TestError::Provider)?;
    let verified = assert_snapshot(&path, &record, committed, 3)?;
    assert!(read_evidence(&verified, evidence.id.as_str())?.as_ref() == Some(&evidence));
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CrashPoint {
    RecordStaged,
    PairStaged,
    Committed,
}

impl CrashPoint {
    const fn label(self) -> &'static str {
        match self {
            Self::RecordStaged => "record-staged",
            Self::PairStaged => "pair-staged",
            Self::Committed => "committed",
        }
    }

    const fn exit_code(self) -> i32 {
        match self {
            Self::RecordStaged => 71,
            Self::PairStaged => 72,
            Self::Committed => 73,
        }
    }

    fn from_env() -> Result<Self, TestError> {
        match std::env::var(CRASH_ENV).as_deref() {
            Ok("record-staged") => Ok(Self::RecordStaged),
            Ok("pair-staged") => Ok(Self::PairStaged),
            Ok("committed") => Ok(Self::Committed),
            _ => Err(TestError::Worker),
        }
    }
}

#[test]
#[ignore = "Run by the parent process-death test"]
fn lifecycle_storage_worker() -> Result<(), TestError> {
    let path = PathBuf::from(std::env::var_os(DATABASE_ENV).ok_or(TestError::Worker)?);
    let point = CrashPoint::from_env()?;
    let store = open_store(&path)?;
    let mut lifecycle = WalletLifecycleSqliteStore::new(&store, &FixtureProtector);
    let (current, revision) = lifecycle
        .get_wallet_lifecycle(&id(WALLET)?)
        .map_err(|_| TestError::Provider)?
        .into_parts();
    let (record, evidence) = successor(
        current,
        WalletLifecycleEvent::BeginProvisioning,
        "crash-evidence",
        2,
    )?;
    let inserts_before_exit = match point {
        CrashPoint::RecordStaged => Some(1),
        CrashPoint::PairStaged => Some(2),
        CrashPoint::Committed => None,
    };
    if let Some(target) = inserts_before_exit {
        let mut observed = 0_u32;
        store
            .install_lifecycle_test_insert_hook(move |table| {
                // Each record operation stages its outbox row before SQLite
                // commits. Exiting here bypasses all Rust transaction destructors.
                if table == OUTBOX_TABLE {
                    observed = observed.saturating_add(1);
                    if observed == target {
                        std::process::exit(point.exit_code());
                    }
                }
            })
            .map_err(|_| TestError::Provider)?;
    }
    lifecycle
        .compare_and_swap_wallet_lifecycle(revision, record, evidence)
        .map_err(|_| TestError::Provider)?;
    if point == CrashPoint::Committed {
        // The commit returned inside the provider process. Exit before an
        // acknowledgement can reach its caller and without closing SQLite.
        std::process::exit(point.exit_code());
    }
    Err(TestError::Worker)
}

struct CrashWorker(Child);

impl Drop for CrashWorker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn crash_worker(path: &Path, point: CrashPoint) -> Result<(), TestError> {
    let exe = std::env::current_exe().map_err(|_| TestError::Worker)?;
    let mut child = CrashWorker(
        Command::new(exe)
            .args(["--exact", "lifecycle_storage_worker", "--ignored"])
            .env(DATABASE_ENV, path)
            .env(CRASH_ENV, point.label())
            .stdin(Stdio::null())
            .spawn()
            .map_err(|_| TestError::Worker)?,
    );
    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().map_err(|_| TestError::Worker)? {
            assert_eq!(status.code(), Some(point.exit_code()));
            return Ok(());
        }
        if start.elapsed() >= WAIT_LIMIT {
            return Err(TestError::Timeout);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[test]
fn process_death_recovers_either_the_entire_pair_or_neither_write() -> Result<(), TestError> {
    for point in [
        CrashPoint::RecordStaged,
        CrashPoint::PairStaged,
        CrashPoint::Committed,
    ] {
        let directory = TempDir::new().map_err(|_| TestError::Fixture)?;
        let path = directory.path().join(WALLET_DATABASE);
        let (initial, revision) = seed(&path)?;
        let (successor, evidence) = successor(
            initial.clone(),
            WalletLifecycleEvent::BeginProvisioning,
            "crash-evidence",
            2,
        )?;
        crash_worker(&path, point)?;

        if point == CrashPoint::Committed {
            let store = open_store(&path)?;
            let mut lifecycle = WalletLifecycleSqliteStore::new(&store, &FixtureProtector);
            let committed = lifecycle
                .get_wallet_lifecycle(&id(WALLET)?)
                .map_err(|_| TestError::Provider)?
                .revision();
            assert!(committed > revision);
            let reopened = assert_snapshot(&path, &successor, committed, 3)?;
            assert!(read_evidence(&reopened, evidence.id.as_str())?.as_ref() == Some(&evidence));
            assert!(matches!(
                lifecycle.compare_and_swap_wallet_lifecycle(revision, successor, evidence),
                Err(error) if error.reason == StorageErrorReason::RevisionConflict
            ));
            assert_eq!(
                reopened
                    .operation_count()
                    .map_err(|_| TestError::Provider)?,
                3
            );
        } else {
            let reopened = assert_snapshot(&path, &initial, revision, 1)?;
            assert!(read_evidence(&reopened, evidence.id.as_str())?.is_none());
            let committed = WalletLifecycleSqliteStore::new(&reopened, &FixtureProtector)
                .compare_and_swap_wallet_lifecycle(revision, successor.clone(), evidence.clone())
                .map_err(|_| TestError::Provider)?;
            let verified = assert_snapshot(&path, &successor, committed, 3)?;
            assert!(read_evidence(&verified, evidence.id.as_str())?.as_ref() == Some(&evidence));
        }
    }
    Ok(())
}
