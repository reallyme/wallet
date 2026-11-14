// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lifecycle checkpoint regression tests against the concrete Wallet Store.

use std::path::Path;

use reallyme_wallet_lifecycle::{WalletLifecycleEvent as Event, WalletLifecycleRecord};
use reallyme_wallet_storage::{StorageErrorReason, WalletLifecycleStore};
use reallyme_wallet_store::WalletLifecycleSqliteStore;
use reallyme_wallet_types::RecordRevision;
use tempfile::TempDir;
use vaultkit_core::sync_dataset::{
    EngineOutboxReceipt, SyncApplyOutcome, SyncCheckpointClientState,
    SyncCheckpointExportTransferSegmentSource, SyncCheckpointInstall,
    SyncCheckpointProjectionSwitcher, SyncCheckpointRecoveryCompleter, SyncCheckpointShadowBuilder,
    SyncDatasetProgress,
};
use vaultkit_core::SyncOutboxAdapter;
use vaultwallet_sqlite_vaultkit::{ErrorReason as AdapterErrorReason, SqliteVaultWalletStore};
use zeroize::Zeroizing;

#[allow(dead_code)] // Other provider suites use the complete checkpoint fixture.
#[path = "support/r02_checkpoint_fixture.rs"]
mod checkpoint_fixture;
#[allow(dead_code)] // Crash-worker errors are used by the transaction suite.
#[path = "support/lifecycle_store_fixture.rs"]
mod lifecycle_fixture;

use checkpoint_fixture::{checkpoint_transfer_segment, Fixture};
use lifecycle_fixture::{open_store, read_evidence, seed, successor, FixtureProtector, TestError};

const START: &str = "provisioning-start";
const FAILURE: &str = "provisioning-failure";
const RETRY: &str = "provisioning-retry";
const COMPLETE: &str = "provisioning-complete";

struct Snapshot {
    install: SyncCheckpointInstall,
    frames: Vec<Zeroizing<Vec<u8>>>,
    progress: SyncDatasetProgress,
}

impl Snapshot {
    async fn export(
        store: &SqliteVaultWalletStore,
        metadata: &Fixture,
        marker: u8,
    ) -> Result<Self, TestError> {
        let preparation = metadata
            .preparation(marker)
            .map_err(|_| TestError::Fixture)?;
        let export = store
            .prepare_logical_checkpoint_export(&preparation, None)
            .map_err(|_| TestError::Provider)?;
        let mut frames = Vec::new();
        for index in 0..export.outer_frame_count() {
            let segment = store
                .load_checkpoint_transfer_segment(&preparation, metadata.partition, index)
                .await
                .map_err(|_| TestError::Provider)?
                .ok_or(TestError::Provider)?;
            frames.push(Zeroizing::new(segment.plaintext().to_vec()));
        }
        Ok(Self {
            install: metadata
                .install(&preparation, export.outer_frame_count())
                .map_err(|_| TestError::Fixture)?,
            frames,
            progress: metadata.progress,
        })
    }

    async fn stage(&self, path: &Path) -> Result<(), TestError> {
        let store = open_store(path)?;
        assert_eq!(
            store
                .begin_checkpoint_shadow_atomically(&self.install, SyncCheckpointClientState::Empty)
                .await
                .map_err(|_| TestError::Provider)?,
            SyncApplyOutcome::Applied
        );
        drop(store);
        let count = u64::try_from(self.frames.len()).map_err(|_| TestError::Fixture)?;
        for (index, bytes) in self.frames.iter().enumerate() {
            let index = u64::try_from(index).map_err(|_| TestError::Fixture)?;
            let segment =
                checkpoint_transfer_segment(&self.install, index, count, bytes.as_slice())
                    .map_err(|_| TestError::Fixture)?;
            let store = open_store(path)?;
            store
                .apply_checkpoint_transfer_segment_atomically(&segment)
                .await
                .map_err(|_| TestError::Provider)?;
        }
        open_store(path)?
            .commit_checkpoint_shadow_atomically(&self.install)
            .await
            .map_err(|_| TestError::Provider)?;
        Ok(())
    }
}

async fn publish_outbox(
    store: &SqliteVaultWalletStore,
    metadata: &Fixture,
) -> Result<(), TestError> {
    while let Some(batch) = store
        .load_oldest_outbox_batch(metadata.identity, metadata.writer_binding)
        .await
        .map_err(|_| TestError::Provider)?
    {
        let position = batch.first_writer_sequence();
        let receipt = EngineOutboxReceipt::new(
            metadata.binding,
            metadata.writer_binding,
            &batch,
            position,
            [0x41; 32],
            [0x42; 32],
        )
        .map_err(|_| TestError::Fixture)?;
        store
            .mark_outbox_range_published_atomically(
                metadata.identity,
                batch.outbox_token(),
                receipt,
            )
            .await
            .map_err(|_| TestError::Provider)?;
    }
    Ok(())
}

fn advance(
    store: &SqliteVaultWalletStore,
    current: &WalletLifecycleRecord,
    revision: RecordRevision,
    event: Event,
    evidence_id: &str,
    seconds: i64,
) -> Result<(WalletLifecycleRecord, RecordRevision), TestError> {
    let (record, evidence) = successor(current.clone(), event, evidence_id, seconds)?;
    let next = WalletLifecycleSqliteStore::new(store, &FixtureProtector)
        .compare_and_swap_wallet_lifecycle(revision, record.clone(), evidence)
        .map_err(|_| TestError::Provider)?;
    Ok((record, next))
}

fn assert_state(
    store: &SqliteVaultWalletStore,
    expected: &WalletLifecycleRecord,
) -> Result<RecordRevision, TestError> {
    let (record, revision) = WalletLifecycleSqliteStore::new(store, &FixtureProtector)
        .get_wallet_lifecycle(expected.wallet_instance_id())
        .map_err(|_| TestError::Provider)?
        .into_parts();
    assert!(record == *expected);
    Ok(revision)
}

fn reject_historical_id(
    store: &SqliteVaultWalletStore,
    expected: &WalletLifecycleRecord,
) -> Result<(), TestError> {
    let revision = assert_state(store, expected)?;
    let (record, duplicate) = successor(expected.clone(), Event::CompleteProvisioning, START, 5)?;
    assert!(matches!(
        WalletLifecycleSqliteStore::new(store, &FixtureProtector)
            .compare_and_swap_wallet_lifecycle(revision, record, duplicate),
        Err(error) if error.reason == StorageErrorReason::RevisionConflict
    ));
    assert!(assert_state(store, expected)? == revision);
    Ok(())
}

fn provisioning_chain(
    store: &SqliteVaultWalletStore,
    initial: &WalletLifecycleRecord,
    revision: RecordRevision,
) -> Result<(WalletLifecycleRecord, RecordRevision), TestError> {
    let (provisioning, first_revision) =
        advance(store, initial, revision, Event::BeginProvisioning, START, 2)?;
    let (failed, failure_revision) = advance(
        store,
        &provisioning,
        first_revision,
        Event::MarkFailed,
        FAILURE,
        3,
    )?;
    advance(
        store,
        &failed,
        failure_revision,
        Event::RetryProvisioning,
        RETRY,
        4,
    )
}

#[tokio::test]
async fn older_checkpoint_cannot_omit_published_lifecycle_history() -> Result<(), TestError> {
    let metadata = Fixture::new().map_err(|_| TestError::Fixture)?;
    let dir = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = dir.path().join("older-checkpoint.sqlite");
    let (initial, revision) = seed(&path)?;
    let store = open_store(&path)?;
    let older = Snapshot::export(&store, &metadata, 0x61).await?;
    let (latest, latest_revision) = provisioning_chain(&store, &initial, revision)?;
    publish_outbox(&store, &metadata).await?;
    let consumed = read_evidence(&store, START)?.ok_or(TestError::Provider)?;
    drop(store);

    older.stage(&path).await?;
    let store = open_store(&path)?;
    assert!(matches!(
        store.complete_checkpoint_recovery_atomically(&older.install, older.progress).await,
        Err(error) if error.reason == AdapterErrorReason::CheckpointRebaseConflict
    ));
    drop(store);
    let store = open_store(&path)?;
    assert!(assert_state(&store, &latest)? == latest_revision);
    assert!(read_evidence(&store, START)?.as_ref() == Some(&consumed));
    reject_historical_id(&store, &latest)
}

#[tokio::test]
async fn same_depth_checkpoint_cannot_substitute_consumed_evidence() -> Result<(), TestError> {
    let metadata = Fixture::new().map_err(|_| TestError::Fixture)?;
    let dir = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = dir.path().join("active.sqlite");
    let fork_path = dir.path().join("other-checkpoint.sqlite");
    let (initial, revision) = seed(&path)?;
    let store = open_store(&path)?;
    let (latest, latest_revision) = provisioning_chain(&store, &initial, revision)?;
    publish_outbox(&store, &metadata).await?;
    let consumed = read_evidence(&store, START)?.ok_or(TestError::Provider)?;

    let (other_initial, other_revision) = seed(&fork_path)?;
    let other_store = open_store(&fork_path)?;
    let (other_start, other_start_revision) = advance(
        &other_store,
        &other_initial,
        other_revision,
        Event::BeginProvisioning,
        "other-start",
        2,
    )?;
    let (failed, failed_revision) = advance(
        &other_store,
        &other_start,
        other_start_revision,
        Event::MarkFailed,
        FAILURE,
        3,
    )?;
    let (other_latest, _) = advance(
        &other_store,
        &failed,
        failed_revision,
        Event::RetryProvisioning,
        RETRY,
        4,
    )?;
    // The visible lifecycle value and history length agree. Only the
    // canonical operation history distinguishes the consumed identifiers.
    assert!(other_latest == latest);
    let other = Snapshot::export(&other_store, &metadata, 0x66).await?;
    other.stage(&path).await?;
    assert!(matches!(
        store.complete_checkpoint_recovery_atomically(&other.install, other.progress).await,
        Err(error) if error.reason == AdapterErrorReason::CheckpointRebaseConflict
    ));
    assert!(assert_state(&store, &latest)? == latest_revision);
    assert!(read_evidence(&store, START)?.as_ref() == Some(&consumed));
    reject_historical_id(&store, &latest)
}

#[tokio::test]
async fn older_checkpoint_recovers_when_rebase_retains_all_unpublished_pairs(
) -> Result<(), TestError> {
    let metadata = Fixture::new().map_err(|_| TestError::Fixture)?;
    let dir = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = dir.path().join("compatible-checkpoint.sqlite");
    let (initial, revision) = seed(&path)?;
    let store = open_store(&path)?;
    let older = Snapshot::export(&store, &metadata, 0x62).await?;
    let (latest, latest_revision) = provisioning_chain(&store, &initial, revision)?;
    let consumed = read_evidence(&store, START)?.ok_or(TestError::Provider)?;
    drop(store);

    older.stage(&path).await?;
    let store = open_store(&path)?;
    assert!(assert_state(&store, &latest)? == latest_revision);
    assert!(read_evidence(&store, START)?.as_ref() == Some(&consumed));
    drop(store);

    assert_eq!(
        open_store(&path)?
            .complete_checkpoint_recovery_atomically(&older.install, older.progress)
            .await
            .map_err(|_| TestError::Provider)?,
        SyncApplyOutcome::Applied
    );
    let receipt = open_store(&path)?
        .switch_checkpoint_projection_atomically(&older.install, older.progress)
        .await
        .map_err(|_| TestError::Provider)?;
    assert_eq!(receipt.outcome(), SyncApplyOutcome::Applied);
    let store = open_store(&path)?;
    assert!(read_evidence(&store, START)?.as_ref() == Some(&consumed));
    reject_historical_id(&store, &latest)?;
    let receipt = store
        .switch_checkpoint_projection_atomically(&older.install, older.progress)
        .await
        .map_err(|_| TestError::Provider)?;
    assert_eq!(receipt.outcome(), SyncApplyOutcome::AlreadyApplied);
    let revision = assert_state(&store, &latest)?;
    let (completed, completed_revision) = advance(
        &store,
        &latest,
        revision,
        Event::CompleteProvisioning,
        COMPLETE,
        5,
    )?;
    assert!(assert_state(&store, &completed)? == completed_revision);
    assert!(read_evidence(&store, COMPLETE)?.as_ref() == completed.last_evidence());
    Ok(())
}

#[tokio::test]
async fn stale_completed_projection_cannot_replace_the_winning_projection() -> Result<(), TestError>
{
    let metadata = Fixture::new().map_err(|_| TestError::Fixture)?;
    let dir = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = dir.path().join("destination.sqlite");
    let source_path = dir.path().join("source.sqlite");
    let (initial, revision) = seed(&source_path)?;
    let source = open_store(&source_path)?;
    let older = Snapshot::export(&source, &metadata, 0x63).await?;
    let (latest, _) = provisioning_chain(&source, &initial, revision)?;
    let consumed = read_evidence(&source, START)?.ok_or(TestError::Provider)?;
    let newer = Snapshot::export(&source, &metadata, 0x64).await?;
    drop(source);
    older.stage(&path).await?;
    newer.stage(&path).await?;

    for snapshot in [&older, &newer] {
        open_store(&path)?
            .complete_checkpoint_recovery_atomically(&snapshot.install, snapshot.progress)
            .await
            .map_err(|_| TestError::Provider)?;
    }
    let receipt = open_store(&path)?
        .switch_checkpoint_projection_atomically(&newer.install, newer.progress)
        .await
        .map_err(|_| TestError::Provider)?;
    assert_eq!(receipt.outcome(), SyncApplyOutcome::Applied);
    let store = open_store(&path)?;
    let revision = assert_state(&store, &latest)?;
    assert!(matches!(
        store.switch_checkpoint_projection_atomically(&older.install, older.progress).await,
        Err(error) if error.reason == AdapterErrorReason::CheckpointRebaseConflict
    ));
    drop(store);
    let store = open_store(&path)?;
    assert!(assert_state(&store, &latest)? == revision);
    assert!(read_evidence(&store, START)?.as_ref() == Some(&consumed));
    // The provider fences all local mutations while any install is completed
    // but inactive. Retained evidence is tested directly above in this case.
    let (record, duplicate) = successor(latest, Event::CompleteProvisioning, START, 5)?;
    assert!(matches!(
        WalletLifecycleSqliteStore::new(&store, &FixtureProtector)
            .compare_and_swap_wallet_lifecycle(revision, record, duplicate),
        Err(error) if error.reason == StorageErrorReason::WriteRejected
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "Negative control for the unmodified provider"]
async fn unmodified_installer_can_discard_published_history_and_reuse_an_id(
) -> Result<(), TestError> {
    let metadata = Fixture::new().map_err(|_| TestError::Fixture)?;
    let dir = TempDir::new().map_err(|_| TestError::Fixture)?;
    let path = dir.path().join("unguarded-checkpoint.sqlite");
    let (initial, revision) = seed(&path)?;
    let store = open_store(&path)?;
    let older = Snapshot::export(&store, &metadata, 0x65).await?;
    let (latest, _) = provisioning_chain(&store, &initial, revision)?;
    publish_outbox(&store, &metadata).await?;
    assert_state(&store, &latest)?;
    assert!(read_evidence(&store, START)?.is_some());
    drop(store);

    older.stage(&path).await?;
    open_store(&path)?
        .complete_checkpoint_recovery_atomically(&older.install, older.progress)
        .await
        .map_err(|_| TestError::Provider)?;
    open_store(&path)?
        .switch_checkpoint_projection_atomically(&older.install, older.progress)
        .await
        .map_err(|_| TestError::Provider)?;
    let store = open_store(&path)?;
    let restored_revision = assert_state(&store, &initial)?;
    assert!(read_evidence(&store, START)?.is_none());
    advance(
        &store,
        &initial,
        restored_revision,
        Event::BeginProvisioning,
        START,
        6,
    )?;
    Ok(())
}
