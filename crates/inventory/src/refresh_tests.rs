// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    self as pb, credential_refresh_checkpoint::Stage,
};
use reallyme_wallet_proto_codec::credential_refresh::validate_credential_refresh_transition;
use reallyme_wallet_storage::{
    StorageError, StorageErrorReason, StorageResult, WalletCredentialRefreshStore,
    WalletCredentialRefreshTransaction, WalletCredentialRefreshWrite,
};
use reallyme_wallet_types::{
    CredentialFormat, CredentialRecord, CredentialStatus, CredentialStatusReference,
    EncryptedRecord, EncryptedRecordHeader, KeyHandleId, NonEmptyIdentifier, RecordRevision,
    SignedCredentialIssuer, StorageEncryptionAlgorithm, UnixTimestamp, Versioned, WalletTypesError,
};
use zeroize::Zeroizing;

use super::apply_verified_refresh;
use crate::{
    commit_or_replay_credential_refresh, InventoryErrorReason, VerifiedWalletCredentialRefresh,
};

const PREDECESSOR_REVISION: u64 = 8;
const SUCCESSOR_REVISION: u64 = 12;
const NOW: i64 = 40;

fn id(value: &str) -> Result<NonEmptyIdentifier, WalletTypesError> {
    NonEmptyIdentifier::try_from(value)
}

fn timestamp(seconds: i64) -> Result<UnixTimestamp, WalletTypesError> {
    UnixTimestamp::from_seconds(seconds)
}

fn record(
    credential: &str,
    holder: &str,
    list_index: u64,
    status: CredentialStatus,
    source: i64,
    expiry: i64,
) -> Result<CredentialRecord, WalletTypesError> {
    let issuer = SignedCredentialIssuer::new("did:example:issuer".to_owned())?;
    let payload = EncryptedRecord {
        header: EncryptedRecordHeader {
            schema_version: 1,
            key_handle_id: KeyHandleId::new("storage-key".to_owned())?,
            algorithm: StorageEncryptionAlgorithm::Aes256GcmSiv,
            created_at: timestamp(source)?,
        },
        nonce: vec![0x35; 12],
        aad: vec![0x41],
        ciphertext: vec![0x4c; 16],
    };
    CredentialRecord::new(
        id(credential)?,
        id("issuer-a")?,
        Some(issuer.clone()),
        Some(KeyHandleId::new(holder.to_owned())?),
        Some(CredentialStatusReference::new(
            issuer,
            [9; 32],
            list_index,
            Some(timestamp(source)?),
        )),
        CredentialFormat::ReallyMeZkV1,
        status,
        timestamp(source)?,
        payload,
    )
    .with_issuer_valid_until(timestamp(expiry)?)
}

fn predecessor() -> Result<CredentialRecord, WalletTypesError> {
    record(
        "credential-a",
        "holder-a",
        1,
        CredentialStatus::Active,
        10,
        50,
    )
}

fn successor() -> Result<CredentialRecord, WalletTypesError> {
    record(
        "credential-a",
        "holder-a",
        2,
        CredentialStatus::Active,
        30,
        50,
    )
}

fn target() -> pb::CredentialRefreshTarget {
    pb::CredentialRefreshTarget::default()
        .with_wallet_instance_id("wallet-a")
        .with_holder_key_handle_id("holder-a")
        .with_credential_id("credential-a")
        .with_expected_revision(pb::RecordRevision {
            value: PREDECESSOR_REVISION,
        })
        .with_predecessor_sha256(vec![1; 32])
        .with_issuer_audience("https://issuer.example")
        .with_idempotency_key("stable-refresh_1")
        .with_issuer_intent_sha256(vec![2; 32])
}

fn operation() -> pb::CredentialRefreshOperation {
    pb::CredentialRefreshOperation::default()
        .with_target(target())
        .with_operation_reference(vec![3; 32])
}

fn verified() -> Result<VerifiedWalletCredentialRefresh, WalletTypesError> {
    Ok(VerifiedWalletCredentialRefresh {
        operation: operation(),
        successor: successor()?,
        successor_sha256: Zeroizing::new([4; 32]),
        issuer_receipt_sha256: Zeroizing::new([5; 32]),
        valid_until: timestamp(60)?,
    })
}

#[test]
fn successor_updates_status_coordinate_and_preserves_expiry_and_local_identity(
) -> Result<(), WalletTypesError> {
    let mut original = predecessor()?;
    original.archive();
    let candidate = successor()?;
    let successor_status = candidate.status_reference().cloned();
    let successor_received_at = candidate.received_at;
    let predecessor_expiry = original.issuer_valid_until();
    let result = apply_verified_refresh(&original, candidate, timestamp(NOW)?);
    assert!(matches!(result, Ok(record)
        if record.id == original.id
            && record.is_archived()
            && record.status_reference() == successor_status.as_ref()
            && record.issuer_valid_until() == predecessor_expiry
            && record.received_at == successor_received_at));
    assert!(original
        .status_reference()
        .is_some_and(|reference| reference.status_index == 1));
    Ok(())
}

#[test]
fn refresh_requires_a_new_protected_payload_at_the_stable_local_id() -> Result<(), WalletTypesError>
{
    let predecessor = predecessor()?;
    let mut successor = successor()?;
    successor.encrypted_payload = predecessor.encrypted_payload.clone();
    assert!(matches!(
        apply_verified_refresh(&predecessor, successor, timestamp(NOW)?),
        Err(error) if error.reason == InventoryErrorReason::InvalidRefreshEvidence
    ));
    Ok(())
}

#[test]
fn successor_cannot_reuse_the_predecessor_status_or_change_the_selected_local_scope(
) -> Result<(), WalletTypesError> {
    let original = predecessor()?;
    let now = timestamp(NOW)?;
    for candidate in [
        record(
            "credential-a",
            "holder-a",
            1,
            CredentialStatus::Active,
            30,
            50,
        )?,
        record(
            "credential-a",
            "other-holder",
            2,
            CredentialStatus::Active,
            30,
            50,
        )?,
        record(
            "credential-a",
            "holder-a",
            2,
            CredentialStatus::Active,
            30,
            NOW,
        )?,
        record(
            "credential-a",
            "holder-a",
            2,
            CredentialStatus::Active,
            NOW + 1,
            50,
        )?,
    ] {
        assert!(matches!(apply_verified_refresh(&original, candidate, now),
            Err(error) if error.reason == InventoryErrorReason::InvalidRefreshEvidence));
    }
    let different_id = record(
        "other-record",
        "holder-a",
        2,
        CredentialStatus::Active,
        30,
        50,
    )?;
    assert!(
        matches!(apply_verified_refresh(&original, different_id, now),
        Err(error) if error.reason == InventoryErrorReason::CredentialMismatch)
    );
    let revoked = record(
        "credential-a",
        "holder-a",
        1,
        CredentialStatus::Revoked,
        10,
        50,
    )?;
    assert!(
        matches!(apply_verified_refresh(&revoked, successor()?, now),
        Err(error) if error.reason == InventoryErrorReason::CredentialRevoked)
    );
    Ok(())
}

#[test]
fn refresh_never_changes_the_original_signed_expiry() -> Result<(), WalletTypesError> {
    let original = predecessor()?;
    for expiry in [45, 80] {
        let candidate = successor()?.with_issuer_valid_until(timestamp(expiry)?)?;
        assert!(matches!(
            apply_verified_refresh(&original, candidate, timestamp(NOW)?),
            Err(error) if error.reason == InventoryErrorReason::InvalidRefreshEvidence
        ));
    }
    assert!(matches!(
        apply_verified_refresh(&original, successor()?, timestamp(50)?),
        Err(error) if error.reason == InventoryErrorReason::InvalidRefreshEvidence
    ));
    Ok(())
}

#[test]
fn committed_replay_releases_original_revision_without_predecessor_or_successor_access(
) -> Result<(), WalletTypesError> {
    let mut store = TestStore::new()?;
    let target = target();
    let candidate = verified()?;
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Ok(candidate))
            .map(RecordRevision::value),
        Ok(SUCCESSOR_REVISION)
    );
    assert_eq!(store.predecessor_reads, 1);
    assert_eq!(store.writes, 1);
    assert!(store
        .current
        .as_ref()
        .and_then(CredentialRecord::status_reference)
        .is_some_and(|reference| reference.status_index == 2));

    store.current = None;
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Err(rejected()))
            .map(RecordRevision::value),
        Ok(SUCCESSOR_REVISION)
    );
    assert_eq!(store.predecessor_reads, 1);
    assert_eq!(store.writes, 1);
    store.authorized = false;
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Err(rejected()))
            .map(RecordRevision::value),
        Err(denied())
    );
    assert_eq!(store.predecessor_reads, 1);
    Ok(())
}

#[test]
fn stale_revision_and_substituted_issuer_operation_cannot_commit() -> Result<(), WalletTypesError> {
    let mut store = TestStore::new()?;
    let target = target();
    store.revision = RecordRevision::new(PREDECESSOR_REVISION + 1);
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Err(rejected()))
            .map(RecordRevision::value),
        Err(StorageError::new(StorageErrorReason::RevisionConflict))
    );
    store.revision = RecordRevision::new(PREDECESSOR_REVISION);
    let mut candidate = verified()?;
    candidate.operation = candidate.operation.with_operation_reference(vec![0x51; 32]);
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Ok(candidate))
            .map(RecordRevision::value),
        Err(StorageError::new(StorageErrorReason::IdempotencyConflict))
    );
    assert_eq!(store.writes, 0);
    Ok(())
}

#[test]
fn expired_admission_and_failed_commit_fence_roll_back_without_terminal_result(
) -> Result<(), WalletTypesError> {
    let mut store = TestStore::new()?;
    let target = target();
    let mut candidate = verified()?;
    candidate.valid_until = timestamp(NOW)?;
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Ok(candidate))
            .map(RecordRevision::value),
        Err(StorageError::new(StorageErrorReason::AuthorizationExpired))
    );
    assert_eq!(store.writes, 0);
    store.deny_at_commit = true;
    let candidate = verified()?;
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target, |_, _| Ok(candidate))
            .map(RecordRevision::value),
        Err(denied())
    );
    assert_eq!(store.revision.value(), PREDECESSOR_REVISION);
    assert_eq!(store.writes, 0);
    assert!(matches!(
        store.checkpoint.stage.as_ref(),
        Some(Stage::Challenged(_))
    ));
    Ok(())
}

#[test]
fn a_receipt_for_different_verified_bytes_rolls_back_the_staged_replacement(
) -> Result<(), WalletTypesError> {
    let mut store = TestStore::new()?;
    store.wrong_receipt = true;
    let candidate = verified()?;
    assert_eq!(
        commit_or_replay_credential_refresh(&mut store, &target(), |_, _| Ok(candidate))
            .map(RecordRevision::value),
        Err(rejected())
    );
    assert_eq!(store.revision.value(), PREDECESSOR_REVISION);
    assert_eq!(store.writes, 0);
    assert!(matches!(
        store.checkpoint.stage.as_ref(),
        Some(Stage::Challenged(_))
    ));
    Ok(())
}

struct TestStore {
    wallet: NonEmptyIdentifier,
    checkpoint: pb::CredentialRefreshCheckpoint,
    current: Option<CredentialRecord>,
    revision: RecordRevision,
    predecessor_reads: usize,
    writes: usize,
    authorized: bool,
    deny_at_commit: bool,
    wrong_receipt: bool,
}

impl TestStore {
    fn new() -> Result<Self, WalletTypesError> {
        Ok(Self {
            wallet: id("wallet-a")?,
            checkpoint: pb::CredentialRefreshCheckpoint::default()
                .with_stage(Stage::Challenged(Box::new(operation()))),
            current: Some(predecessor()?),
            revision: RecordRevision::new(PREDECESSOR_REVISION),
            predecessor_reads: 0,
            writes: 0,
            authorized: true,
            deny_at_commit: false,
            wrong_receipt: false,
        })
    }
}

impl WalletCredentialRefreshStore for TestStore {
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }

    fn transact_credential_refresh<T>(
        &mut self,
        _target: &pb::CredentialRefreshTarget,
        execute: impl FnOnce(&mut dyn WalletCredentialRefreshTransaction) -> StorageResult<T>,
    ) -> StorageResult<T> {
        if !self.authorized {
            return Err(denied());
        }
        let checkpoint = self.checkpoint.clone();
        let current = self.current.clone();
        let revision = self.revision;
        let writes = self.writes;
        let result = execute(self);
        if result.is_err() || self.deny_at_commit {
            self.checkpoint = checkpoint;
            self.current = current;
            self.revision = revision;
            self.writes = writes;
        }
        result.and_then(|value| {
            if self.deny_at_commit {
                Err(denied())
            } else {
                Ok(value)
            }
        })
    }
}

impl WalletCredentialRefreshTransaction for TestStore {
    fn trusted_now(&mut self) -> StorageResult<UnixTimestamp> {
        timestamp(NOW).map_err(|_| rejected())
    }

    fn checkpoint(&mut self) -> StorageResult<Option<pb::CredentialRefreshCheckpoint>> {
        Ok(Some(self.checkpoint.clone()))
    }

    fn advance_pending_checkpoint(
        &mut self,
        _proposed: &pb::CredentialRefreshCheckpoint,
    ) -> StorageResult<()> {
        Err(rejected())
    }

    fn read_predecessor(&mut self) -> StorageResult<Versioned<CredentialRecord>> {
        self.predecessor_reads += 1;
        self.current
            .clone()
            .map(|record| Versioned::new(record, self.revision))
            .ok_or_else(rejected)
    }

    fn commit_successor(
        &mut self,
        write: &WalletCredentialRefreshWrite<'_>,
    ) -> StorageResult<pb::CredentialRefreshCommit> {
        let expected = write
            .operation
            .target
            .as_option()
            .ok_or_else(rejected)?
            .expected_revision
            .value;
        if self.revision.value() != expected {
            return Err(StorageError::new(StorageErrorReason::RevisionConflict));
        }
        write
            .window
            .validate_at(self.trusted_now()?)
            .map_err(|_| rejected())?;
        let receipt = pb::CredentialRefreshCommit::default()
            .with_operation(write.operation.clone())
            .with_successor_sha256(write.successor_sha256.to_vec())
            .with_issuer_receipt_sha256(write.issuer_receipt_sha256.to_vec())
            .with_committed_revision(pb::RecordRevision {
                value: SUCCESSOR_REVISION,
            });
        let terminal = pb::CredentialRefreshCheckpoint::default()
            .with_stage(Stage::Committed(Box::new(receipt.clone())));
        validate_credential_refresh_transition(Some(&self.checkpoint), &terminal)
            .map_err(|_| rejected())?;
        self.checkpoint = terminal;
        self.current = Some(write.successor.clone());
        self.revision = RecordRevision::new(SUCCESSOR_REVISION);
        self.writes += 1;
        if self.wrong_receipt {
            return Ok(receipt.with_issuer_receipt_sha256(vec![0x55; 32]));
        }
        Ok(receipt)
    }
}

const fn rejected() -> StorageError {
    StorageError::new(StorageErrorReason::WriteRejected)
}

const fn denied() -> StorageError {
    StorageError::new(StorageErrorReason::AuthorizationDenied)
}
