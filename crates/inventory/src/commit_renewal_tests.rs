// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto_codec::convert::unix_timestamp_to_proto;
use reallyme_wallet_types::{
    CredentialFormat, CredentialStatus, CredentialStatusReference, EncryptedRecord,
    EncryptedRecordHeader, KeyHandleId, NonEmptyIdentifier, SignedCredentialIssuer,
    StorageEncryptionAlgorithm, Versioned, WalletTypesError,
};

use super::{
    advance_pending_credential_renewal_checkpoint, commit_or_replay_credential_renewal, expired,
    pb, rejected, CredentialRecord, RecordRevision, StorageError, StorageErrorReason,
    StorageResult, UnixTimestamp, VerifiedWalletCredentialRenewal, WalletCredentialRenewalStore,
    WalletCredentialRenewalTransaction, WalletCredentialRenewalWrite, Zeroizing,
};

const ORIGINAL_EXPIRY: i64 = 50;
const SUCCESSOR_EXPIRY: i64 = 80;
const ORIGINAL_REVISION: u64 = 7;
const SUCCESSOR_REVISION: u64 = 8;

#[test]
fn fresh_renewal_admission_and_challenge_binding_close_at_predecessor_expiry(
) -> Result<(), TestError> {
    let target = target()?;
    let mut store = TestStore::new()?;
    let prepared = pb::CredentialRenewalCheckpoint::default().with_stage(target.clone().into());
    let challenged =
        pb::CredentialRenewalCheckpoint::default().with_stage(operation(target.clone()).into());
    store.now = timestamp(ORIGINAL_EXPIRY)?;
    assert_eq!(
        advance_pending_credential_renewal_checkpoint(&mut store, &prepared),
        Err(expired())
    );
    assert!(store.checkpoint.is_none());
    store.now = timestamp(ORIGINAL_EXPIRY - 1)?;
    advance_pending_credential_renewal_checkpoint(&mut store, &prepared)?;
    store.now = timestamp(ORIGINAL_EXPIRY)?;
    assert_eq!(
        advance_pending_credential_renewal_checkpoint(&mut store, &challenged),
        Err(expired())
    );
    assert!(store.checkpoint.as_ref() == Some(&prepared));
    assert!(matches!(
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Err(rejected())),
        Err(error) if error.reason == StorageErrorReason::OperationInProgress
    ));
    Ok(())
}

#[test]
fn adopts_a_before_expiry_issuer_commit_after_expiry_and_replays_the_original_revision(
) -> Result<(), TestError> {
    let target = target()?;
    let mut store = challenged_store(&target)?;
    store.now = timestamp(55)?;
    let candidate = renewal(&target)?;
    let revision = commit_or_replay_credential_renewal(&mut store, &target, |predecessor, now| {
        if predecessor
            .issuer_valid_until()
            .map(UnixTimestamp::as_seconds)
            != Some(ORIGINAL_EXPIRY)
            || now.as_seconds() != 55
        {
            return Err(rejected());
        }
        Ok(candidate)
    })?;
    assert_eq!(revision.value(), SUCCESSOR_REVISION);
    let successor = store.record.take().ok_or(TestError::Fixture)?;
    assert_eq!(successor.id.as_str(), target.credential_id.as_str());
    assert_eq!(
        successor
            .issuer_valid_until()
            .map(UnixTimestamp::as_seconds),
        Some(SUCCESSOR_EXPIRY)
    );
    assert_eq!(store.commits, 1);
    store.now = timestamp(SUCCESSOR_EXPIRY + 1)?;
    let revision =
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Err(rejected()))?;
    assert_eq!(revision.value(), SUCCESSOR_REVISION);
    assert_eq!(store.commits, 1);

    store.authorized = false;
    assert!(matches!(
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Err(rejected())),
        Err(error) if error.reason == StorageErrorReason::AuthorizationDenied
    ));
    Ok(())
}

#[test]
fn wrong_issuer_commit_time_expired_evidence_and_stale_predecessor_fail_closed(
) -> Result<(), TestError> {
    let target = target()?;
    let mut store = challenged_store(&target)?;
    store.now = timestamp(55)?;
    let before = store.checkpoint.clone();
    for time in [ORIGINAL_EXPIRY, ORIGINAL_EXPIRY + 1, 56] {
        let mut candidate = renewal(&target)?;
        candidate.issuer_committed_at = timestamp(time)?;
        assert!(matches!(
            commit_or_replay_credential_renewal(&mut store, &target, |_, _| Ok(candidate)),
            Err(error) if error.reason == StorageErrorReason::WriteRejected
        ));
        assert!(store.checkpoint == before);
    }
    let mut expired_candidate = renewal(&target)?;
    expired_candidate.successor = record(2, 30, 55)?;
    assert!(matches!(
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Ok(expired_candidate)),
        Err(error) if error.reason == StorageErrorReason::WriteRejected
    ));
    let mut stale_evidence = renewal(&target)?;
    stale_evidence.valid_until = store.now;
    assert!(matches!(
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Ok(stale_evidence)),
        Err(error) if error.reason == StorageErrorReason::AuthorizationExpired
    ));
    store.revision = SUCCESSOR_REVISION;
    assert!(matches!(
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Err(rejected())),
        Err(error) if error.reason == StorageErrorReason::RevisionConflict
    ));
    assert!(store.checkpoint == before);
    assert_eq!(store.commits, 0);
    Ok(())
}

#[test]
fn a_returned_receipt_for_a_different_commit_time_rolls_back_the_replacement(
) -> Result<(), TestError> {
    let target = target()?;
    let mut store = challenged_store(&target)?;
    store.now = timestamp(55)?;
    let before = store.checkpoint.clone();
    let candidate = renewal(&target)?;
    store.substitute_ack = true;
    assert!(matches!(
        commit_or_replay_credential_renewal(&mut store, &target, |_, _| Ok(candidate)),
        Err(error) if error.reason == StorageErrorReason::WriteRejected
    ));
    assert!(store.checkpoint == before);
    assert_eq!(store.revision, ORIGINAL_REVISION);
    assert_eq!(store.commits, 0);
    Ok(())
}

fn record(index: u8, received: i64, expiry: i64) -> Result<CredentialRecord, WalletTypesError> {
    let issuer = SignedCredentialIssuer::new("did:example:issuer".to_owned())?;
    CredentialRecord::new(
        NonEmptyIdentifier::try_from("credential-a")?,
        NonEmptyIdentifier::try_from("issuer-a")?,
        Some(issuer.clone()),
        Some(KeyHandleId::try_from("holder-a")?),
        Some(CredentialStatusReference::new(
            issuer,
            [9; 32],
            u64::from(index),
            Some(timestamp(received)?),
        )),
        CredentialFormat::ReallyMeZkV1,
        CredentialStatus::Active,
        timestamp(received)?,
        EncryptedRecord {
            header: EncryptedRecordHeader {
                schema_version: 1,
                key_handle_id: KeyHandleId::try_from("storage-key")?,
                algorithm: StorageEncryptionAlgorithm::Aes256GcmSiv,
                created_at: timestamp(received)?,
            },
            nonce: vec![index; 12],
            aad: vec![9],
            ciphertext: vec![index; 16],
        },
    )
    .with_issuer_valid_until(timestamp(expiry)?)
}

fn target() -> Result<pb::CredentialRenewalTarget, WalletTypesError> {
    Ok(pb::CredentialRenewalTarget::default()
        .with_wallet_instance_id("wallet-a")
        .with_holder_key_handle_id("holder-a")
        .with_credential_id("credential-a")
        .with_expected_revision(pb::RecordRevision {
            value: ORIGINAL_REVISION,
        })
        .with_predecessor_sha256(vec![1; 32])
        .with_predecessor_expires_at(unix_timestamp_to_proto(timestamp(ORIGINAL_EXPIRY)?))
        .with_issuer_audience("https://issuer.example")
        .with_idempotency_key("stable-renewal_1")
        .with_issuer_intent_sha256(vec![2; 32]))
}

fn operation(target: pb::CredentialRenewalTarget) -> pb::CredentialRenewalOperation {
    pb::CredentialRenewalOperation::default()
        .with_target(target)
        .with_operation_reference(vec![3; 32])
}

fn renewal(
    target: &pb::CredentialRenewalTarget,
) -> Result<VerifiedWalletCredentialRenewal, WalletTypesError> {
    Ok(VerifiedWalletCredentialRenewal {
        operation: operation(target.clone()),
        successor: record(2, 54, SUCCESSOR_EXPIRY)?,
        successor_sha256: Zeroizing::new([4; 32]),
        issuer_receipt_sha256: Zeroizing::new([5; 32]),
        issuer_committed_at: timestamp(49)?,
        valid_until: timestamp(75)?,
    })
}

fn challenged_store(target: &pb::CredentialRenewalTarget) -> Result<TestStore, TestError> {
    let mut store = TestStore::new()?;
    let prepared = pb::CredentialRenewalCheckpoint::default().with_stage(target.clone().into());
    advance_pending_credential_renewal_checkpoint(&mut store, &prepared)?;
    let challenged =
        pb::CredentialRenewalCheckpoint::default().with_stage(operation(target.clone()).into());
    advance_pending_credential_renewal_checkpoint(&mut store, &challenged)?;
    Ok(store)
}

fn timestamp(seconds: i64) -> Result<UnixTimestamp, WalletTypesError> {
    UnixTimestamp::from_seconds(seconds)
}

#[derive(Clone)]
struct TestStore {
    wallet: NonEmptyIdentifier,
    now: UnixTimestamp,
    record: Option<CredentialRecord>,
    revision: u64,
    checkpoint: Option<pb::CredentialRenewalCheckpoint>,
    commits: usize,
    authorized: bool,
    substitute_ack: bool,
}

impl TestStore {
    fn new() -> Result<Self, WalletTypesError> {
        Ok(Self {
            wallet: NonEmptyIdentifier::try_from("wallet-a")?,
            now: timestamp(49)?,
            record: Some(record(1, 10, ORIGINAL_EXPIRY)?),
            revision: ORIGINAL_REVISION,
            checkpoint: None,
            commits: 0,
            authorized: true,
            substitute_ack: false,
        })
    }
}

impl WalletCredentialRenewalStore for TestStore {
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }

    fn transact_credential_renewal<T>(
        &mut self,
        _: &pb::CredentialRenewalTarget,
        execute: impl FnOnce(&mut dyn WalletCredentialRenewalTransaction) -> StorageResult<T>,
    ) -> StorageResult<T> {
        if !self.authorized {
            return Err(StorageError::new(StorageErrorReason::AuthorizationDenied));
        }
        let mut staged = self.clone();
        let result = execute(&mut staged)?;
        *self = staged;
        Ok(result)
    }
}

impl WalletCredentialRenewalTransaction for TestStore {
    fn trusted_now(&mut self) -> StorageResult<UnixTimestamp> {
        Ok(self.now)
    }

    fn checkpoint(&mut self) -> StorageResult<Option<pb::CredentialRenewalCheckpoint>> {
        Ok(self.checkpoint.clone())
    }

    fn advance_pending_checkpoint(
        &mut self,
        proposed: &pb::CredentialRenewalCheckpoint,
    ) -> StorageResult<()> {
        self.checkpoint = Some(proposed.clone());
        Ok(())
    }

    fn read_predecessor(&mut self) -> StorageResult<Versioned<CredentialRecord>> {
        let record = self.record.as_ref().ok_or_else(rejected)?;
        Ok(Versioned::new(
            record.clone(),
            RecordRevision::new(self.revision),
        ))
    }

    fn commit_successor(
        &mut self,
        write: &WalletCredentialRenewalWrite<'_>,
    ) -> StorageResult<pb::CredentialRenewalCommit> {
        write.window.validate_at(self.now).map_err(|_| expired())?;
        let expiry = write.successor.issuer_valid_until().ok_or_else(rejected)?;
        self.revision = self.revision.checked_add(1).ok_or_else(rejected)?;
        self.commits = self.commits.checked_add(1).ok_or_else(rejected)?;
        self.record = Some(write.successor.clone());
        let receipt = pb::CredentialRenewalCommit::default()
            .with_operation(write.operation.clone())
            .with_successor_sha256(write.successor_sha256.to_vec())
            .with_issuer_receipt_sha256(write.issuer_receipt_sha256.to_vec())
            .with_committed_revision(pb::RecordRevision {
                value: self.revision,
            })
            .with_issuer_committed_at(unix_timestamp_to_proto(write.issuer_committed_at))
            .with_successor_expires_at(unix_timestamp_to_proto(expiry));
        self.checkpoint =
            Some(pb::CredentialRenewalCheckpoint::default().with_stage(receipt.clone().into()));
        Ok(if self.substitute_ack {
            receipt.with_issuer_committed_at(pb::UnixTimestamp { seconds: 48 })
        } else {
            receipt
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("wallet_types")]
    WalletTypes(#[from] WalletTypesError),
    #[error("storage")]
    Storage(#[from] StorageError),
    #[error("fixture")]
    Fixture,
}
