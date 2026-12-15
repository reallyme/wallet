// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authorize an exact holder renewal and commit or replay its original result.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::unix_timestamp_from_proto;
use reallyme_wallet_proto_codec::credential_renewal::validate_credential_renewal_transition;
use reallyme_wallet_storage::{
    StorageError, StorageErrorReason, StorageResult, WalletCredentialRenewalStore,
    WalletCredentialRenewalTransaction, WalletCredentialRenewalWrite, WalletImportCommitWindow,
};
use reallyme_wallet_types::{CredentialRecord, RecordRevision, UnixTimestamp};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::credential_successor::{
    conflict, rejected, require_predecessor, require_successor_digests,
};
use pb::credential_renewal_checkpoint::Stage;

/// A sealed renewal successor admitted by the configured issuer verifier.
/// The verifier authenticates the exact Renew intent, predecessor envelope,
/// receipt commit time, and successor binding outside the writer transaction.
pub struct VerifiedWalletCredentialRenewal {
    /// Exact challenged operation authenticated by the issuer renewal receipt.
    pub operation: pb::CredentialRenewalOperation,
    /// Complete sealed inventory replacement at the same local ID.
    pub successor: CredentialRecord,
    /// SHA-256 of the verified signed successor envelope.
    pub successor_sha256: Zeroizing<[u8; 32]>,
    /// SHA-256 of the original issuer-authenticated receipt bytes.
    pub issuer_receipt_sha256: Zeroizing<[u8; 32]>,
    /// Commit time authenticated from that receipt, independent of receive time.
    pub issuer_committed_at: UnixTimestamp,
    /// Exclusive deadline of the current verified successor admission evidence.
    pub valid_until: UnixTimestamp,
}

// The operation, sealed successor, and digests own their cleanup.
impl ZeroizeOnDrop for VerifiedWalletCredentialRenewal {}

/// Persist the exact renewal preparation or bind an issuer challenge.
/// Fresh preparation and challenge binding close at the predecessor's signed
/// expiry. Recovery afterward uses the already protected challenged operation.
pub fn advance_pending_credential_renewal_checkpoint(
    store: &mut impl WalletCredentialRenewalStore,
    proposed: &pb::CredentialRenewalCheckpoint,
) -> StorageResult<()> {
    let target = match proposed.stage.as_ref() {
        Some(Stage::Prepared(target)) => target.as_ref(),
        Some(Stage::Challenged(operation)) => operation.target.as_option().ok_or_else(rejected)?,
        _ => return Err(rejected()),
    };
    require_wallet(store, target)?;
    validate_credential_renewal_transition(Some(proposed), proposed).map_err(|_| rejected())?;
    store.transact_credential_renewal(target, |transaction| {
        let previous = transaction.checkpoint()?;
        if let Some(previous) = &previous {
            validate_protected_checkpoint(previous)?;
        }
        validate_credential_renewal_transition(previous.as_ref(), proposed)
            .map_err(|_| conflict())?;
        let (_, predecessor_expiry) = read_renewal_predecessor(transaction, target)?;
        if transaction.trusted_now()? >= predecessor_expiry {
            return Err(expired());
        }
        transaction.advance_pending_checkpoint(proposed)
    })
}

/// Commit an authenticated renewal or return the original authorized revision.
/// An exact terminal retry skips the predecessor read and verified successor
/// callback. A challenged attempt may adopt a still-valid successor after the
/// predecessor expires only when the exact signed receipt predates expiry.
pub fn commit_or_replay_credential_renewal(
    store: &mut impl WalletCredentialRenewalStore,
    target: &pb::CredentialRenewalTarget,
    take_verified_successor: impl FnOnce(
        &CredentialRecord,
        UnixTimestamp,
    ) -> StorageResult<VerifiedWalletCredentialRenewal>,
) -> StorageResult<RecordRevision> {
    require_wallet(store, target)?;
    let prepared = pb::CredentialRenewalCheckpoint::default().with_stage(target.clone().into());
    validate_credential_renewal_transition(None, &prepared).map_err(|_| rejected())?;
    store.transact_credential_renewal(target, |transaction| {
        let checkpoint = transaction
            .checkpoint()?
            .ok_or_else(|| StorageError::new(StorageErrorReason::RecordNotFound))?;
        validate_protected_checkpoint(&checkpoint)?;
        let operation = match checkpoint.stage.as_ref() {
            Some(Stage::Prepared(prepared)) if prepared.as_ref() == target => {
                return Err(StorageError::new(StorageErrorReason::OperationInProgress));
            }
            Some(Stage::Committed(receipt)) => {
                require_target(receipt.operation.as_option().ok_or_else(rejected)?, target)?;
                return Ok(RecordRevision::new(receipt.committed_revision.value));
            }
            Some(Stage::Challenged(operation)) => operation.as_ref(),
            Some(Stage::Prepared(_)) => return Err(conflict()),
            None => return Err(rejected()),
        };
        require_target(operation, target)?;
        let (predecessor, predecessor_expiry) = read_renewal_predecessor(transaction, target)?;
        let observed_at = transaction.trusted_now()?;
        let verified = take_verified_successor(&predecessor, observed_at)?;
        if &verified.operation != operation {
            return Err(conflict());
        }
        let now = transaction.trusted_now()?;
        if now < observed_at {
            return Err(expired());
        }
        commit_verified_renewal(
            transaction,
            &checkpoint,
            operation,
            &predecessor,
            predecessor_expiry,
            verified,
            now,
        )
    })
}

fn commit_verified_renewal(
    transaction: &mut dyn WalletCredentialRenewalTransaction,
    checkpoint: &pb::CredentialRenewalCheckpoint,
    operation: &pb::CredentialRenewalOperation,
    predecessor: &CredentialRecord,
    predecessor_expiry: UnixTimestamp,
    verified: VerifiedWalletCredentialRenewal,
    now: UnixTimestamp,
) -> StorageResult<RecordRevision> {
    let target = operation.target.as_option().ok_or_else(rejected)?;
    require_successor_digests(
        &verified.successor_sha256,
        &target.predecessor_sha256,
        &verified.issuer_receipt_sha256,
    )?;
    let successor_expiry = verified
        .successor
        .issuer_valid_until()
        .ok_or_else(rejected)?;
    if verified.issuer_committed_at.as_seconds() == 0
        || verified.issuer_committed_at >= predecessor_expiry
        || verified.issuer_committed_at > now
        || successor_expiry <= predecessor_expiry
    {
        return Err(rejected());
    }
    let successor = crate::refresh::apply_verified_successor(predecessor, verified.successor, now)
        .map_err(|_| rejected())?;
    let window = WalletImportCommitWindow::new(now, verified.valid_until.min(successor_expiry))
        .map_err(|_| expired())?;
    let committed = transaction.commit_successor(&WalletCredentialRenewalWrite {
        operation,
        successor: &successor,
        successor_sha256: &verified.successor_sha256,
        issuer_receipt_sha256: &verified.issuer_receipt_sha256,
        issuer_committed_at: verified.issuer_committed_at,
        window,
    })?;
    if committed.successor_sha256.as_slice() != verified.successor_sha256.as_slice()
        || committed.issuer_receipt_sha256.as_slice() != verified.issuer_receipt_sha256.as_slice()
        || committed.issuer_committed_at.seconds != verified.issuer_committed_at.as_seconds()
        || committed.successor_expires_at.seconds != successor_expiry.as_seconds()
    {
        return Err(rejected());
    }
    let revision = RecordRevision::new(committed.committed_revision.value);
    let terminal = pb::CredentialRenewalCheckpoint::default().with_stage(committed.into());
    validate_credential_renewal_transition(Some(checkpoint), &terminal).map_err(|_| rejected())?;
    Ok(revision)
}

fn read_renewal_predecessor(
    transaction: &mut dyn WalletCredentialRenewalTransaction,
    target: &pb::CredentialRenewalTarget,
) -> StorageResult<(CredentialRecord, UnixTimestamp)> {
    let predecessor = require_predecessor(
        transaction.read_predecessor()?,
        RecordRevision::new(target.expected_revision.value),
        target.credential_id.as_str(),
        target.holder_key_handle_id.as_str(),
    )?;
    let expected_expiry = unix_timestamp_from_proto(
        target
            .predecessor_expires_at
            .as_option()
            .ok_or_else(rejected)?,
    )
    .map_err(|_| rejected())?;
    if predecessor.issuer_valid_until() != Some(expected_expiry) {
        return Err(conflict());
    }
    Ok((predecessor, expected_expiry))
}

fn validate_protected_checkpoint(
    checkpoint: &pb::CredentialRenewalCheckpoint,
) -> StorageResult<()> {
    validate_credential_renewal_transition(Some(checkpoint), checkpoint)
        .map_err(|_| StorageError::new(StorageErrorReason::ReadRejected))
}

fn require_wallet(
    store: &impl WalletCredentialRenewalStore,
    target: &pb::CredentialRenewalTarget,
) -> StorageResult<()> {
    if store.bound_wallet_instance_id().as_str() != target.wallet_instance_id.as_str() {
        return Err(StorageError::new(StorageErrorReason::AuthorizationDenied));
    }
    Ok(())
}

fn require_target(
    operation: &pb::CredentialRenewalOperation,
    target: &pb::CredentialRenewalTarget,
) -> StorageResult<()> {
    if operation.target.as_option() != Some(target) {
        return Err(conflict());
    }
    Ok(())
}

const fn expired() -> StorageError {
    StorageError::new(StorageErrorReason::AuthorizationExpired)
}

#[cfg(test)]
#[path = "commit_renewal_tests.rs"]
mod tests;
