// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native coordinator for a verified successor and its exact durable replay.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::credential_refresh::validate_credential_refresh_transition;
use reallyme_wallet_storage::{
    StorageError, StorageErrorReason, StorageResult, WalletCredentialRefreshStore,
    WalletCredentialRefreshWrite, WalletImportCommitWindow,
};
use reallyme_wallet_types::{CredentialRecord, RecordRevision, UnixTimestamp};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::credential_successor::{
    conflict, rejected, require_predecessor, require_successor_digests,
};
use pb::credential_refresh_checkpoint::Stage;

/// Native successor verified by the configured Identity and issuer trust policy.
///
/// Establish the predecessor digest against the signed envelope at the exact
/// protected revision in `operation`. Verify the receipt and successor before
/// entering the writer transaction, and seal the successor for the same local ID.
/// No SDK DTO or unverified server response may construct this native input.
pub struct VerifiedWalletCredentialRefresh {
    /// Exact challenged operation authenticated by the issuer receipt.
    pub operation: pb::CredentialRefreshOperation,
    /// Complete authenticated, sealed inventory replacement.
    pub successor: CredentialRecord,
    /// SHA-256 of the verified signed successor envelope.
    pub successor_sha256: Zeroizing<[u8; 32]>,
    /// SHA-256 of the original issuer-authenticated receipt bytes.
    pub issuer_receipt_sha256: Zeroizing<[u8; 32]>,
    /// Exclusive earliest deadline of the current verified admission evidence.
    pub valid_until: UnixTimestamp,
}

// The operation, sealed successor, and digests own their zeroizing data.
impl ZeroizeOnDrop for VerifiedWalletCredentialRefresh {}

/// Commit a verified refresh or return the revision from its authorized replay.
///
/// The trusted callback supplies the sealed successor after the authorized
/// transaction checks terminal replay and reads the exact predecessor. Use
/// this callback only to supply an already verified successor. A committed retry skips the
/// callback and predecessor read and returns the original revision.
pub fn commit_or_replay_credential_refresh(
    store: &mut impl WalletCredentialRefreshStore,
    target: &pb::CredentialRefreshTarget,
    take_verified_successor: impl FnOnce(
        &CredentialRecord,
        UnixTimestamp,
    ) -> StorageResult<VerifiedWalletCredentialRefresh>,
) -> StorageResult<RecordRevision> {
    if store.bound_wallet_instance_id().as_str() != target.wallet_instance_id.as_str() {
        return Err(StorageError::new(StorageErrorReason::AuthorizationDenied));
    }
    let prepared = pb::CredentialRefreshCheckpoint::default().with_stage(target.clone().into());
    validate_credential_refresh_transition(None, &prepared).map_err(|_| rejected())?;
    store.transact_credential_refresh(target, |transaction| {
        let checkpoint = transaction
            .checkpoint()?
            .ok_or_else(|| StorageError::new(StorageErrorReason::RecordNotFound))?;
        validate_credential_refresh_transition(Some(&checkpoint), &checkpoint)
            .map_err(|_| StorageError::new(StorageErrorReason::ReadRejected))?;
        let operation = match checkpoint.stage.as_ref() {
            Some(Stage::Prepared(prepared)) if prepared.as_ref() == target => {
                return Err(StorageError::new(StorageErrorReason::OperationInProgress));
            }
            Some(Stage::Committed(committed)) => {
                let operation = committed.operation.as_option().ok_or_else(rejected)?;
                require_target(operation, target)?;
                return Ok(RecordRevision::new(committed.committed_revision.value));
            }
            Some(Stage::Challenged(operation)) => operation.as_ref(),
            Some(Stage::Prepared(_)) => return Err(conflict()),
            None => return Err(rejected()),
        };
        require_target(operation, target)?;
        let predecessor = require_predecessor(
            transaction.read_predecessor()?,
            RecordRevision::new(target.expected_revision.value),
            target.credential_id.as_str(),
            target.holder_key_handle_id.as_str(),
        )?;
        let observed_at = transaction.trusted_now()?;
        let verified = take_verified_successor(&predecessor, observed_at)?;
        if &verified.operation != operation {
            return Err(conflict());
        }
        let now = transaction.trusted_now()?;
        if now < observed_at {
            return Err(StorageError::new(StorageErrorReason::AuthorizationExpired));
        }
        require_successor_digests(
            &verified.successor_sha256,
            &target.predecessor_sha256,
            &verified.issuer_receipt_sha256,
        )?;
        let successor =
            super::refresh::apply_verified_refresh(&predecessor, verified.successor, now)
                .map_err(|_| rejected())?;
        let successor_expiry = successor.issuer_valid_until().ok_or_else(rejected)?;
        let window = WalletImportCommitWindow::new(now, verified.valid_until.min(successor_expiry))
            .map_err(|_| StorageError::new(StorageErrorReason::AuthorizationExpired))?;
        let committed = transaction.commit_successor(&WalletCredentialRefreshWrite {
            operation,
            successor: &successor,
            successor_sha256: &verified.successor_sha256,
            issuer_receipt_sha256: &verified.issuer_receipt_sha256,
            window,
        })?;
        if committed.successor_sha256.as_slice() != verified.successor_sha256.as_slice()
            || committed.issuer_receipt_sha256.as_slice()
                != verified.issuer_receipt_sha256.as_slice()
        {
            return Err(rejected());
        }
        let revision = RecordRevision::new(committed.committed_revision.value);
        let terminal = pb::CredentialRefreshCheckpoint::default().with_stage(committed.into());
        validate_credential_refresh_transition(Some(&checkpoint), &terminal)
            .map_err(|_| rejected())?;
        Ok(revision)
    })
}

fn require_target(
    operation: &pb::CredentialRefreshOperation,
    target: &pb::CredentialRefreshTarget,
) -> StorageResult<()> {
    if operation.target.as_option() != Some(target) {
        return Err(conflict());
    }
    Ok(())
}
