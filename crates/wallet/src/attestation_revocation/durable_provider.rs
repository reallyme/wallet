// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compose the provider authority with durable assignment and outbox storage.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_attestation_revocation::{
    validate_commit_wallet_attestation_revocation_request,
    validate_get_wallet_attestation_revocation_request,
    validate_wallet_attestation_assignment_record, validate_wallet_attestation_revocation_receipt,
    validate_wallet_attestation_revocation_record,
};
use reallyme_wallet_storage::{
    OperationIdempotencyKey, StorageError, StorageErrorReason, WalletAttestationRevocationStore,
    WalletAttestationRevocationTransaction,
};
use reallyme_wallet_types::UnixTimestamp;

use super::{
    BoundWalletAttestationRevocation, WalletAttestationRevocationError,
    WalletAttestationRevocationProvider, WalletAttestationRevocationReceiptVerifier,
    WalletAttestationRevocationResult,
};
use pb::WalletAttestationRevocationFailureReason as Reason;

/// Authority required for the precise provider operation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WalletAttestationRevocationAction {
    /// Authorize changing the assignment and adding a publication obligation.
    Revoke,
    /// Authorize reading a previously committed attempt.
    Recover,
}

/// Live authority for one authenticated actor, action, and exact assignment.
pub trait WalletAttestationRevocationPermit {
    /// The principal scope derived from the provider's authenticated context.
    fn actor_scope_sha256(&self) -> &[u8; 32];

    /// Check that the exact grant is still current and read trusted time.
    /// The permit must fence revocation or reassignment of this grant through
    /// the protected read or the transaction's durable commit.
    fn authorized_now(&self) -> WalletAttestationRevocationResult<UnixTimestamp>;
}

/// Authenticate the actor independently of the WIA and its status reference.
pub trait WalletAttestationRevocationAuthority: Send + Sync {
    /// Evaluate the operation under the issuing provider's trusted policy.
    /// Bind the permit to this provider, Wallet Unit, exact assignment, attempt
    /// and action. The caller's claimed actor scope and proof bytes are input.
    fn authorize(
        &self,
        action: WalletAttestationRevocationAction,
        intent: &pb::WalletAttestationRevocationIntent,
        actor_authorization: &[u8],
    ) -> WalletAttestationRevocationResult<Box<dyn WalletAttestationRevocationPermit + '_>>;
}

/// Wallet-owned revocation adapter for a configured provider and protected store.
/// The host supplies the trusted authority, transactional storage, and signer
/// verification. A separate publisher consumes committed outbox entries.
pub struct NativeWalletAttestationRevocationProvider<'a> {
    provider_trust_source_id: [u8; 32],
    authority: &'a dyn WalletAttestationRevocationAuthority,
    store: &'a dyn WalletAttestationRevocationStore,
    receipts: &'a dyn WalletAttestationRevocationReceiptVerifier,
}

impl<'a> NativeWalletAttestationRevocationProvider<'a> {
    /// Construct an adapter for the Wallet Provider selected by the host.
    pub fn new(
        provider_trust_source_id: [u8; 32],
        authority: &'a dyn WalletAttestationRevocationAuthority,
        store: &'a dyn WalletAttestationRevocationStore,
        receipts: &'a dyn WalletAttestationRevocationReceiptVerifier,
    ) -> WalletAttestationRevocationResult<Self> {
        if provider_trust_source_id == [0; 32] {
            return Err(failure(Reason::InvalidRequest));
        }
        Ok(Self {
            provider_trust_source_id,
            authority,
            store,
            receipts,
        })
    }

    /// Close an already committed outbox entry after authenticating its receipt.
    /// Verification may read the signed status list. The writer transaction is
    /// opened afterwards and must see the same committed attempt and timestamp.
    pub fn record_publication_receipt(
        &self,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> WalletAttestationRevocationResult<()> {
        let publication = receipt
            .publication
            .as_option()
            .ok_or(failure(Reason::PublicationUnverified))?;
        let intent = publication
            .intent
            .as_option()
            .ok_or(failure(Reason::PublicationUnverified))?;
        validate_wallet_attestation_revocation_receipt(receipt, intent)
            .map_err(|_| failure(Reason::PublicationUnverified))?;
        let (_, key) = self.coordinates(intent)?;
        let original = self.read_committed(intent, &key)?;
        if already_recorded(&original, receipt)? {
            return Ok(());
        }
        if publication.published_at_unix < original.committed_at_unix {
            return Err(failure(Reason::PublicationUnverified));
        }
        self.receipts
            .verify_wallet_attestation_revocation_receipt(intent, receipt)?;

        let mut tx = self
            .store
            .begin_attestation_revocation(&self.provider_trust_source_id)
            .map_err(storage_failure)?;
        let current = tx
            .read_attempt(&key)
            .map_err(storage_failure)?
            .ok_or(failure(Reason::AttemptNotFound))?;
        validate_committed(&current, intent)?;
        if current.committed_at_unix != original.committed_at_unix {
            return Err(failure(Reason::Unavailable));
        }
        if already_recorded(&current, receipt)? {
            return Ok(());
        }
        tx.stage_publication_receipt(&current, receipt)
            .map_err(storage_failure)?;
        // Publication is an obligation of the already-authorized transaction.
        // Its verified provider acknowledgement supplies completion authority.
        commit_checked(tx, &mut || Ok(()))
    }

    fn commit_verified_request(
        &self,
        request: &pb::CommitWalletAttestationRevocationRequest,
        evaluated_at_unix: i64,
    ) -> WalletAttestationRevocationResult<pb::WalletAttestationRevocationResponse> {
        validate_commit_wallet_attestation_revocation_request(request)
            .map_err(|_| failure(Reason::InvalidRequest))?;
        let intent = request
            .intent
            .as_option()
            .ok_or(failure(Reason::InvalidRequest))?;
        let (target, key) = self.coordinates(intent)?;
        let permit = self.authorize(
            WalletAttestationRevocationAction::Revoke,
            intent,
            &request.actor_authorization,
        )?;
        permit.authorized_now()?;

        let mut tx = self
            .store
            .begin_attestation_revocation(&self.provider_trust_source_id)
            .map_err(storage_failure)?;
        if let Some(record) = tx.read_attempt(&key).map_err(storage_failure)? {
            validate_committed(&record, intent)?;
            permit.authorized_now()?;
            return Ok(response(record, intent));
        }

        let assignment = tx
            .read_assignment(target)
            .map_err(storage_failure)?
            .ok_or(failure(Reason::AssignmentMismatch))?;
        let revoked = revoke_assignment(&assignment, target)?;
        let attempt = pb::WalletAttestationRevocationRecord::default()
            .with_intent(intent.clone())
            .with_committed_at_unix(evaluated_at_unix);
        validate_wallet_attestation_revocation_record(&attempt)
            .map_err(|_| failure(Reason::InvalidRequest))?;

        tx.stage_revocation(&assignment, &revoked, &attempt)
            .map_err(storage_failure)?;
        commit_checked(tx, &mut || {
            // The opaque WIA reference authenticates one trusted evaluation
            // second. If it ages before commit, obtain a new reference.
            if permit.authorized_now()?.as_seconds() != evaluated_at_unix {
                return Err(failure(Reason::Denied));
            }
            Ok(())
        })?;
        Ok(response(attempt, intent))
    }

    fn coordinates<'intent>(
        &self,
        intent: &'intent pb::WalletAttestationRevocationIntent,
    ) -> WalletAttestationRevocationResult<(
        &'intent pb::WalletAttestationRevocationTarget,
        OperationIdempotencyKey,
    )> {
        let target = intent
            .target
            .as_option()
            .ok_or(failure(Reason::InvalidRequest))?;
        if target.provider_trust_source_id.as_slice() != self.provider_trust_source_id {
            return Err(failure(Reason::AssignmentMismatch));
        }
        let key = OperationIdempotencyKey::from_slice(&intent.idempotency_key)
            .map_err(|_| failure(Reason::InvalidRequest))?;
        Ok((target, key))
    }

    fn authorize(
        &self,
        action: WalletAttestationRevocationAction,
        intent: &pb::WalletAttestationRevocationIntent,
        proof: &[u8],
    ) -> WalletAttestationRevocationResult<Box<dyn WalletAttestationRevocationPermit + '_>> {
        let permit = self.authority.authorize(action, intent, proof)?;
        if intent.actor_scope_sha256.as_slice() != permit.actor_scope_sha256() {
            return Err(failure(Reason::Denied));
        }
        Ok(permit)
    }

    fn read_committed(
        &self,
        intent: &pb::WalletAttestationRevocationIntent,
        key: &OperationIdempotencyKey,
    ) -> WalletAttestationRevocationResult<pb::WalletAttestationRevocationRecord> {
        let record = self
            .store
            .read_attestation_revocation(&self.provider_trust_source_id, key)
            .map_err(storage_failure)?
            .ok_or(failure(Reason::AttemptNotFound))?;
        validate_committed(&record, intent)?;
        Ok(record)
    }
}

impl WalletAttestationRevocationProvider for NativeWalletAttestationRevocationProvider<'_> {
    fn commit_wallet_attestation_revocation(
        &self,
        bound: &BoundWalletAttestationRevocation<'_>,
    ) -> WalletAttestationRevocationResult<pb::WalletAttestationRevocationResponse> {
        self.commit_verified_request(bound.request(), bound.reference().evaluated_at_unix())
    }

    fn get_wallet_attestation_revocation(
        &self,
        request: &pb::GetWalletAttestationRevocationRequest,
    ) -> WalletAttestationRevocationResult<pb::WalletAttestationRevocationResponse> {
        validate_get_wallet_attestation_revocation_request(request)
            .map_err(|_| failure(Reason::InvalidRequest))?;
        let intent = request
            .intent
            .as_option()
            .ok_or(failure(Reason::InvalidRequest))?;
        let (_, key) = self.coordinates(intent)?;
        let permit = self.authorize(
            WalletAttestationRevocationAction::Recover,
            intent,
            &request.actor_authorization,
        )?;
        permit.authorized_now()?;
        let record = self.read_committed(intent, &key)?;
        permit.authorized_now()?;
        Ok(response(record, intent))
    }
}

fn revoke_assignment(
    assignment: &pb::WalletAttestationAssignmentRecord,
    expected: &pb::WalletAttestationRevocationTarget,
) -> WalletAttestationRevocationResult<pb::WalletAttestationAssignmentRecord> {
    validate_wallet_attestation_assignment_record(assignment)
        .map_err(|_| failure(Reason::Unavailable))?;
    if assignment.target.as_option() != Some(expected) {
        return Err(failure(Reason::AssignmentMismatch));
    }
    if assignment.state.as_known() == Some(pb::WalletAttestationAssignmentState::Revoked) {
        return Err(failure(Reason::AlreadyRevoked));
    }
    let revision = expected
        .assignment_revision
        .checked_add(1)
        .ok_or(failure(Reason::Unavailable))?;
    Ok(pb::WalletAttestationAssignmentRecord::default()
        .with_target(expected.clone().with_assignment_revision(revision))
        .with_state(pb::WalletAttestationAssignmentState::Revoked))
}

fn validate_committed(
    record: &pb::WalletAttestationRevocationRecord,
    expected: &pb::WalletAttestationRevocationIntent,
) -> WalletAttestationRevocationResult<()> {
    validate_wallet_attestation_revocation_record(record)
        .map_err(|_| failure(Reason::Unavailable))?;
    if record.intent.as_option() != Some(expected) {
        return Err(failure(Reason::IdempotencyConflict));
    }
    Ok(())
}

fn already_recorded(
    attempt: &pb::WalletAttestationRevocationRecord,
    receipt: &pb::WalletAttestationRevocationReceipt,
) -> WalletAttestationRevocationResult<bool> {
    match attempt.receipt.as_option() {
        Some(original) if original == receipt => Ok(true),
        Some(_) => Err(failure(Reason::IdempotencyConflict)),
        None => Ok(false),
    }
}

fn response(
    mut record: pb::WalletAttestationRevocationRecord,
    intent: &pb::WalletAttestationRevocationIntent,
) -> pb::WalletAttestationRevocationResponse {
    use pb::wallet_attestation_revocation_response::Outcome;

    let outcome = match record.receipt.take() {
        Some(receipt) => Outcome::from(receipt),
        None => Outcome::from(
            pb::PendingWalletAttestationRevocation::default().with_intent(intent.clone()),
        ),
    };
    pb::WalletAttestationRevocationResponse::default().with_outcome(outcome)
}

fn commit_checked(
    tx: Box<dyn WalletAttestationRevocationTransaction + '_>,
    check_authority: &mut dyn FnMut() -> WalletAttestationRevocationResult<()>,
) -> WalletAttestationRevocationResult<()> {
    let mut checked = false;
    let mut denied = None;
    let result = tx.commit(&mut || {
        if let Err(error) = check_authority() {
            denied = Some(error);
            return Err(StorageError::new(StorageErrorReason::WriteRejected));
        }
        checked = true;
        Ok(())
    });
    if let Some(error) = denied {
        return Err(error);
    }
    result.map_err(storage_failure)?;
    if !checked {
        return Err(failure(Reason::Unavailable));
    }
    Ok(())
}

fn storage_failure(error: StorageError) -> WalletAttestationRevocationError {
    let reason = match error.reason {
        StorageErrorReason::IdempotencyConflict => Reason::IdempotencyConflict,
        StorageErrorReason::RevisionConflict => Reason::AssignmentMismatch,
        _ => Reason::Unavailable,
    };
    failure(reason)
}

const fn failure(reason: Reason) -> WalletAttestationRevocationError {
    WalletAttestationRevocationError { reason }
}

#[cfg(test)]
#[path = "durable_provider_tests.rs"]
mod tests;
