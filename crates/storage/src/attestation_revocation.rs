// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected assignment and outbox transactions for provider-side WIA revocation.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

use crate::{OperationIdempotencyKey, StorageResult};

/// Durable storage rooted in one configured Wallet Provider at a time.
pub trait WalletAttestationRevocationStore: Send + Sync {
    /// Read a committed attempt from the authenticated provider namespace.
    /// This operation must have no mutation or publication side effects.
    fn read_attestation_revocation(
        &self,
        provider_trust_source_id: &[u8; 32],
        key: &OperationIdempotencyKey,
    ) -> StorageResult<Option<pb::WalletAttestationRevocationRecord>>;

    /// Open a serializable writer transaction in the same protected namespace.
    /// Protect assignment, attempt, and publication state against rollback.
    fn begin_attestation_revocation(
        &self,
        provider_trust_source_id: &[u8; 32],
    ) -> StorageResult<Box<dyn WalletAttestationRevocationTransaction + '_>>;
}

/// One provider-scoped transaction. Dropping it discards every staged write.
pub trait WalletAttestationRevocationTransaction {
    /// Read the original attempt and its committed publication receipt, if any.
    fn read_attempt(
        &mut self,
        key: &OperationIdempotencyKey,
    ) -> StorageResult<Option<pb::WalletAttestationRevocationRecord>>;

    /// Read the current assignment for this provider's exact list URI and index.
    /// The returned record contains the complete Wallet Unit and WIA binding.
    fn read_assignment(
        &mut self,
        target: &pb::WalletAttestationRevocationTarget,
    ) -> StorageResult<Option<pb::WalletAttestationAssignmentRecord>>;

    /// Compare the complete expected assignment, replace it with the revoked
    /// assignment, and insert the original attempt and pending outbox entry.
    /// Require an absent attempt key and make all writes durable together.
    fn stage_revocation(
        &mut self,
        expected: &pb::WalletAttestationAssignmentRecord,
        revoked: &pb::WalletAttestationAssignmentRecord,
        attempt: &pb::WalletAttestationRevocationRecord,
    ) -> StorageResult<()>;

    /// Attach the first verified receipt to the exact pending attempt and
    /// complete its outbox entry in the same commit. Preserve the original
    /// assignment binding and commit time. Do not replace a stored receipt.
    fn stage_publication_receipt(
        &mut self,
        expected: &pb::WalletAttestationRevocationRecord,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> StorageResult<()>;

    /// Check the live authority at the write boundary while all conditions
    /// remain locked, then durably commit. A fence error rolls back all writes.
    /// On uncertain delivery, keep the storage state available for exact replay.
    fn commit(
        self: Box<Self>,
        check_authority: &mut dyn FnMut() -> StorageResult<()>,
    ) -> StorageResult<()>;
}
