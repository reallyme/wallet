// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic storage contracts for installed Wallet credential operations.

use reallyme_wallet_lifecycle::wallet_execution_input_commitment;
use reallyme_wallet_types::{CredentialRecordId, NonEmptyIdentifier, TransactionLogEntryId};
use zeroize::Zeroizing;

use crate::{OperationIdempotencyKey, StorageError, StorageErrorReason, StorageResult};

/// Installation-bound deletion capability. The provider authenticates the exact
/// holder and approved revision on every attempt, including after a restart.
pub trait WalletCredentialDeletionStore {
    /// Wallet Unit whose protected journal and inventory participate in the commit.
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier;

    /// Atomically burn the credential and linked copies, append the audit entry,
    /// and complete the operation key. Reject conflicting uses of the key.
    /// Never infer approval from a missing credential or a previous success.
    fn delete_with_audit(
        &mut self,
        credential: &CredentialRecordId,
        key: &OperationIdempotencyKey,
    ) -> StorageResult<()>;
}

/// Distinct audit identities keep one operation from answering another purpose.
#[derive(Clone, Copy)]
pub enum CredentialAuditPurpose {
    /// Admission of a verified credential.
    Issuance,
    /// Replacement of an existing credential.
    Refresh,
    /// Authorized erasure of one credential.
    Deletion,
}

/// Stable log identity across process restarts. The request binding belongs in
/// the private journal, so changing the target cannot allocate a second identity.
pub fn credential_audit_id(
    wallet: &NonEmptyIdentifier,
    purpose: CredentialAuditPurpose,
    key: &OperationIdempotencyKey,
) -> StorageResult<TransactionLogEntryId> {
    let domain: &[u8] = match purpose {
        CredentialAuditPurpose::Issuance => b"reallyme.wallet/issuance-audit/v1",
        CredentialAuditPurpose::Refresh => b"reallyme.wallet/refresh-audit/v1",
        CredentialAuditPurpose::Deletion => b"reallyme.wallet/deletion-audit/v1",
    };
    let rejected = || StorageError::new(StorageErrorReason::WriteRejected);
    let commitment = Zeroizing::new(
        wallet_execution_input_commitment(&[domain, wallet.as_str().as_bytes(), key.as_bytes()])
            .map_err(|_| rejected())?,
    );
    TransactionLogEntryId::new(reallyme_codec::base64url::bytes_to_base64url(
        commitment.as_slice(),
    ))
    .map_err(|_| rejected())
}
