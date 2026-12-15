// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_storage::{StorageError, StorageErrorReason, StorageResult};
use reallyme_wallet_types::{CredentialRecord, CredentialStatus, RecordRevision, Versioned};

pub(crate) fn require_predecessor(
    versioned: Versioned<CredentialRecord>,
    expected_revision: RecordRevision,
    expected_id: &str,
    expected_holder: &str,
) -> StorageResult<CredentialRecord> {
    let (predecessor, revision) = versioned.into_parts();
    if revision != expected_revision {
        return Err(StorageError::new(StorageErrorReason::RevisionConflict));
    }
    if predecessor.id.as_str() != expected_id
        || predecessor
            .holder_key_handle_id
            .as_ref()
            .map(|holder| holder.as_str())
            != Some(expected_holder)
    {
        return Err(StorageError::new(StorageErrorReason::AuthorizationDenied));
    }
    if predecessor.status() != CredentialStatus::Active {
        return Err(rejected());
    }
    Ok(predecessor)
}

pub(crate) fn require_successor_digests(
    successor: &[u8; 32],
    predecessor: &[u8],
    issuer_receipt: &[u8; 32],
) -> StorageResult<()> {
    if successor.as_slice() == predecessor || *successor == [0; 32] || *issuer_receipt == [0; 32] {
        return Err(rejected());
    }
    Ok(())
}

pub(crate) const fn rejected() -> StorageError {
    StorageError::new(StorageErrorReason::WriteRejected)
}

pub(crate) const fn conflict() -> StorageError {
    StorageError::new(StorageErrorReason::IdempotencyConflict)
}
