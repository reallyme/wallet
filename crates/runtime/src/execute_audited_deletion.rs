// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Installed deletion owns its own atomic reservation and recovery.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_storage::{
    OperationIdempotencyKey, StorageErrorReason, WalletCredentialDeletionStore,
};
use reallyme_wallet_types::{CredentialRecordId, NonEmptyIdentifier};

use crate::{execute_operation::operation_response, RuntimeError, RuntimeErrorReason as Reason};

/// Execute the canonical delete request without reserving a separate journal
/// entry or requiring the credential to remain readable after a lost reply.
pub fn execute_audited_deletion(
    store: &mut dyn WalletCredentialDeletionStore,
    wallet: &NonEmptyIdentifier,
    request: &pb::WalletOperationRequest,
) -> pb::WalletOperationResponse {
    operation_response(delete(store, wallet, request).map_err(RuntimeError::new))
}

fn delete(
    store: &mut dyn WalletCredentialDeletionStore,
    wallet: &NonEmptyIdentifier,
    request: &pb::WalletOperationRequest,
) -> Result<pb::wallet_operation_result::Result, Reason> {
    let Some(pb::wallet_operation_request::Operation::DeleteCredentialRecord(target)) =
        request.operation.as_ref()
    else {
        return Err(Reason::InvalidRequest);
    };
    if wallet != store.bound_wallet_instance_id() {
        return Err(Reason::CredentialStoreRejected);
    }
    if request.idempotency_key.is_empty() {
        return Err(Reason::IdempotencyKeyMissing);
    }
    let key = OperationIdempotencyKey::from_slice(&request.idempotency_key)
        .map_err(|_| Reason::IdempotencyKeyInvalid)?;
    let id = CredentialRecordId::try_from(target.credential_id.as_str())
        .map_err(|_| Reason::InvalidRequest)?;
    store
        .delete_with_audit(&id, &key)
        .map_err(|error| match error.reason {
            StorageErrorReason::IdempotencyConflict => Reason::IdempotencyConflict,
            StorageErrorReason::JournalRejected => Reason::IdempotencyStoreRejected,
            _ => Reason::CredentialStoreRejected,
        })?;
    Ok(pb::DeleteCredentialRecordResponse::default().into())
}

#[cfg(test)]
#[path = "execute_audited_deletion_tests.rs"]
mod tests;
