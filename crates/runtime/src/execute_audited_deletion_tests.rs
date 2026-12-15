// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_storage::{StorageError, StorageResult};

use super::{
    execute_audited_deletion, pb, CredentialRecordId, NonEmptyIdentifier, OperationIdempotencyKey,
    Reason, StorageErrorReason, WalletCredentialDeletionStore,
};

struct Store {
    wallet: NonEmptyIdentifier,
    called: bool,
    failure: Option<StorageErrorReason>,
}

impl WalletCredentialDeletionStore for Store {
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }

    fn delete_with_audit(
        &mut self,
        target: &CredentialRecordId,
        key: &OperationIdempotencyKey,
    ) -> StorageResult<()> {
        assert_eq!(target.as_str(), "approved");
        assert_eq!(key.as_bytes(), &[0x45; 32]);
        self.called = true;
        match self.failure {
            Some(reason) => Err(StorageError::new(reason)),
            None => Ok(()),
        }
    }
}

#[test]
fn rejects_unbound_or_malformed_deletion_before_storage() -> Result<(), Reason> {
    let wallet = NonEmptyIdentifier::try_from("issuer-unit").map_err(|_| Reason::InvalidRequest)?;
    let foreign =
        NonEmptyIdentifier::try_from("foreign-unit").map_err(|_| Reason::InvalidRequest)?;
    let mut store = Store {
        wallet: wallet.clone(),
        called: false,
        failure: Some(StorageErrorReason::IdempotencyConflict),
    };
    let mut request = pb::WalletOperationRequest::default();
    let denied = |store: &mut Store,
                  wallet: &NonEmptyIdentifier,
                  request: &pb::WalletOperationRequest,
                  reason| {
        let response = execute_audited_deletion(store, wallet, request);
        assert!(response.outcome == Some(crate::runtime_error_envelope(reason).into()));
    };
    denied(&mut store, &wallet, &request, Reason::InvalidRequest);
    request.operation = Some(
        pb::DeleteCredentialRecordRequest {
            credential_id: "approved".into(),
        }
        .into(),
    );
    denied(&mut store, &wallet, &request, Reason::IdempotencyKeyMissing);
    for bytes in [vec![0; 32], vec![1; 31], vec![1; 33]] {
        request.idempotency_key = bytes.into();
        denied(&mut store, &wallet, &request, Reason::IdempotencyKeyInvalid);
    }
    request.idempotency_key = vec![0x45; 32].into();
    denied(
        &mut store,
        &foreign,
        &request,
        Reason::CredentialStoreRejected,
    );
    assert!(!store.called);
    denied(&mut store, &wallet, &request, Reason::IdempotencyConflict);
    assert!(store.called);
    Ok(())
}

#[test]
fn returns_the_canonical_result_only_after_the_store_accepts() -> Result<(), Reason> {
    let wallet = NonEmptyIdentifier::try_from("issuer-unit").map_err(|_| Reason::InvalidRequest)?;
    let request = pb::WalletOperationRequest {
        operation: Some(
            pb::DeleteCredentialRecordRequest {
                credential_id: "approved".into(),
            }
            .into(),
        ),
        idempotency_key: vec![0x45; 32].into(),
    };
    for (failure, expected) in [
        (
            Some(StorageErrorReason::JournalRejected),
            Some(Reason::IdempotencyStoreRejected),
        ),
        (
            Some(StorageErrorReason::WriteRejected),
            Some(Reason::CredentialStoreRejected),
        ),
        (None, None),
    ] {
        let mut store = Store {
            wallet: wallet.clone(),
            called: false,
            failure,
        };
        let response = execute_audited_deletion(&mut store, &wallet, &request);
        assert!(store.called);
        if let Some(reason) = expected {
            assert!(response.outcome == Some(crate::runtime_error_envelope(reason).into()));
        } else {
            assert!(matches!(response.outcome.as_ref(),
                Some(pb::wallet_operation_response::Outcome::Result(result))
                    if result.result == Some(pb::DeleteCredentialRecordResponse::default().into())
            ));
        }
    }
    Ok(())
}

#[test]
fn audit_id_is_stable_and_scoped_to_wallet_purpose_and_operation() -> Result<(), Reason> {
    use reallyme_wallet_storage::{credential_audit_id, CredentialAuditPurpose};

    let wallet = NonEmptyIdentifier::try_from("first-unit").map_err(|_| Reason::InvalidRequest)?;
    let other = NonEmptyIdentifier::try_from("second-unit").map_err(|_| Reason::InvalidRequest)?;
    let operation = OperationIdempotencyKey::from_slice(&[0x45; 32])
        .map_err(|_| Reason::IdempotencyKeyInvalid)?;
    let new_operation = OperationIdempotencyKey::from_slice(&[0x46; 32])
        .map_err(|_| Reason::IdempotencyKeyInvalid)?;
    let audit = |unit: &NonEmptyIdentifier, purpose, key: &OperationIdempotencyKey| {
        credential_audit_id(unit, purpose, key).map_err(|_| Reason::CredentialStoreRejected)
    };
    let deletion = audit(&wallet, CredentialAuditPurpose::Deletion, &operation)?;
    assert!(deletion == audit(&wallet, CredentialAuditPurpose::Deletion, &operation)?);
    assert!(deletion != audit(&wallet, CredentialAuditPurpose::Deletion, &new_operation)?);
    assert!(deletion != audit(&other, CredentialAuditPurpose::Deletion, &operation)?);
    let issuance = audit(&wallet, CredentialAuditPurpose::Issuance, &operation)?;
    let refresh = audit(&wallet, CredentialAuditPurpose::Refresh, &operation)?;
    assert!(deletion != issuance && deletion != refresh && issuance != refresh);
    Ok(())
}
