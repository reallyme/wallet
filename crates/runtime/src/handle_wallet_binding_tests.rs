// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    create_lifecycle_operation_request, mutating_operation_request, pb,
    response_has_runtime_reason, wallet_lifecycle_evidence_record,
    wallet_lifecycle_evidence_record_to_proto, wallet_lifecycle_record, EnumValue, MemoryBackend,
    MessageField, RecordRevision, TestError, WalletCoreRuntime,
};

#[test]
fn lifecycle_replay_rechecks_the_executor_wallet_binding() -> Result<(), TestError> {
    let mut backend = MemoryBackend::default();
    backend
        .lifecycles
        .insert("wallet-unit-1".to_owned(), wallet_lifecycle_record()?);
    backend
        .lifecycle_revisions
        .insert("wallet-unit-1".to_owned(), RecordRevision::new(1));
    backend.trusted_lifecycle_authority = Some("wallet-provider-1".to_owned());
    let mut runtime = WalletCoreRuntime::new(backend);
    let mut event = pb::ApplyWalletLifecycleEventRequest::default();
    event.wallet_instance_id = "wallet-unit-1".to_owned().into();
    event.event =
        EnumValue::from(pb::WalletLifecycleEvent::WALLET_LIFECYCLE_EVENT_COMPLETE_PROVISIONING);
    event.evidence = MessageField::some(wallet_lifecycle_evidence_record_to_proto(
        &wallet_lifecycle_evidence_record()?,
    ));
    let request = mutating_operation_request(event.into());
    assert!(matches!(
        runtime.execute_operation(request.clone()).outcome.as_ref(),
        Some(pb::wallet_operation_response::Outcome::Result(_))
    ));

    let mut backend = runtime.into_backend();
    backend.bound_wallet_override = Some("wallet-unit-2");
    let mut rebound = WalletCoreRuntime::new(backend);
    assert!(response_has_runtime_reason(
        &rebound.execute_operation(request),
        pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE,
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED,
    ));
    assert_eq!(rebound.backend().lifecycle_authority_checks, 1);
    assert_eq!(rebound.backend().journal.len(), 1);
    Ok(())
}

#[test]
fn lifecycle_creation_replay_cannot_cross_wallet_units() -> Result<(), TestError> {
    let mut runtime = WalletCoreRuntime::new(MemoryBackend::default());
    let request = create_lifecycle_operation_request(0x71, "wallet-unit-1")?;
    assert!(matches!(
        runtime.execute_operation(request.clone()).outcome.as_ref(),
        Some(pb::wallet_operation_response::Outcome::Result(_))
    ));
    let mut backend = runtime.into_backend();
    backend.bound_wallet_override = Some("wallet-unit-2");
    let mut rebound = WalletCoreRuntime::new(backend);
    assert!(response_has_runtime_reason(
        &rebound.execute_operation(request),
        pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE,
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED,
    ));
    assert_eq!(rebound.backend().lifecycle_create_count, 1);
    Ok(())
}

#[test]
fn lifecycle_create_and_read_refuse_backend_responses_for_another_unit() -> Result<(), TestError> {
    let other = super::id("wallet-unit-2")?;
    let mut backend = MemoryBackend {
        lifecycle_created_wallet_override: Some(other.clone()),
        ..MemoryBackend::default()
    };
    let mut runtime = WalletCoreRuntime::new(backend);
    let create = create_lifecycle_operation_request(0x71, "wallet-unit-1")?;
    let response = runtime.execute_operation(create);
    assert!(is_lifecycle_store_rejection(&response));

    backend = runtime.into_backend();
    backend.lifecycles.insert(
        "wallet-unit-1".to_owned(),
        super::lifecycle::new_wallet_lifecycle(other, super::timestamp()?),
    );
    let mut runtime = WalletCoreRuntime::new(backend);
    let read = super::read_operation_request(
        pb::GetWalletLifecycleRecordRequest {
            wallet_instance_id: "wallet-unit-1".into(),
        }
        .into(),
    );
    assert!(is_lifecycle_store_rejection(
        &runtime.execute_operation(read)
    ));
    Ok(())
}

#[test]
fn inventory_read_and_delete_require_the_selected_record_and_a_stored_revision(
) -> Result<(), TestError> {
    for (returned_id, revision, accepted) in [
        ("credential-1", 1, true),
        ("credential-2", 1, false),
        ("credential-1", 0, false),
    ] {
        let mut backend = super::active_backend()?;
        let mut record = super::credential_record()?;
        record.id = super::id(returned_id)?;
        backend.credentials.insert("credential-1".into(), record);
        backend
            .credential_revisions
            .insert("credential-1".into(), RecordRevision::new(revision));
        let mut runtime = WalletCoreRuntime::new(backend);
        let read = execute_wire(
            &mut runtime,
            super::read_operation_request(
                pb::GetCredentialRecordRequest {
                    credential_id: "credential-1".into(),
                }
                .into(),
            ),
        )?;
        let delete = execute_wire(
            &mut runtime,
            mutating_operation_request(
                pb::DeleteCredentialRecordRequest {
                    credential_id: "credential-1".into(),
                }
                .into(),
            ),
        )?;

        if accepted {
            assert!(matches!(
                read.outcome.as_ref(),
                Some(pb::wallet_operation_response::Outcome::Result(result)) if matches!(
                    result.result.as_ref(),
                    Some(pb::wallet_operation_result::Result::GetCredentialRecord(response))
                        if response.record.as_option().is_some_and(|record| record.id == "credential-1")
                )
            ));
            assert!(matches!(
                delete.outcome.as_ref(),
                Some(pb::wallet_operation_response::Outcome::Result(_))
            ));
        } else {
            for response in [&read, &delete] {
                assert!(response_has_runtime_reason(
                    response,
                    pb::WalletErrorReason::WALLET_ERROR_REASON_STORAGE_UNAVAILABLE,
                    pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_CREDENTIAL_STORE_REJECTED,
                ));
            }
        }
        assert_eq!(
            runtime.backend().credentials.contains_key("credential-1"),
            !accepted
        );
    }
    Ok(())
}

#[test]
fn resumed_flow_read_requires_the_selected_snapshot_and_a_stored_revision() -> Result<(), TestError>
{
    for (returned_id, revision, accepted) in [
        ("flow-1", 2, true),
        ("flow-2", 2, false),
        ("flow-1", 0, false),
    ] {
        let mut backend = super::active_backend()?;
        let mut snapshot = super::flow_snapshot()?;
        snapshot.id = super::id(returned_id)?;
        backend.snapshots.insert("flow-1".into(), snapshot);
        backend
            .snapshot_revisions
            .insert("flow-1".into(), RecordRevision::new(revision));
        let mut reopened = WalletCoreRuntime::new(backend);
        let response = execute_wire(
            &mut reopened,
            super::read_operation_request(
                pb::GetFlowSnapshotRequest {
                    snapshot_id: "flow-1".into(),
                }
                .into(),
            ),
        )?;
        if accepted {
            assert!(matches!(
                response.outcome.as_ref(),
                Some(pb::wallet_operation_response::Outcome::Result(result)) if matches!(
                    result.result.as_ref(),
                    Some(pb::wallet_operation_result::Result::GetFlowSnapshot(response))
                        if response.snapshot.as_option().is_some_and(|snapshot| snapshot.id == "flow-1")
                           && response.revision.as_option().is_some_and(|value| value.value == revision)
                )
            ));
        } else {
            assert!(response_has_runtime_reason(
                &response,
                pb::WalletErrorReason::WALLET_ERROR_REASON_STORAGE_UNAVAILABLE,
                pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_FLOW_SNAPSHOT_STORE_REJECTED,
            ));
        }
    }
    Ok(())
}

#[test]
fn snapshot_write_rejects_substituted_identifiers_and_nonadvancing_receipts(
) -> Result<(), TestError> {
    for (returned_id, revision, accepted) in [
        ("flow-1", 2, true),
        ("flow-2", 2, false),
        ("flow-1", 1, false),
        ("flow-1", 0, false),
    ] {
        let mut backend = super::active_backend()?;
        let snapshot = super::flow_snapshot()?;
        backend.snapshots.insert("flow-1".into(), snapshot.clone());
        backend
            .snapshot_revisions
            .insert("flow-1".into(), RecordRevision::new(1));
        backend.snapshot_write_result_override = Some(super::FlowSnapshotWriteResult::new(
            super::id(returned_id)?,
            RecordRevision::new(revision),
        ));
        let mut runtime = WalletCoreRuntime::new(backend);
        let response = execute_wire(
            &mut runtime,
            mutating_operation_request(
                pb::SaveFlowSnapshotRequest {
                    snapshot: super::flow_snapshot_to_proto(&snapshot).into(),
                    expected_revision: pb::RecordRevision { value: 1 }.into(),
                }
                .into(),
            ),
        )?;
        if accepted {
            assert!(matches!(
                response.outcome.as_ref(),
                Some(pb::wallet_operation_response::Outcome::Result(_))
            ));
        } else {
            assert!(response_has_runtime_reason(
                &response,
                pb::WalletErrorReason::WALLET_ERROR_REASON_STORAGE_UNAVAILABLE,
                pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_FLOW_SNAPSHOT_STORE_REJECTED,
            ));
        }
    }
    Ok(())
}

#[test]
fn reopened_wallet_cannot_read_inventory_or_resume_after_retirement() -> Result<(), TestError> {
    use super::lifecycle::{
        WalletLifecycleEvent as Event, WalletLifecycleEvidenceKind as Evidence,
    };

    let mut backend = super::backend_with_credential(super::wallet::CredentialStatus::Active)?;
    let mut runtime = WalletCoreRuntime::new(backend);
    let save = mutating_operation_request(
        pb::SaveFlowSnapshotRequest {
            snapshot: super::flow_snapshot_to_proto(&super::flow_snapshot()?).into(),
            expected_revision: MessageField::none(),
        }
        .into(),
    );
    assert!(matches!(
        execute_wire(&mut runtime, save.clone())?.outcome,
        Some(pb::wallet_operation_response::Outcome::Result(_)),
    ));
    backend = runtime.into_backend();
    let credential = super::read_operation_request(
        pb::GetCredentialRecordRequest {
            credential_id: "credential-1".into(),
        }
        .into(),
    );
    let snapshot = super::read_operation_request(
        pb::GetFlowSnapshotRequest {
            snapshot_id: "flow-1".into(),
        }
        .into(),
    );
    let mut reopened = WalletCoreRuntime::new(backend);
    for request in [&credential, &snapshot, &save] {
        assert!(matches!(
            execute_wire(&mut reopened, request.clone())?.outcome,
            Some(pb::wallet_operation_response::Outcome::Result(_)),
        ));
    }

    backend = reopened.into_backend();
    super::transition_backend(&mut backend, Event::Suspend, Evidence::Suspension, 12)?;
    reopened = WalletCoreRuntime::new(backend);
    let claim = pb::ClaimPresentationCopyRequest {
        credential_id: "credential-1".into(),
        copy_id: "copy-1".into(),
        policy: EnumValue::from(
            pb::PresentationCopyClaimPolicy::PRESENTATION_COPY_CLAIM_POLICY_GENERIC,
        ),
        prepared_claim_selector_digest: Default::default(),
    };
    let decision = super::wallet::QtspDecisionRecord {
        kind: super::wallet::QtspDecisionKind::QualifiedElectronicSignature,
        outcome: super::wallet::DecisionOutcome::Accept,
        input_sha256_b64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        decided_at: super::timestamp_at(12)?,
    };
    let sign = pb::AppendQtspDecisionRequest {
        record: MessageField::some(super::qtsp_decision_record_to_proto(&decision)),
    };
    for (key, operation) in [(0xa6, claim.into()), (0xa7, sign.into())] {
        let mut request = mutating_operation_request(operation);
        request.idempotency_key = vec![key; 32].into();
        assert!(response_has_runtime_reason(
            &execute_wire(&mut reopened, request)?,
            pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE,
            pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED,
        ));
    }
    assert_eq!(reopened.backend().qtsp_decision_count, 0);
    assert_eq!(reopened.backend().journal.len(), 1);

    // Keep the original inventory, checkpoint and replay state in the backend across
    // executor restarts. A new executor must gate use on the restored lifecycle head.
    for (event, at) in [
        (Event::BeginWithdrawal, 13),
        (Event::CompleteWithdrawal, 14),
    ] {
        backend = reopened.into_backend();
        super::transition_backend(&mut backend, event, Evidence::Withdrawal, at)?;
        reopened = WalletCoreRuntime::new(backend);
        for request in [&credential, &snapshot, &save] {
            assert!(response_has_runtime_reason(
                &execute_wire(&mut reopened, request.clone())?,
                pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE,
                pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED,
            ));
        }
        assert_eq!(reopened.backend().journal.len(), 1);
        assert_eq!(reopened.backend().snapshots.len(), 1);
        assert_eq!(reopened.backend().credentials.len(), 1);
    }
    Ok(())
}

fn execute_wire(
    runtime: &mut WalletCoreRuntime<MemoryBackend>,
    request: pb::WalletOperationRequest,
) -> Result<pb::WalletOperationResponse, TestError> {
    let bytes =
        super::encode_wallet_operation_request(&request).map_err(|_| TestError::OperationCodec)?;
    let response = super::WalletOperationExecutor::execute_wallet_operation_v1(runtime, &bytes)
        .map_err(|_| TestError::OperationCodec)?;
    super::decode_wallet_operation_response(&response).map_err(|_| TestError::OperationCodec)
}

fn is_lifecycle_store_rejection(response: &pb::WalletOperationResponse) -> bool {
    response_has_runtime_reason(
        response,
        crate::map_runtime_error_reason(super::RuntimeErrorReason::LifecycleStoreRejected),
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_STORE_REJECTED,
    )
}
