// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    at, backend, decode_wallet_operation_response, encode_wallet_operation_request, evidence, id,
    lifecycle, pb, runtime_with, stored_state, wallet_lifecycle_evidence_record_to_proto,
    wallet_lifecycle_record_to_proto, AuthorityAnswer, MessageField, ScriptedProvider, TestError,
    TimeAnswer, WalletCoreRuntime, WalletLifecycleEvent, WalletLifecycleEvidenceKind,
};

type Runtime = WalletCoreRuntime<
    reallyme_wallet_provider::SynchronousProtobufProviderBackend<ScriptedProvider>,
>;
const WALLET: &str = "wallet-unit-1";

fn execute(
    runtime: &mut Runtime,
    operation: pb::wallet_operation_request::Operation,
    key: Option<u8>,
) -> Result<pb::WalletOperationResponse, TestError> {
    let request = pb::WalletOperationRequest {
        operation: Some(operation),
        idempotency_key: key.map_or_else(Vec::new, |key| vec![key; 32]).into(),
    };
    let bytes =
        encode_wallet_operation_request(&request).map_err(|_| TestError::UnexpectedResult)?;
    let response = runtime
        .execute_wallet_operation_v1(&bytes)
        .map_err(|_| TestError::UnexpectedResult)?;
    decode_wallet_operation_response(&response).map_err(|_| TestError::UnexpectedResult)
}

fn apply(
    runtime: &mut Runtime,
    key: u8,
    event: WalletLifecycleEvent,
    kind: WalletLifecycleEvidenceKind,
    evidence_id: &str,
    occurred_at: i64,
) -> Result<pb::WalletOperationResponse, TestError> {
    let mut request = pb::ApplyWalletLifecycleEventRequest::default();
    request.wallet_instance_id = WALLET.into();
    request.event =
        reallyme_wallet_proto_codec::convert::wallet_lifecycle_event_to_proto(event).into();
    request.evidence = MessageField::some(wallet_lifecycle_evidence_record_to_proto(&evidence(
        evidence_id,
        event,
        kind,
        occurred_at,
    )?));
    execute(runtime, request.into(), Some(key))
}

fn success_result(
    response: &pb::WalletOperationResponse,
) -> Result<&pb::wallet_operation_result::Result, TestError> {
    let Some(pb::wallet_operation_response::Outcome::Result(result)) = response.outcome.as_ref()
    else {
        return Err(TestError::UnexpectedResult);
    };
    result.result.as_ref().ok_or(TestError::UnexpectedResult)
}

fn has_runtime_reason(
    response: &pb::WalletOperationResponse,
    reason: pb::RuntimeErrorReason,
) -> bool {
    let Some(pb::wallet_operation_response::Outcome::Error(error)) = response.outcome.as_ref()
    else {
        return false;
    };
    error.wallet.as_option().is_some_and(|error| {
        matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::Runtime(detail)) if detail.as_known() == Some(reason))
    })
}

#[test]
fn generated_lifecycle_calls_create_read_and_authorize_the_bound_unit() -> Result<(), TestError> {
    use pb::wallet_operation_result::Result as WireResult;
    use pb::WalletLifecycleState as State;
    use WalletLifecycleEvent as Event;
    use WalletLifecycleEvidenceKind as Evidence;

    let mut runtime = WalletCoreRuntime::new(backend(ScriptedProvider::new(
        TimeAnswer::Seconds(100),
        AuthorityAnswer::Reject,
    ))?);
    let record = lifecycle::new_wallet_lifecycle(id(WALLET)?, at(90)?);
    let create: pb::wallet_operation_request::Operation = pb::PutWalletLifecycleRecordRequest {
        record: MessageField::some(wallet_lifecycle_record_to_proto(&record)),
    }
    .into();
    let response = execute(&mut runtime, create.clone(), Some(1))?;
    assert!(
        matches!(success_result(&response)?, WireResult::PutWalletLifecycleRecord(result)
        if result.wallet_instance_id == WALLET)
    );

    let read: pb::wallet_operation_request::Operation = pb::GetWalletLifecycleRecordRequest {
        wallet_instance_id: WALLET.into(),
    }
    .into();
    let response = execute(&mut runtime, read.clone(), None)?;
    assert!(
        matches!(success_result(&response)?, WireResult::GetWalletLifecycleRecord(result)
        if result.record.as_option().is_some_and(|record| record.wallet_instance_id == WALLET
            && record.state.as_known() == Some(State::WALLET_LIFECYCLE_STATE_UNPROVISIONED)))
    );

    let response = execute(
        &mut runtime,
        pb::GetWalletLifecycleRecordRequest {
            wallet_instance_id: "wallet-unit-2".into(),
        }
        .into(),
        None,
    )?;
    assert!(has_runtime_reason(
        &response,
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED
    ));

    let response = apply(
        &mut runtime,
        2,
        Event::BeginProvisioning,
        Evidence::Provisioning,
        "provision-begin",
        91,
    )?;
    assert!(matches!(
        success_result(&response)?,
        WireResult::ApplyWalletLifecycleEvent(_)
    ));
    assert!(runtime.backend().transport().authority_requests.is_empty());

    let denied = apply(
        &mut runtime,
        3,
        Event::CompleteProvisioning,
        Evidence::Provisioning,
        "provision-denied",
        92,
    )?;
    assert!(has_runtime_reason(
        &denied,
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED
    ));
    assert_eq!(
        stored_state(&runtime),
        Some(State::WALLET_LIFECYCLE_STATE_PROVISIONING)
    );
    assert_eq!(runtime.backend().transport().lifecycle_writes, 2);

    runtime.backend_mut().transport_mut().authority = AuthorityAnswer::Approve;
    let response = apply(
        &mut runtime,
        4,
        Event::CompleteProvisioning,
        Evidence::Provisioning,
        "provision-complete",
        93,
    )?;
    assert!(matches!(
        success_result(&response)?,
        WireResult::ApplyWalletLifecycleEvent(_)
    ));
    let response = execute(&mut runtime, read, None)?;
    assert!(
        matches!(success_result(&response)?, WireResult::GetWalletLifecycleRecord(result)
        if result.record.as_option().is_some_and(|record| record.state.as_known() == Some(State::WALLET_LIFECYCLE_STATE_ACTIVE)))
    );
    assert_eq!(runtime.backend().transport().authority_requests.len(), 2);

    for (key, event, evidence_id, occurred_at) in [
        (5, Event::BeginDeletion, "deletion-begin", 94),
        (6, Event::CompleteDeletion, "deletion-complete", 95),
    ] {
        let response = apply(
            &mut runtime,
            key,
            event,
            Evidence::Deletion,
            evidence_id,
            occurred_at,
        )?;
        assert!(matches!(
            success_result(&response)?,
            WireResult::ApplyWalletLifecycleEvent(_)
        ));
    }
    let duplicate = execute(&mut runtime, create, Some(7))?;
    assert!(has_runtime_reason(
        &duplicate,
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_ALREADY_EXISTS
    ));
    assert_eq!(
        stored_state(&runtime),
        Some(State::WALLET_LIFECYCLE_STATE_DELETED)
    );
    assert_eq!(runtime.backend().transport().authority_requests.len(), 4);
    assert_eq!(runtime.backend().transport().lifecycle_writes, 5);
    Ok(())
}

#[derive(Clone, Copy)]
struct TerminalLifecycle {
    begin: WalletLifecycleEvent,
    complete: WalletLifecycleEvent,
    evidence_kind: WalletLifecycleEvidenceKind,
    pending: pb::WalletLifecycleState,
    terminal: pb::WalletLifecycleState,
}

const TERMINAL_LIFECYCLES: [TerminalLifecycle; 2] = [
    TerminalLifecycle {
        begin: WalletLifecycleEvent::BeginWithdrawal,
        complete: WalletLifecycleEvent::CompleteWithdrawal,
        evidence_kind: WalletLifecycleEvidenceKind::Withdrawal,
        pending: pb::WalletLifecycleState::WALLET_LIFECYCLE_STATE_WITHDRAWAL_PENDING,
        terminal: pb::WalletLifecycleState::WALLET_LIFECYCLE_STATE_WITHDRAWN,
    },
    TerminalLifecycle {
        begin: WalletLifecycleEvent::BeginDeletion,
        complete: WalletLifecycleEvent::CompleteDeletion,
        evidence_kind: WalletLifecycleEvidenceKind::Deletion,
        pending: pb::WalletLifecycleState::WALLET_LIFECYCLE_STATE_DELETION_PENDING,
        terminal: pb::WalletLifecycleState::WALLET_LIFECYCLE_STATE_DELETED,
    },
];

impl TerminalLifecycle {
    fn begin(self, runtime: &mut Runtime) -> Result<pb::WalletOperationResponse, TestError> {
        apply(
            runtime,
            11,
            self.begin,
            self.evidence_kind,
            "accepted-begin",
            110,
        )
    }

    fn complete(self, runtime: &mut Runtime) -> Result<pb::WalletOperationResponse, TestError> {
        apply(
            runtime,
            12,
            self.complete,
            self.evidence_kind,
            "accepted-completion",
            111,
        )
    }
}

fn assert_credential_access_denied(runtime: &mut Runtime) -> Result<(), TestError> {
    let response = execute(
        runtime,
        pb::GetCredentialRecordRequest {
            credential_id: "test-credential".into(),
        }
        .into(),
        None,
    )?;
    assert!(has_runtime_reason(
        &response,
        pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED
    ));
    Ok(())
}

#[test]
fn authenticated_withdrawal_and_deletion_block_credential_access_before_completion(
) -> Result<(), TestError> {
    use pb::wallet_operation_result::Result as WireResult;

    for flow in TERMINAL_LIFECYCLES {
        let mut runtime = runtime_with(AuthorityAnswer::Approve)?;
        assert!(matches!(
            success_result(&flow.begin(&mut runtime)?)?,
            WireResult::ApplyWalletLifecycleEvent(_)
        ));
        assert_eq!(stored_state(&runtime), Some(flow.pending));
        assert_credential_access_denied(&mut runtime)?;

        assert!(matches!(
            success_result(&flow.complete(&mut runtime)?)?,
            WireResult::ApplyWalletLifecycleEvent(_)
        ));
        assert_eq!(stored_state(&runtime), Some(flow.terminal));
        assert_credential_access_denied(&mut runtime)?;

        let provider = runtime.backend().transport();
        assert_eq!(provider.lifecycle_writes, 2);
        assert!(matches!(
            provider.authority_requests.as_slice(),
            [begin, complete]
                if begin.current_state == Some(pb::WalletLifecycleState::WALLET_LIFECYCLE_STATE_ACTIVE)
                    && complete.current_state == Some(flow.pending)
                    && begin.evidence_id == "accepted-begin"
                    && complete.evidence_id == "accepted-completion"
                    && begin.evidence_event
                        == Some(reallyme_wallet_proto_codec::convert::wallet_lifecycle_event_to_proto(flow.begin))
                    && complete.evidence_event
                        == Some(reallyme_wallet_proto_codec::convert::wallet_lifecycle_event_to_proto(flow.complete))
        ));
    }
    Ok(())
}

#[test]
fn terminal_lifecycle_rejects_wrong_wallet_and_refused_completion() -> Result<(), TestError> {
    use pb::RuntimeErrorReason as Reason;
    use pb::WalletLifecycleState as State;

    for flow in TERMINAL_LIFECYCLES {
        let mut runtime = runtime_with(AuthorityAnswer::Reject)?;
        let wire_event =
            reallyme_wallet_proto_codec::convert::wallet_lifecycle_event_to_proto(flow.begin);
        let mut wrong_wallet = pb::ApplyWalletLifecycleEventRequest::default();
        wrong_wallet.wallet_instance_id = "other-wallet".into();
        wrong_wallet.event = wire_event.into();
        wrong_wallet.evidence = MessageField::some(wallet_lifecycle_evidence_record_to_proto(
            &evidence("other-scope", flow.begin, flow.evidence_kind, 110)?,
        ));
        let response = execute(&mut runtime, wrong_wallet.into(), Some(10))?;
        assert!(has_runtime_reason(
            &response,
            Reason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED
        ));
        assert!(runtime.backend().transport().authority_requests.is_empty());
        assert!(has_runtime_reason(
            &flow.begin(&mut runtime)?,
            Reason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED
        ));
        assert_eq!(
            stored_state(&runtime),
            Some(State::WALLET_LIFECYCLE_STATE_ACTIVE)
        );
        assert_eq!(runtime.backend().transport().lifecycle_writes, 0);

        runtime.backend_mut().transport_mut().authority = AuthorityAnswer::Approve;
        success_result(&apply(
            &mut runtime,
            13,
            flow.begin,
            flow.evidence_kind,
            "approved-begin",
            110,
        )?)?;
        runtime.backend_mut().transport_mut().authority = AuthorityAnswer::Reject;
        assert!(has_runtime_reason(
            &flow.complete(&mut runtime)?,
            Reason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED
        ));
        assert_eq!(stored_state(&runtime), Some(flow.pending));
        assert_eq!(runtime.backend().transport().lifecycle_writes, 1);
        assert_credential_access_denied(&mut runtime)?;
    }
    Ok(())
}

fn reopen_from_retained_lifecycle(runtime: &Runtime) -> Result<Runtime, TestError> {
    let provider = runtime.backend().transport();
    let mut reopened = ScriptedProvider::new(provider.time, provider.authority);
    // A new executor receives only the stored record and its revision. Its
    // event tracking and provider turns must come from the new invocation.
    reopened.lifecycle.clone_from(&provider.lifecycle);
    reopened.lifecycle_revision = provider.lifecycle_revision;
    Ok(WalletCoreRuntime::new(backend(reopened)?))
}

#[test]
fn terminal_lifecycle_and_completion_evidence_round_trip_after_reopen() -> Result<(), TestError> {
    use pb::wallet_operation_result::Result as WireResult;

    for flow in TERMINAL_LIFECYCLES {
        let mut original = runtime_with(AuthorityAnswer::Approve)?;
        success_result(&flow.begin(&mut original)?)?;

        let mut resumed = reopen_from_retained_lifecycle(&original)?;
        assert_eq!(stored_state(&resumed), Some(flow.pending));
        let response = flow.complete(&mut resumed)?;
        let WireResult::ApplyWalletLifecycleEvent(completed) = success_result(&response)? else {
            return Err(TestError::UnexpectedResult);
        };
        let mut reopened = reopen_from_retained_lifecycle(&resumed)?;
        let read = pb::GetWalletLifecycleRecordRequest {
            wallet_instance_id: WALLET.into(),
        };
        let response = execute(&mut reopened, read.into(), None)?;
        let WireResult::GetWalletLifecycleRecord(retained) = success_result(&response)? else {
            return Err(TestError::UnexpectedResult);
        };
        assert_eq!(retained.record, completed.record);
        assert!(retained.record.as_option().is_some_and(|record| {
            record.state.as_known() == Some(flow.terminal)
                && record.last_evidence.as_option().is_some_and(|evidence| {
                    evidence.id == "accepted-completion" && evidence.wallet_instance_id == WALLET
                })
        }));
        assert_credential_access_denied(&mut reopened)?;
    }
    Ok(())
}
