// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Execution and recovery errors retain their schema-defined details.

#![cfg(feature = "native")]
#![allow(clippy::panic)]

use reallyme_wallet::{
    flows::{
        presentation_execution::PresentationExecutionErrorReason, ExecutionError,
        ExecutionErrorReason, FlowErrorReason,
    },
    log::{QtspDecisionReceiptErrorReason, WalletLogErrorReason},
    map_error_reason::{
        flow_execution_error_to_proto, map_log_detail_reason, map_storage_detail_reason,
        presentation_execution_error_to_proto, qtsp_decision_receipt_error_to_proto,
    },
    proto::generated::proto::reallyme::wallet::v1 as pb,
    storage::StorageErrorReason,
};

#[test]
fn presentation_failures_retain_distinct_recovery_reasons() {
    let cases = [
        (PresentationExecutionErrorReason::ExecutionRefused, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_EXECUTION_REFUSED),
        (PresentationExecutionErrorReason::HolderDenied, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_HOLDER_DENIED),
        (PresentationExecutionErrorReason::TransportUncertain, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_TRANSPORT_UNCERTAIN),
        (PresentationExecutionErrorReason::AcceptanceBindingMismatch, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_ACCEPTANCE_BINDING_MISMATCH),
        (PresentationExecutionErrorReason::AcceptanceRejected, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_ACCEPTANCE_REJECTED),
        (PresentationExecutionErrorReason::ReconciliationJournalRejected, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_RECONCILIATION_JOURNAL_REJECTED),
        (PresentationExecutionErrorReason::AuditRejected, pb::PresentationExecutionErrorReason::PRESENTATION_EXECUTION_ERROR_REASON_AUDIT_REJECTED),
    ];
    for (reason, expected) in cases {
        let error = presentation_execution_error_to_proto(reason);
        let Some(pb::wallet_error::Detail::PresentationExecution(detail)) = error.detail.as_ref()
        else {
            panic!("presentation detail");
        };
        assert_eq!(detail.reason.as_known(), Some(expected));
        assert_eq!(
            detail.flow_reason.as_known(),
            Some(pb::FlowErrorReason::FLOW_ERROR_REASON_UNSPECIFIED)
        );
    }
    let error = presentation_execution_error_to_proto(PresentationExecutionErrorReason::Flow(
        FlowErrorReason::PresentationConsentExpired,
    ));
    let Some(pb::wallet_error::Detail::PresentationExecution(detail)) = error.detail.as_ref()
    else {
        panic!("flow detail");
    };
    assert_eq!(
        detail.flow_reason.as_known(),
        Some(pb::FlowErrorReason::FLOW_ERROR_REASON_PRESENTATION_CONSENT_EXPIRED)
    );
}

#[test]
fn flow_guards_preserve_storage_and_terminal_reasons() {
    let cases = [
        (
            ExecutionErrorReason::InvalidRecord,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_INVALID_RECORD,
        ),
        (
            ExecutionErrorReason::Terminal,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_TERMINAL,
        ),
        (
            ExecutionErrorReason::ReconciliationRequired,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_RECONCILIATION_REQUIRED,
        ),
        (
            ExecutionErrorReason::IntentConflict,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_INTENT_CONFLICT,
        ),
        (
            ExecutionErrorReason::TimeRollback,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_TIME_ROLLBACK,
        ),
        (
            ExecutionErrorReason::Expired,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_EXPIRED,
        ),
        (
            ExecutionErrorReason::Storage,
            pb::FlowExecutionErrorReason::FLOW_EXECUTION_ERROR_REASON_STORAGE,
        ),
    ];
    for (reason, expected) in cases {
        let error = flow_execution_error_to_proto(ExecutionError {
            reason,
            storage_reason: Some(StorageErrorReason::InvalidReservation),
        });
        let Some(pb::wallet_error::Detail::FlowExecution(detail)) = error.detail.as_ref() else {
            panic!("execution detail");
        };
        assert_eq!(detail.reason.as_known(), Some(expected));
        assert_eq!(
            detail.storage_reason.as_known(),
            Some(pb::StorageErrorReason::STORAGE_ERROR_REASON_INVALID_RESERVATION)
        );
    }
}

#[test]
fn qtsp_receipt_failures_preserve_authentication_binding_and_validation() {
    let cases = [
        (QtspDecisionReceiptErrorReason::InvalidReceiptSize, pb::QtspDecisionReceiptErrorReason::QTSP_DECISION_RECEIPT_ERROR_REASON_INVALID_RECEIPT_SIZE),
        (QtspDecisionReceiptErrorReason::AuthenticationFailed, pb::QtspDecisionReceiptErrorReason::QTSP_DECISION_RECEIPT_ERROR_REASON_AUTHENTICATION_FAILED),
        (QtspDecisionReceiptErrorReason::BindingMismatch, pb::QtspDecisionReceiptErrorReason::QTSP_DECISION_RECEIPT_ERROR_REASON_BINDING_MISMATCH),
    ];
    for (reason, expected) in cases {
        let error = qtsp_decision_receipt_error_to_proto(reason);
        let Some(pb::wallet_error::Detail::QtspDecisionReceipt(detail)) = error.detail.as_ref()
        else {
            panic!("receipt detail");
        };
        assert_eq!(detail.reason.as_known(), Some(expected));
    }
    let error =
        qtsp_decision_receipt_error_to_proto(QtspDecisionReceiptErrorReason::InvalidDecision(
            WalletLogErrorReason::InvalidTransactionChain,
        ));
    let Some(pb::wallet_error::Detail::QtspDecisionReceipt(detail)) = error.detail.as_ref() else {
        panic!("log detail");
    };
    assert_eq!(
        detail.log_reason.as_known(),
        Some(pb::WalletLogErrorReason::WALLET_LOG_ERROR_REASON_INVALID_TRANSACTION_CHAIN)
    );
}

#[test]
fn formerly_collapsed_details_have_their_own_discriminants() {
    assert_eq!(
        map_storage_detail_reason(StorageErrorReason::InvalidReservation),
        pb::StorageErrorReason::STORAGE_ERROR_REASON_INVALID_RESERVATION
    );
    assert_eq!(
        map_log_detail_reason(WalletLogErrorReason::InvalidTransactionChain),
        pb::WalletLogErrorReason::WALLET_LOG_ERROR_REASON_INVALID_TRANSACTION_CHAIN
    );
    assert_eq!(
        map_log_detail_reason(WalletLogErrorReason::TransactionTranscriptTooLarge),
        pb::WalletLogErrorReason::WALLET_LOG_ERROR_REASON_TRANSACTION_TRANSCRIPT_TOO_LARGE
    );
}
