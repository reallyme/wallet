// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve retry-significant execution and receipt failures at SDK boundaries.

use reallyme_wallet_flows::{
    presentation_execution::PresentationExecutionErrorReason, ExecutionError, ExecutionErrorReason,
};
use reallyme_wallet_log::QtspDecisionReceiptErrorReason;

use super::{
    map_flow_detail_reason, map_flow_error_reason, map_log_detail_reason, map_log_error_reason,
    map_storage_detail_reason, pb, wallet_error, WalletErrorReason,
};

/// Map every durable flow-guard reason to its shared discriminant.
#[must_use]
pub const fn map_flow_execution_detail_reason(
    reason: ExecutionErrorReason,
) -> pb::FlowExecutionErrorReason {
    use pb::FlowExecutionErrorReason as Wire;
    match reason {
        ExecutionErrorReason::InvalidRecord => Wire::FLOW_EXECUTION_ERROR_REASON_INVALID_RECORD,
        ExecutionErrorReason::Terminal => Wire::FLOW_EXECUTION_ERROR_REASON_TERMINAL,
        ExecutionErrorReason::ReconciliationRequired => {
            Wire::FLOW_EXECUTION_ERROR_REASON_RECONCILIATION_REQUIRED
        }
        ExecutionErrorReason::IntentConflict => Wire::FLOW_EXECUTION_ERROR_REASON_INTENT_CONFLICT,
        ExecutionErrorReason::TimeRollback => Wire::FLOW_EXECUTION_ERROR_REASON_TIME_ROLLBACK,
        ExecutionErrorReason::Expired => Wire::FLOW_EXECUTION_ERROR_REASON_EXPIRED,
        ExecutionErrorReason::Storage => Wire::FLOW_EXECUTION_ERROR_REASON_STORAGE,
    }
}

/// Build a shared failure without collapsing provider details or retry policy.
#[must_use]
pub fn flow_execution_error_to_proto(error: ExecutionError) -> pb::WalletError {
    let coarse = match error.reason {
        ExecutionErrorReason::InvalidRecord | ExecutionErrorReason::TimeRollback => {
            WalletErrorReason::WALLET_ERROR_REASON_INVALID_INPUT
        }
        ExecutionErrorReason::Terminal => WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE,
        ExecutionErrorReason::ReconciliationRequired => {
            WalletErrorReason::WALLET_ERROR_REASON_OPERATION_IN_PROGRESS
        }
        ExecutionErrorReason::IntentConflict => {
            WalletErrorReason::WALLET_ERROR_REASON_IDEMPOTENCY_CONFLICT
        }
        ExecutionErrorReason::Expired => WalletErrorReason::WALLET_ERROR_REASON_DELIVERY_EXPIRED,
        ExecutionErrorReason::Storage => WalletErrorReason::WALLET_ERROR_REASON_STORAGE_UNAVAILABLE,
    };
    let failure = pb::FlowExecutionFailure {
        reason: map_flow_execution_detail_reason(error.reason).into(),
        storage_reason: error
            .storage_reason
            .map(map_storage_detail_reason)
            .unwrap_or(pb::StorageErrorReason::STORAGE_ERROR_REASON_UNSPECIFIED)
            .into(),
    };
    wallet_error(coarse, failure.into())
}

/// Map presentation failures to the same reason on every binding surface.
#[must_use]
pub const fn map_presentation_execution_detail_reason(
    reason: PresentationExecutionErrorReason,
) -> pb::PresentationExecutionErrorReason {
    use pb::PresentationExecutionErrorReason as Wire;
    match reason {
        PresentationExecutionErrorReason::Flow(_) => Wire::PRESENTATION_EXECUTION_ERROR_REASON_FLOW,
        PresentationExecutionErrorReason::ExecutionRefused => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_EXECUTION_REFUSED
        }
        PresentationExecutionErrorReason::HolderDenied => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_HOLDER_DENIED
        }
        PresentationExecutionErrorReason::TransportUncertain => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_TRANSPORT_UNCERTAIN
        }
        PresentationExecutionErrorReason::AcceptanceBindingMismatch => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_ACCEPTANCE_BINDING_MISMATCH
        }
        PresentationExecutionErrorReason::AcceptanceRejected => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_ACCEPTANCE_REJECTED
        }
        PresentationExecutionErrorReason::ReconciliationJournalRejected => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_RECONCILIATION_JOURNAL_REJECTED
        }
        PresentationExecutionErrorReason::AuditRejected => {
            Wire::PRESENTATION_EXECUTION_ERROR_REASON_AUDIT_REJECTED
        }
        // The Rust enum is open for source compatibility. A future reason must
        // never be promoted into a known acceptance or retry decision.
        _ => Wire::PRESENTATION_EXECUTION_ERROR_REASON_UNSPECIFIED,
    }
}

/// Preserve the exact presentation reason and any original flow failure.
#[must_use]
pub fn presentation_execution_error_to_proto(
    reason: PresentationExecutionErrorReason,
) -> pb::WalletError {
    let coarse = match reason {
        PresentationExecutionErrorReason::Flow(flow) => map_flow_error_reason(flow),
        PresentationExecutionErrorReason::ExecutionRefused => {
            WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE
        }
        PresentationExecutionErrorReason::HolderDenied => {
            WalletErrorReason::WALLET_ERROR_REASON_USER_REJECTED
        }
        PresentationExecutionErrorReason::TransportUncertain => {
            WalletErrorReason::WALLET_ERROR_REASON_PRESENTATION_DELIVERY_UNCERTAIN
        }
        PresentationExecutionErrorReason::AcceptanceBindingMismatch
        | PresentationExecutionErrorReason::AcceptanceRejected => {
            WalletErrorReason::WALLET_ERROR_REASON_PRESENTATION_ACCEPTANCE_REJECTED
        }
        PresentationExecutionErrorReason::ReconciliationJournalRejected => {
            WalletErrorReason::WALLET_ERROR_REASON_STORAGE_UNAVAILABLE
        }
        PresentationExecutionErrorReason::AuditRejected => {
            WalletErrorReason::WALLET_ERROR_REASON_LOG_APPEND_REJECTED
        }
        _ => WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
    };
    let flow_reason = match reason {
        PresentationExecutionErrorReason::Flow(flow) => map_flow_detail_reason(flow),
        _ => pb::FlowErrorReason::FLOW_ERROR_REASON_UNSPECIFIED,
    };
    let failure = pb::PresentationExecutionFailure {
        reason: map_presentation_execution_detail_reason(reason).into(),
        flow_reason: flow_reason.into(),
    };
    wallet_error(coarse, failure.into())
}

/// Map receipt rejection without treating authentication and binding as equivalent.
#[must_use]
pub const fn map_qtsp_decision_receipt_detail_reason(
    reason: QtspDecisionReceiptErrorReason,
) -> pb::QtspDecisionReceiptErrorReason {
    use pb::QtspDecisionReceiptErrorReason as Wire;
    match reason {
        QtspDecisionReceiptErrorReason::InvalidDecision(_) => {
            Wire::QTSP_DECISION_RECEIPT_ERROR_REASON_INVALID_DECISION
        }
        QtspDecisionReceiptErrorReason::InvalidReceiptSize => {
            Wire::QTSP_DECISION_RECEIPT_ERROR_REASON_INVALID_RECEIPT_SIZE
        }
        QtspDecisionReceiptErrorReason::AuthenticationFailed => {
            Wire::QTSP_DECISION_RECEIPT_ERROR_REASON_AUTHENTICATION_FAILED
        }
        QtspDecisionReceiptErrorReason::BindingMismatch => {
            Wire::QTSP_DECISION_RECEIPT_ERROR_REASON_BINDING_MISMATCH
        }
        _ => Wire::QTSP_DECISION_RECEIPT_ERROR_REASON_UNSPECIFIED,
    }
}

/// Build the canonical receipt failure, including structural decision details.
#[must_use]
pub fn qtsp_decision_receipt_error_to_proto(
    reason: QtspDecisionReceiptErrorReason,
) -> pb::WalletError {
    let coarse = match reason {
        QtspDecisionReceiptErrorReason::InvalidDecision(log) => map_log_error_reason(log),
        QtspDecisionReceiptErrorReason::InvalidReceiptSize
        | QtspDecisionReceiptErrorReason::AuthenticationFailed
        | QtspDecisionReceiptErrorReason::BindingMismatch => {
            WalletErrorReason::WALLET_ERROR_REASON_INVALID_DECISION_RECEIPT
        }
        _ => WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
    };
    let log_reason = match reason {
        QtspDecisionReceiptErrorReason::InvalidDecision(log) => map_log_detail_reason(log),
        _ => pb::WalletLogErrorReason::WALLET_LOG_ERROR_REASON_UNSPECIFIED,
    };
    let failure = pb::QtspDecisionReceiptFailure {
        reason: map_qtsp_decision_receipt_detail_reason(reason).into(),
        log_reason: log_reason.into(),
    };
    wallet_error(coarse, failure.into())
}
