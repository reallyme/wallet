// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

use crate::{FlowError, FlowErrorReason};

/// Result of an authority-bound presentation operation.
pub type PresentationExecutionResult<T> = Result<T, PresentationExecutionError>;

/// Failure to prepare, dispatch, or complete the audit for a fenced presentation.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("fenced presentation failed: {reason}")]
pub struct PresentationExecutionError {
    /// Stable failure reason.
    pub reason: PresentationExecutionErrorReason,
}

impl PresentationExecutionError {
    /// Report a stable failure from a Wallet flow, transport, or acceptance lookup.
    #[must_use]
    pub const fn new(reason: PresentationExecutionErrorReason) -> Self {
        Self { reason }
    }
}

impl From<FlowError> for PresentationExecutionError {
    fn from(error: FlowError) -> Self {
        Self::new(PresentationExecutionErrorReason::Flow(error.reason))
    }
}

/// Distinguish flow validation, execution refusal, and audit failure for retry decisions.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PresentationExecutionErrorReason {
    /// The underlying consent or protocol flow returned a typed failure.
    #[error("{0}")]
    Flow(FlowErrorReason),
    /// The execution prerequisites could not be confirmed.
    #[error("presentation_execution_refused")]
    ExecutionRefused,
    /// The holder rejected the pending consent challenge.
    #[error("presentation_holder_denied")]
    HolderDenied,
    /// Transport could not confirm whether the original submission was accepted.
    #[error("presentation_transport_uncertain")]
    TransportUncertain,
    /// The peer authenticated acceptance for a different operation or submission.
    #[error("presentation_acceptance_binding_mismatch")]
    AcceptanceBindingMismatch,
    /// The configured acceptance lookup failed to authenticate or decode the response.
    #[error("presentation_acceptance_rejected")]
    AcceptanceRejected,
    /// The protected restart journal could not be committed or restored.
    #[error("presentation_reconciliation_journal_rejected")]
    ReconciliationJournalRejected,
    /// Completion of the durable audit or reservation could not be confirmed.
    #[error("presentation_audit_rejected")]
    AuditRejected,
}
