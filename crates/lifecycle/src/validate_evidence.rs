// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate Wallet Unit lifecycle evidence records.

use reallyme_wallet_types::UnixTimestamp;

use crate::{
    LifecycleError, LifecycleErrorReason, LifecycleResult, WalletLifecycleEvent,
    WalletLifecycleEvidenceKind, WalletLifecycleEvidenceRecord, WalletLifecycleState,
};

/// Maximum digest length accepted for lifecycle evidence references.
pub const MAX_LIFECYCLE_EVIDENCE_DIGEST_LEN: usize = 128;

/// Validate a durable lifecycle evidence record before persistence.
pub fn validate_wallet_lifecycle_evidence_record(
    record: &WalletLifecycleEvidenceRecord,
) -> LifecycleResult<()> {
    validate_evidence_fields(record.kind, record.event, record.evidence_digest.len())
}

pub(super) struct TransitionBinding<'a, Identifier> {
    pub(super) wallet_id: &'a Identifier,
    pub(super) event: WalletLifecycleEvent,
    pub(super) updated_at: UnixTimestamp,
    pub(super) previous_updated_at: UnixTimestamp,
    pub(super) last_evidence_id: Option<&'a Identifier>,
    pub(super) previous_state: WalletLifecycleState,
}

pub(super) struct EvidenceBinding<'a, Identifier> {
    pub(super) wallet_id: &'a Identifier,
    pub(super) id: &'a Identifier,
    pub(super) event: WalletLifecycleEvent,
    pub(super) occurred_at: UnixTimestamp,
    pub(super) kind: WalletLifecycleEvidenceKind,
    pub(super) digest_len: usize,
}

pub(super) fn validate_transition_evidence<Identifier: Eq>(
    transition: TransitionBinding<'_, Identifier>,
    evidence: Option<EvidenceBinding<'_, Identifier>>,
) -> LifecycleResult<()> {
    // Trusted clocks may have second-level resolution. Distinct evidence
    // identifiers may share a timestamp. The store rejects earlier identifiers
    // across the complete history atomically with state replacement.
    if transition.updated_at < transition.previous_updated_at {
        return Err(LifecycleError::new(LifecycleErrorReason::ClockRollback));
    }
    let invalid = || LifecycleError::new(LifecycleErrorReason::InvalidEvidence);
    let evidence = evidence.ok_or_else(invalid)?;
    validate_evidence_fields(evidence.kind, evidence.event, evidence.digest_len)?;
    if evidence.wallet_id != transition.wallet_id
        || evidence.event != transition.event
        || evidence.occurred_at != transition.updated_at
        || transition.last_evidence_id == Some(evidence.id)
        || (transition.event == WalletLifecycleEvent::MarkFailed
            && failure_evidence_kind_for_state(transition.previous_state)
                .is_some_and(|kind| kind != evidence.kind))
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn failure_evidence_kind_for_state(
    state: WalletLifecycleState,
) -> Option<WalletLifecycleEvidenceKind> {
    match state {
        WalletLifecycleState::Provisioning => Some(WalletLifecycleEvidenceKind::Provisioning),
        WalletLifecycleState::RecoveryPending => Some(WalletLifecycleEvidenceKind::Recovery),
        WalletLifecycleState::MigrationPending => Some(WalletLifecycleEvidenceKind::Migration),
        WalletLifecycleState::WithdrawalPending => Some(WalletLifecycleEvidenceKind::Withdrawal),
        WalletLifecycleState::DeletionPending => Some(WalletLifecycleEvidenceKind::Deletion),
        _ => None,
    }
}

fn validate_evidence_fields(
    kind: WalletLifecycleEvidenceKind,
    event: WalletLifecycleEvent,
    digest_len: usize,
) -> LifecycleResult<()> {
    validate_evidence_kind_event(kind, event)?;
    validate_evidence_digest(digest_len)
}

fn validate_evidence_kind_event(
    kind: WalletLifecycleEvidenceKind,
    event: WalletLifecycleEvent,
) -> LifecycleResult<()> {
    let valid = matches!(
        (kind, event),
        (
            WalletLifecycleEvidenceKind::Provisioning,
            WalletLifecycleEvent::BeginProvisioning
                | WalletLifecycleEvent::CompleteProvisioning
                | WalletLifecycleEvent::MarkFailed
                | WalletLifecycleEvent::RetryProvisioning
        ) | (
            WalletLifecycleEvidenceKind::Backup,
            WalletLifecycleEvent::CompleteProvisioning | WalletLifecycleEvent::CompleteMigration
        ) | (
            WalletLifecycleEvidenceKind::Restore,
            WalletLifecycleEvent::BeginRecovery | WalletLifecycleEvent::CompleteRecovery
        ) | (
            WalletLifecycleEvidenceKind::Recovery,
            WalletLifecycleEvent::BeginRecovery
                | WalletLifecycleEvent::CompleteRecovery
                | WalletLifecycleEvent::MarkFailed
        ) | (
            WalletLifecycleEvidenceKind::Migration,
            WalletLifecycleEvent::BeginMigration
                | WalletLifecycleEvent::CompleteMigration
                | WalletLifecycleEvent::MarkFailed
        ) | (
            WalletLifecycleEvidenceKind::PortabilityExport,
            WalletLifecycleEvent::BeginMigration | WalletLifecycleEvent::CompleteMigration
        ) | (
            WalletLifecycleEvidenceKind::PortabilityImport,
            WalletLifecycleEvent::BeginMigration | WalletLifecycleEvent::CompleteMigration
        ) | (
            WalletLifecycleEvidenceKind::Withdrawal,
            WalletLifecycleEvent::BeginWithdrawal
                | WalletLifecycleEvent::CompleteWithdrawal
                | WalletLifecycleEvent::MarkFailed
        ) | (
            WalletLifecycleEvidenceKind::Deletion,
            WalletLifecycleEvent::BeginDeletion
                | WalletLifecycleEvent::CompleteDeletion
                | WalletLifecycleEvent::MarkFailed
        ) | (
            WalletLifecycleEvidenceKind::Suspension,
            WalletLifecycleEvent::Suspend
        ) | (
            WalletLifecycleEvidenceKind::Reactivation,
            WalletLifecycleEvent::Reactivate
        )
    );

    if valid {
        Ok(())
    } else {
        Err(LifecycleError::new(LifecycleErrorReason::InvalidEvidence))
    }
}

fn validate_evidence_digest(digest_len: usize) -> LifecycleResult<()> {
    if digest_len == 0 {
        return Err(LifecycleError::new(
            LifecycleErrorReason::EvidenceDigestRequired,
        ));
    }
    if digest_len > MAX_LIFECYCLE_EVIDENCE_DIGEST_LEN {
        return Err(LifecycleError::new(
            LifecycleErrorReason::EvidenceDigestTooLarge,
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "validate_evidence_tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "transition_evidence_proof_tests.rs"]
mod proofs;
