// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Commit the exact accepted presentation before completing its reservation.

use reallyme_wallet_lifecycle::{
    wallet_execution_input_commitment, WalletExecutionAuthorization, WalletExecutionFence,
};
use reallyme_wallet_log::chain_transaction_log_entry;
use reallyme_wallet_storage::{StorageErrorReason, TransactionLogStore};
use reallyme_wallet_types::{NonEmptyIdentifier, TransactionLogEntry, TransactionLogEntryId};
use zeroize::Zeroizing;

use super::{
    refused, PresentationExecutionError, PresentationExecutionErrorReason,
    PresentationExecutionResult,
};

/// A successful dispatch and its fixed user-visible audit metadata.
pub struct DispatchedPresentation<T> {
    pub(super) output: T,
    pub(super) entry: TransactionLogEntry,
    pub(super) authorization: WalletExecutionAuthorization,
    pub(super) audited: bool,
}

impl<T> DispatchedPresentation<T> {
    /// Return the terminal result after the matching audit record is durable.
    pub fn output(&self) -> PresentationExecutionResult<&T> {
        if !self.audited {
            return Err(audit_rejected());
        }
        Ok(&self.output)
    }

    /// Append the exact accepted presentation and finish its execution reservation.
    ///
    /// Only a confirmed dispatch creates this receipt. A lost append response can be retried
    /// with the same receipt and identity, even after other log entries have been appended.
    pub fn complete_audit(
        &mut self,
        fence: &dyn WalletExecutionFence,
        store: &mut dyn TransactionLogStore,
    ) -> PresentationExecutionResult<()> {
        append_audit(&self.entry, store)?;
        fence
            .finish_execution(&self.authorization)
            .map_err(|_| audit_rejected())?;
        self.audited = true;
        Ok(())
    }
}

pub(super) fn append_audit(
    entry: &TransactionLogEntry,
    store: &mut dyn TransactionLogStore,
) -> PresentationExecutionResult<()> {
    match store.get_transaction_log_entry(&entry.id) {
        Ok(existing) => return require_same_audit(entry, &existing),
        Err(error) if error.reason == StorageErrorReason::RecordNotFound => {}
        Err(_) => return Err(audit_rejected()),
    }
    let (sequence, hash) = store.transaction_log_head().map_err(|_| audit_rejected())?;
    let next = sequence.checked_add(1).ok_or_else(audit_rejected)?;
    let chained =
        chain_transaction_log_entry(entry.clone(), next, hash).map_err(|_| audit_rejected())?;
    if store.append_transaction_log_entry(chained).is_ok() {
        return Ok(());
    }
    let existing = store
        .get_transaction_log_entry(&entry.id)
        .map_err(|_| audit_rejected())?;
    require_same_audit(entry, &existing)
}

fn require_same_audit(
    expected: &TransactionLogEntry,
    actual: &TransactionLogEntry,
) -> PresentationExecutionResult<()> {
    if expected.id != actual.id
        || expected.purpose != actual.purpose
        || expected.relying_party_id != actual.relying_party_id
        || expected.disclosed_attributes != actual.disclosed_attributes
        || expected.occurred_at != actual.occurred_at
    {
        return Err(audit_rejected());
    }
    reallyme_wallet_log::validate_transaction_log_entry(actual).map_err(|_| audit_rejected())
}

pub(super) const fn audit_rejected() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::AuditRejected)
}

const PRESENTATION_AUDIT_DOMAIN: &[u8] = b"reallyme.wallet/presentation-audit/v1";

pub(super) fn presentation_audit_id(
    wallet: &NonEmptyIdentifier,
    operation_id: &[u8; 32],
) -> PresentationExecutionResult<TransactionLogEntryId> {
    let audit_digest = Zeroizing::new(
        wallet_execution_input_commitment(&[
            PRESENTATION_AUDIT_DOMAIN,
            wallet.as_str().as_bytes(),
            operation_id,
        ])
        .map_err(|_| refused())?,
    );
    TransactionLogEntryId::new(reallyme_codec::base64url::bytes_to_base64url(
        audit_digest.as_slice(),
    ))
    .map_err(|_| refused())
}
