// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bridge protected restart state to a lookup-only presentation handle.

use reallyme_wallet_lifecycle::{WalletExecutionAuthorization, WalletExecutionErrorReason};
use reallyme_wallet_storage::{
    encode_presentation_reconciliation, PresentationReconciliation,
    PresentationReconciliationJournal,
};
use reallyme_wallet_types::{NonEmptyIdentifier, TransactionLogEntry};

use super::{
    refused, PendingPresentation, PresentationExecutionError, PresentationExecutionErrorReason,
    PresentationExecutionResult,
};

pub(super) fn reserve(
    journal: &dyn PresentationReconciliationJournal,
    authorization: &WalletExecutionAuthorization,
    endpoint: &str,
    entry: &TransactionLogEntry,
) -> PresentationExecutionResult<()> {
    let encoded = encode_presentation_reconciliation(authorization, endpoint, entry)
        .map_err(|_| rejected())?;
    journal
        .reserve_before_dispatch(authorization, &encoded)
        .map_err(|error| match error.reason {
            WalletExecutionErrorReason::Unavailable => rejected(),
            WalletExecutionErrorReason::InvalidBinding
            | WalletExecutionErrorReason::StaleAuthority
            | WalletExecutionErrorReason::Replay => refused(),
        })
}

impl PendingPresentation {
    /// Restore a lookup-only handle from an authenticated journal entry.
    ///
    /// The journal owner must authenticate and decrypt the bytes against the
    /// expected Wallet Unit and operation ID before calling this method. The
    /// record has no presentation response body, so recovery cannot resend it.
    pub fn restore_from_journal(
        wallet: &NonEmptyIdentifier,
        operation_id: &[u8; 32],
        authenticated_record: &[u8],
    ) -> PresentationExecutionResult<Self> {
        let (authorization, endpoint, entry) =
            PresentationReconciliation::decode_bound(wallet, operation_id, authenticated_record)
                .map_err(|_| rejected())?
                .into_parts();
        Ok(Self {
            entry,
            authorization,
            endpoint,
        })
    }
}

const fn rejected() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::ReconciliationJournalRejected)
}
