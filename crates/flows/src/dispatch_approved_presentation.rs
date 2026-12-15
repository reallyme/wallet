// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dispatch an approved presentation and reconcile uncertain acceptance.

use reallyme_wallet_lifecycle::{WalletExecutionAuthorization, WalletExecutionFence};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::presentation_invocation::encode_presentation_invocation_completion;
use reallyme_wallet_storage::{PresentationCompletionStore, TransactionLogStore};
use reallyme_wallet_types::{NonEmptyIdentifier, TransactionLogEntryId};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{ApprovedPresentationInvocation, Binding};
use crate::presentation_execution::{
    refused, ConfirmedPresentation, DispatchedPresentation, PendingPresentation,
    PresentationAcceptanceLookup, PresentationDispatch, PresentationExecutionError,
    PresentationExecutionResult, PresentationReservation,
};

impl<'a> ApprovedPresentationInvocation<'a> {
    /// Reserve and send exactly the prepared response while its approval is live.
    ///
    /// Accept a terminal verifier response only when it authenticates the
    /// original submission. Uncertain delivery retains its lookup-only path.
    pub fn dispatch(
        self,
        transport: impl FnOnce(
            &WalletExecutionAuthorization,
            &str,
            &[u8],
            &Binding,
        ) -> PresentationExecutionResult<ConfirmedPresentation<()>>,
    ) -> PresentationExecutionResult<PresentationInvocationDispatch<'a>> {
        let dispatched = self.post.dispatch_reserved(
            PresentationReservation::Recoverable(self.journal),
            self.clock,
            |authorization, now| {
                self.authority
                    .authorize_dispatch(
                        authorization,
                        self.verified_request,
                        &self.challenge,
                        self.action_index,
                        now,
                    )
                    .map(Some)
            },
            |authorization, endpoint, body| {
                transport(authorization, endpoint, body, &self.binding)?
                    .into_output_for(authorization)
            },
        )?;
        match dispatched {
            PresentationDispatch::Accepted(receipt) => Ok(
                PresentationInvocationDispatch::Accepted(PresentationInvocationReceipt {
                    receipt,
                    fence: self.journal,
                }),
            ),
            PresentationDispatch::Uncertain(pending, error) => {
                Ok(PresentationInvocationDispatch::Uncertain(
                    PendingPresentationInvocation(pending),
                    error,
                ))
            }
        }
    }
}

/// Outcome of attempting the authorized dispatch.
pub enum PresentationInvocationDispatch<'a> {
    /// Accepted by the verifier. Complete the audit before reporting success.
    Accepted(PresentationInvocationReceipt<'a>),
    /// Acceptance is unknown. Only reconciliation of the original submission is allowed.
    Uncertain(PendingPresentationInvocation, PresentationExecutionError),
}

/// Accepted submission held until the user-visible audit and fence are complete.
pub struct PresentationInvocationReceipt<'a> {
    receipt: DispatchedPresentation<()>,
    fence: &'a dyn WalletExecutionFence,
}

impl ZeroizeOnDrop for PresentationInvocationReceipt<'_> {}

impl PresentationInvocationReceipt<'_> {
    /// Require a single durable transaction from the original reservation owner.
    pub fn complete_atomically(
        &mut self,
        store: &dyn PresentationCompletionStore,
    ) -> PresentationExecutionResult<Zeroizing<Vec<u8>>> {
        self.receipt.complete_atomically(store)?;
        completed(&self.receipt.entry.id)
    }

    /// Commit or retry the exact audit and return the generated terminal result.
    ///
    /// The transaction log must belong to the original Wallet Unit.
    pub fn complete(
        &mut self,
        audit: &mut dyn TransactionLogStore,
    ) -> PresentationExecutionResult<Zeroizing<Vec<u8>>> {
        self.receipt.complete_audit(self.fence, audit)?;
        completed(&self.receipt.entry.id)
    }
}

/// Lookup-only continuation for a dispatch that may already have been accepted.
pub struct PendingPresentationInvocation(PendingPresentation);

impl ZeroizeOnDrop for PendingPresentationInvocation {}

impl PendingPresentationInvocation {
    /// Restore only from protected bytes authenticated for this Wallet Unit and operation.
    pub fn restore_from_journal(
        wallet: &NonEmptyIdentifier,
        operation_id: &Binding,
        authenticated_record: &[u8],
    ) -> PresentationExecutionResult<Self> {
        PendingPresentation::restore_from_journal(wallet, operation_id, authenticated_record)
            .map(Self)
    }

    /// Reconcile acceptance through the original atomic completion owner.
    pub fn reconcile_atomically<T: ZeroizeOnDrop>(
        &self,
        lookup: &mut dyn PresentationAcceptanceLookup<T>,
        store: &dyn PresentationCompletionStore,
    ) -> PresentationExecutionResult<Option<Zeroizing<Vec<u8>>>> {
        let result = self.0.reconcile_atomically(lookup, store)?;
        result.map(|_| completed(&self.0.entry.id)).transpose()
    }

    /// Return the original completion after authenticated acceptance and durable audit.
    ///
    /// Use the same Wallet Unit's fence and transaction log. A missing acceptance
    /// returns no result and the continuation can be retried through lookup.
    pub fn reconcile<T: ZeroizeOnDrop>(
        &self,
        lookup: &mut dyn PresentationAcceptanceLookup<T>,
        fence: &dyn WalletExecutionFence,
        audit: &mut dyn TransactionLogStore,
    ) -> PresentationExecutionResult<Option<Zeroizing<Vec<u8>>>> {
        let result = self.0.reconcile(lookup, fence, audit)?;
        result.map(|_| completed(&self.0.entry.id)).transpose()
    }
}

fn completed(id: &TransactionLogEntryId) -> PresentationExecutionResult<Zeroizing<Vec<u8>>> {
    encode_presentation_invocation_completion(&pb::CompletePresentationInvocationResult {
        transaction_log_entry_id: id.as_str().to_owned().into(),
    })
    .map_err(|_| refused())
}
