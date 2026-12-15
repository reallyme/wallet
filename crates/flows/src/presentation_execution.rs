// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dispatch and audit one presentation under the lifecycle generation captured before consent.

use reallyme_openid4vp_types::ResponseMode;
use reallyme_openid4vp_wallet::{VerifiedWalletRequest, WalletAuthorizationRequest};
use reallyme_wallet_consent::{
    capture_prepared_consent, AuthorizedDisclosure, ConsentCaptureStore, PreparedConsentRequest,
    TrustedConsentClock,
};
use reallyme_wallet_lifecycle::{
    wallet_execution_input_commitment, WalletExecutionAuthorization, WalletExecutionFence,
    WalletExecutionGeneration, WalletExecutionKind,
};
pub use reallyme_wallet_storage::PresentationReconciliationJournal;
use reallyme_wallet_storage::TransactionLogStore;
use reallyme_wallet_types::{
    ConsentCapture, ConsentScope, DisclosedAttribute, NonEmptyIdentifier, TransactionLogEntry,
    TransactionLogEntryId, TransactionPurpose, UnixTimestamp, CONSENT_REQUEST_DIGEST_BYTES,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    advance::authorize_response_at_scope, state::PresentationStep, FlowResult, PresentationState,
};

#[path = "dispatch_presentation.rs"]
mod dispatch;
use dispatch::{dispatch_and_record, PresentationReservation};

#[path = "append_presentation_audit.rs"]
mod audit;
pub use audit::DispatchedPresentation;
use audit::{append_audit, audit_rejected, presentation_audit_id};

#[path = "presentation_execution_error.rs"]
mod error;
#[path = "presentation_reconciliation_journal.rs"]
mod journal;

pub use error::{
    PresentationExecutionError, PresentationExecutionErrorReason, PresentationExecutionResult,
};

#[path = "invoke_presentation.rs"]
mod invocation;
pub use invocation::{
    begin_presentation_invocation, ApprovedPresentationInvocation, PendingPresentationInvocation,
    PresentationInvocation, PresentationInvocationAuthority, PresentationInvocationDispatch,
    PresentationInvocationReceipt, PresentationRecordApproval, PresentationRecordAuthority,
};

/// Commit the actual invocation submission for verifier acknowledgement.
/// The verifier uses the authenticated request's consent transcript digest,
/// its exact configured response URI, and the verified request body as received.
/// The transport supplies only the opaque Wallet invocation binding.
pub fn presentation_invocation_input_commitment(
    request_digest: &[u8; CONSENT_REQUEST_DIGEST_BYTES],
    response_uri: &str,
    body: &[u8],
    invocation_binding: &[u8; 32],
) -> PresentationExecutionResult<[u8; 32]> {
    if response_uri.is_empty() || body.is_empty() {
        return Err(refused());
    }
    wallet_execution_input_commitment(&[
        request_digest,
        response_uri.as_bytes(),
        body,
        invocation_binding,
    ])
    .map_err(|_| refused())
}

#[derive(PartialEq, Eq, ZeroizeOnDrop)]
pub(crate) struct PresentationGeneration {
    wallet: NonEmptyIdentifier,
    generation: WalletExecutionGeneration,
}

/// Start a presentation with the authoritative generation fixed before consent.
pub fn begin_fenced_presentation(
    wallet: NonEmptyIdentifier,
    fence: &dyn WalletExecutionFence,
) -> PresentationExecutionResult<PresentationState> {
    let generation = fence
        .execution_generation(&wallet, WalletExecutionKind::Presentation)
        .map_err(|_| refused())?;
    Ok(PresentationState(
        PresentationStep::RequestReceived,
        Some(PresentationGeneration { wallet, generation }),
    ))
}

/// Capture consent under the generation fixed at the start of this presentation.
///
/// Consume the prepared decision through the ordinary durable nonce claim.
/// The fenced flow accepts consent only through this transition so a captured
/// authorization cannot be moved to a fresh generation.
pub fn capture_fenced_presentation_consent(
    state: PresentationState,
    fence: &dyn WalletExecutionFence,
    prepared: PreparedConsentRequest,
    decision: ConsentCapture,
    clock: &dyn TrustedConsentClock,
    store: &mut dyn ConsentCaptureStore,
) -> PresentationExecutionResult<PresentationState> {
    validate_presentation_generation(&state, fence)?;
    let captured =
        capture_prepared_consent(prepared, decision, clock, store).map_err(|_| refused())?;
    state
        .record_captured_consent(captured)
        .map_err(PresentationExecutionError::from)
}

fn validate_presentation_generation(
    state: &PresentationState,
    fence: &dyn WalletExecutionFence,
) -> PresentationExecutionResult<()> {
    let generation = state.1.as_ref().ok_or_else(refused)?;
    if !matches!(state.0, PresentationStep::Matched) {
        return Err(refused());
    }
    let current = fence
        .execution_generation(&generation.wallet, WalletExecutionKind::Presentation)
        .map_err(|_| refused())?;
    if current != generation.generation {
        return Err(refused());
    }
    Ok(())
}

/// A one-use direct-post response with its exact recipient, body, and prior approval.
pub struct FencedDirectPost {
    authorization: WalletExecutionAuthorization,
    disclosure: AuthorizedDisclosure,
    endpoint: Zeroizing<String>,
    body: Zeroizing<Vec<u8>>,
    audit_id: TransactionLogEntryId,
}

/// Authorize final disclosure and prepare the exact direct-post dispatch.
///
/// The encoder must produce the protocol response covered by the verified request and approved
/// disclosure. The endpoint comes from that verified request. The authorization inherits the
/// generation fixed before consent, even if signing or encoding took place later.
pub fn prepare_fenced_direct_post(
    state: PresentationState,
    request: &VerifiedWalletRequest,
    disclosed_scope: ConsentScope,
    clock: &dyn TrustedConsentClock,
    operation_id: [u8; 32],
    encode: impl FnOnce(&AuthorizedDisclosure) -> FlowResult<Zeroizing<Vec<u8>>>,
) -> PresentationExecutionResult<FencedDirectPost> {
    prepare_bound_direct_post(
        state,
        request,
        disclosed_scope,
        clock,
        operation_id,
        None,
        encode,
    )
}

fn prepare_bound_direct_post(
    state: PresentationState,
    request: &VerifiedWalletRequest,
    disclosed_scope: ConsentScope,
    clock: &dyn TrustedConsentClock,
    operation_id: [u8; 32],
    invocation_binding: Option<&[u8; 32]>,
    encode: impl FnOnce(&AuthorizedDisclosure) -> FlowResult<Zeroizing<Vec<u8>>>,
) -> PresentationExecutionResult<FencedDirectPost> {
    if !matches!(
        request.request().response_mode,
        Some(ResponseMode::DirectPost | ResponseMode::DirectPostJwt)
    ) {
        return Err(refused());
    }
    if state.1.is_none() {
        return Err(refused());
    }
    let endpoint = request
        .request()
        .response_uri
        .as_ref()
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.clone()))
        .ok_or_else(refused)?;
    let state = authorize_response_at_scope(state, request, disclosed_scope, clock)?;
    let PresentationState(
        PresentationStep::ResponseReady {
            authorization: disclosure,
        },
        Some(generation),
    ) = state
    else {
        return Err(refused());
    };
    let body = encode(&disclosure)?;
    if body.is_empty() {
        return Err(refused());
    }
    let request_digest = &disclosure.record().request_digest;
    let input = match invocation_binding {
        Some(binding) => presentation_invocation_input_commitment(
            request_digest,
            &endpoint,
            body.as_slice(),
            binding,
        )?,
        None => wallet_execution_input_commitment(&[
            request_digest,
            endpoint.as_bytes(),
            body.as_slice(),
        ])
        .map_err(|_| refused())?,
    };
    let audit_id = presentation_audit_id(&generation.wallet, &operation_id)?;
    let authorization = WalletExecutionAuthorization::new(
        generation.wallet.clone(),
        generation.generation,
        WalletExecutionKind::Presentation,
        operation_id,
        input,
    )
    .map_err(|_| refused())?;
    Ok(FencedDirectPost {
        authorization,
        disclosure,
        endpoint,
        body,
        audit_id,
    })
}

// Each field that owns authorization or response material wipes it on drop.
impl ZeroizeOnDrop for FencedDirectPost {}

impl FencedDirectPost {
    /// Dispatch only after durable execution reservation at the authoritative generation.
    ///
    /// Return success from the transport only when the exact request is terminal and accepted.
    /// Transport errors leave the durable reservation unresolved for authoritative reconciliation.
    /// An accepted response holds the reservation until its audit record is committed.
    pub fn dispatch<T>(
        self,
        fence: &dyn WalletExecutionFence,
        clock: &dyn TrustedConsentClock,
        transport: impl FnOnce(&str, &[u8]) -> FlowResult<T>,
    ) -> PresentationExecutionResult<DispatchedPresentation<T>> {
        match self.dispatch_reconcilable(fence, clock, |_, endpoint, body| {
            transport(endpoint, body).map_err(PresentationExecutionError::from)
        })? {
            PresentationDispatch::Accepted(receipt) => Ok(receipt),
            PresentationDispatch::Uncertain(_, error) => Err(error),
        }
    }

    /// Dispatch once with a stable identifier the authenticated peer can look up later.
    ///
    /// An uncertain transport result returns the original audit metadata and exact reservation.
    /// Use it only for lookup and audit completion. The handle cannot send the response again.
    pub fn dispatch_reconcilable<T>(
        self,
        fence: &dyn WalletExecutionFence,
        clock: &dyn TrustedConsentClock,
        transport: impl FnOnce(
            &WalletExecutionAuthorization,
            &str,
            &[u8],
        ) -> PresentationExecutionResult<T>,
    ) -> PresentationExecutionResult<PresentationDispatch<T>> {
        self.dispatch_reserved(
            PresentationReservation::Fenced(fence),
            clock,
            |_, _| Ok(None),
            transport,
        )
    }

    /// Commit recovery context to protected storage before sending the response.
    ///
    /// The transport must return success only for terminal acceptance of the
    /// exact submission.
    ///
    /// Keep the journal entry until both the audit append and reservation completion
    /// are durable. After a restart, use it with [PendingPresentation::restore_from_journal]
    /// and an authenticated, read-only acceptance lookup.
    ///
    /// The same authority commits the reservation and journal together. A lost
    /// commit acknowledgement must be recovered through lookup.
    pub fn dispatch_with_recovery_journal<T>(
        self,
        clock: &dyn TrustedConsentClock,
        journal: &dyn PresentationReconciliationJournal,
        transport: impl FnOnce(
            &WalletExecutionAuthorization,
            &str,
            &[u8],
        ) -> PresentationExecutionResult<T>,
    ) -> PresentationExecutionResult<PresentationDispatch<T>> {
        self.dispatch_reserved(
            PresentationReservation::Recoverable(journal),
            clock,
            |_, _| Ok(None),
            transport,
        )
    }

    fn dispatch_reserved<T>(
        self,
        reservation: PresentationReservation<'_>,
        clock: &dyn TrustedConsentClock,
        authorize: impl FnOnce(
            &WalletExecutionAuthorization,
            UnixTimestamp,
        ) -> PresentationExecutionResult<Option<UnixTimestamp>>,
        transport: impl FnOnce(
            &WalletExecutionAuthorization,
            &str,
            &[u8],
        ) -> PresentationExecutionResult<T>,
    ) -> PresentationExecutionResult<PresentationDispatch<T>> {
        let scope = self.disclosure.disclosed_scope();
        let mut disclosed_attributes = Vec::new();
        disclosed_attributes
            .try_reserve_exact(scope.attributes.len())
            .map_err(|_| refused())?;
        disclosed_attributes.extend(
            scope
                .attributes
                .iter()
                .cloned()
                .map(|name| DisclosedAttribute { name }),
        );
        let captured_at = self.disclosure.record().captured_at;
        let entry = TransactionLogEntry {
            id: self.audit_id.clone(),
            purpose: TransactionPurpose::Presentation,
            relying_party_id: Some(self.disclosure.record().relying_party_id.clone()),
            disclosed_attributes,
            occurred_at: captured_at,
            sequence: 0,
            previous_entry_hash: [0; 32],
            entry_hash: [0; 32],
        };
        dispatch_and_record(
            PendingPresentation {
                entry,
                authorization: self.authorization,
                endpoint: self.endpoint,
            },
            reservation,
            clock,
            captured_at..self.disclosure.valid_until(),
            authorize,
            |authorization, endpoint| transport(authorization, endpoint, &self.body),
        )
    }

    /// Borrow the exact reservation identity for a trusted reconciliation owner.
    #[must_use]
    pub const fn execution_authorization(&self) -> &WalletExecutionAuthorization {
        &self.authorization
    }
}

/// Result after a transport invocation has been attempted under a durable reservation.
pub enum PresentationDispatch<T> {
    /// The transport confirmed acceptance and the audit can now be committed.
    Accepted(DispatchedPresentation<T>),
    /// Delivery could not be determined. The only follow-up is authenticated lookup.
    Uncertain(PendingPresentation, PresentationExecutionError),
}

/// Original dispatch context retained by the host while awaiting reconciliation.
pub struct PendingPresentation {
    entry: TransactionLogEntry,
    authorization: WalletExecutionAuthorization,
    endpoint: Zeroizing<String>,
}

// All owned fields have their own drop-time zeroization.
impl ZeroizeOnDrop for PendingPresentation {}

/// Authenticated terminal acceptance returned by the configured verifier transport.
pub struct ConfirmedPresentation<T: ZeroizeOnDrop> {
    operation_id: Zeroizing<[u8; 32]>,
    input_commitment: Zeroizing<[u8; 32]>,
    output: T,
}

// The bindings and the host-owned result zeroize independently.
impl<T: ZeroizeOnDrop> ZeroizeOnDrop for ConfirmedPresentation<T> {}

impl<T: ZeroizeOnDrop> ConfirmedPresentation<T> {
    /// Construct a receipt after authenticating the verifier's terminal acceptance.
    /// Obtain both bindings from the authenticated receipt.
    #[must_use]
    pub fn new(operation_id: [u8; 32], input_commitment: [u8; 32], output: T) -> Self {
        Self {
            operation_id: Zeroizing::new(operation_id),
            input_commitment: Zeroizing::new(input_commitment),
            output,
        }
    }

    fn into_output_for(
        self,
        authorization: &WalletExecutionAuthorization,
    ) -> PresentationExecutionResult<T> {
        if !acceptance_matches(
            authorization.operation_id(),
            authorization.input_commitment(),
            &self.operation_id,
            &self.input_commitment,
        ) {
            return Err(PresentationExecutionError::new(
                PresentationExecutionErrorReason::AcceptanceBindingMismatch,
            ));
        }
        Ok(self.output)
    }
}

/// Read-only status capability for the peer that accepted a presentation.
pub trait PresentationAcceptanceLookup<T: ZeroizeOnDrop> {
    /// Authenticate durable terminal acceptance from the peer bound to `endpoint`.
    ///
    /// Return `None` when the peer has no definitive acceptance. A transport or authentication
    /// failure can return a typed error. In either case the reservation stays unresolved.
    /// An implementation must never derive the returned binding from the lookup arguments
    /// or repeat the original submission.
    fn lookup_accepted(
        &mut self,
        endpoint: &str,
        authorization: &WalletExecutionAuthorization,
    ) -> PresentationExecutionResult<Option<ConfirmedPresentation<T>>>;
}

impl PendingPresentation {
    /// Reconcile the original attempt without sending the presentation again.
    ///
    /// A missing or mismatched receipt leaves the reservation unresolved. Success is
    /// released only after the exact original audit and the reservation completion commit.
    /// Callers can retry an unknown lookup or a lost audit acknowledgement with this handle.
    pub fn reconcile<T: ZeroizeOnDrop>(
        &self,
        lookup: &mut dyn PresentationAcceptanceLookup<T>,
        fence: &dyn WalletExecutionFence,
        store: &mut dyn TransactionLogStore,
    ) -> PresentationExecutionResult<Option<T>> {
        let Some(receipt) = lookup.lookup_accepted(&self.endpoint, &self.authorization)? else {
            return Ok(None);
        };
        let output = receipt.into_output_for(&self.authorization)?;
        append_audit(&self.entry, store)?;
        fence
            .finish_execution(&self.authorization)
            .map_err(|_| audit_rejected())?;
        Ok(Some(output))
    }
}

fn acceptance_matches(
    operation_id: &[u8; 32],
    input_commitment: &[u8; 32],
    accepted_operation: &[u8; 32],
    accepted_input: &[u8; 32],
) -> bool {
    operation_id == accepted_operation && input_commitment == accepted_input
}

#[cfg(kani)]
#[path = "presentation_acceptance_proof_tests.rs"]
mod proofs;

const fn refused() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::ExecutionRefused)
}

#[cfg(test)]
#[path = "presentation_execution_tests.rs"]
mod tests;
