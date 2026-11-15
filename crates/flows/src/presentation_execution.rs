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
use reallyme_wallet_log::chain_transaction_log_entry;
use reallyme_wallet_storage::{StorageErrorReason, TransactionLogStore};
use reallyme_wallet_types::{
    ConsentCapture, ConsentScope, DisclosedAttribute, NonEmptyIdentifier, TransactionLogEntry,
    TransactionLogEntryId, TransactionPurpose, UnixTimestamp,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    advance::authorize_response_at_scope, state::PresentationStep, FlowErrorReason, FlowResult,
    PresentationState,
};

#[path = "presentation_execution_error.rs"]
mod error;

pub use error::{
    PresentationExecutionError, PresentationExecutionErrorReason, PresentationExecutionResult,
};

const PRESENTATION_AUDIT_DOMAIN: &[u8] = b"reallyme.wallet/presentation-audit/v1";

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
    let captured =
        capture_prepared_consent(prepared, decision, clock, store).map_err(|_| refused())?;
    state
        .record_captured_consent(captured)
        .map_err(PresentationExecutionError::from)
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
    let input = wallet_execution_input_commitment(&[
        disclosure.record().request_digest.as_slice(),
        endpoint.as_bytes(),
        body.as_slice(),
    ])
    .map_err(|_| refused())?;
    let audit_digest = wallet_execution_input_commitment(&[
        PRESENTATION_AUDIT_DOMAIN,
        generation.wallet.as_str().as_bytes(),
        &operation_id,
    ])
    .map_err(|_| refused())?;
    let audit_id =
        TransactionLogEntryId::new(reallyme_codec::base64url::bytes_to_base64url(&audit_digest))
            .map_err(|_| refused())?;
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
            fence,
            clock,
            captured_at,
            self.disclosure.valid_until(),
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

fn dispatch_and_record<T>(
    mut pending: PendingPresentation,
    fence: &dyn WalletExecutionFence,
    clock: &dyn TrustedConsentClock,
    captured_at: UnixTimestamp,
    valid_until: UnixTimestamp,
    transport: impl FnOnce(&WalletExecutionAuthorization, &str) -> PresentationExecutionResult<T>,
) -> PresentationExecutionResult<PresentationDispatch<T>> {
    let (output, sent_at) = dispatch_at_generation(
        fence,
        &pending.authorization,
        clock,
        captured_at,
        valid_until,
        || Ok(transport(&pending.authorization, &pending.endpoint)),
    )?;
    pending.entry.occurred_at = sent_at;
    Ok(match output {
        Ok(output) => PresentationDispatch::Accepted(DispatchedPresentation {
            output,
            entry: pending.entry,
            authorization: pending.authorization,
            audited: false,
        }),
        Err(error) => PresentationDispatch::Uncertain(pending, error),
    })
}

/// Authenticated terminal acceptance returned by the configured peer lookup.
pub struct ConfirmedPresentation<T: ZeroizeOnDrop> {
    operation_id: Zeroizing<[u8; 32]>,
    input_commitment: Zeroizing<[u8; 32]>,
    output: T,
}

// The bindings and the host-owned result zeroize independently.
impl<T: ZeroizeOnDrop> ZeroizeOnDrop for ConfirmedPresentation<T> {}

impl<T: ZeroizeOnDrop> ConfirmedPresentation<T> {
    /// Return the exact operation, input commitment, and result authenticated by the peer.
    #[must_use]
    pub fn new(operation_id: [u8; 32], input_commitment: [u8; 32], output: T) -> Self {
        Self {
            operation_id: Zeroizing::new(operation_id),
            input_commitment: Zeroizing::new(input_commitment),
            output,
        }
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
        if !acceptance_matches(
            self.authorization.operation_id(),
            self.authorization.input_commitment(),
            &receipt.operation_id,
            &receipt.input_commitment,
        ) {
            return Err(PresentationExecutionError::new(
                PresentationExecutionErrorReason::AcceptanceBindingMismatch,
            ));
        }
        append_audit(&self.entry, store)?;
        fence
            .finish_execution(&self.authorization)
            .map_err(|_| audit_rejected())?;
        Ok(Some(receipt.output))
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
mod proofs {
    use super::acceptance_matches;

    #[kani::proof]
    #[kani::unwind(34)]
    fn acceptance_requires_exact_operation_and_input() {
        let (expected_operation, expected_input): ([u8; 32], [u8; 32]) = kani::any();
        let (actual_operation, actual_input): ([u8; 32], [u8; 32]) = kani::any();
        let operation_matches = expected_operation == actual_operation;
        let input_matches = expected_input == actual_input;
        let accepted = acceptance_matches(
            &expected_operation,
            &expected_input,
            &actual_operation,
            &actual_input,
        );
        assert_eq!(accepted, operation_matches && input_matches);
        kani::cover!(accepted);
        kani::cover!(operation_matches && !input_matches);
        kani::cover!(!operation_matches && input_matches);
    }
}

fn dispatch_at_generation<T>(
    fence: &dyn WalletExecutionFence,
    authorization: &WalletExecutionAuthorization,
    clock: &dyn TrustedConsentClock,
    captured_at: UnixTimestamp,
    valid_until: UnixTimestamp,
    dispatch: impl FnOnce() -> PresentationExecutionResult<T>,
) -> PresentationExecutionResult<(T, UnixTimestamp)> {
    let checked_at = clock.now();
    if checked_at < captured_at || checked_at >= valid_until {
        return Err(expired());
    }
    fence
        .reserve_execution(authorization)
        .map_err(|_| refused())?;
    let sent_at = clock.now();
    if sent_at < checked_at || sent_at >= valid_until {
        // No transport ran, so the authority can resolve this reservation.
        fence
            .finish_execution(authorization)
            .map_err(|_| refused())?;
        return Err(expired());
    }
    let output = dispatch()?;
    Ok((output, sent_at))
}

/// A successful dispatch and its fixed user-visible audit metadata.
pub struct DispatchedPresentation<T> {
    output: T,
    entry: TransactionLogEntry,
    authorization: WalletExecutionAuthorization,
    audited: bool,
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

fn append_audit(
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

const fn audit_rejected() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::AuditRejected)
}

const fn expired() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::Flow(
        FlowErrorReason::PresentationConsentExpired,
    ))
}

const fn refused() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::ExecutionRefused)
}

#[cfg(test)]
#[path = "presentation_execution_tests.rs"]
mod tests;
