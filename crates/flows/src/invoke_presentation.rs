// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet-owned continuation for a verified direct-post presentation.

use std::collections::BTreeSet;

use reallyme_openid4vp_types::ResponseMode;
use reallyme_openid4vp_wallet::{VerifiedWalletRequest, WalletAuthorizationRequest};
use reallyme_wallet_consent::{
    AuthorizedDisclosure, ConsentCaptureStore, PreparedConsentRequest, TrustedConsentClock,
};
use reallyme_wallet_lifecycle::{wallet_execution_input_commitment, WalletExecutionAuthorization};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::consent_request_to_proto;
use reallyme_wallet_proto_codec::presentation_invocation::{
    decode_presentation_invocation_decision, decode_presentation_invocation_input,
    encode_presentation_invocation_consent, PresentationInvocationDecision,
    PresentationInvocationInput, PresentationSelection, PRESENTATION_INVOCATION_BINDING_BYTES,
};
use reallyme_wallet_types::{
    ConsentAction, ConsentActionKind, ConsentCapture, ConsentDecision, ConsentDerivationMode,
    ConsentScope, NonEmptyIdentifier, UnixTimestamp,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{
    begin_fenced_presentation, capture_fenced_presentation_consent, prepare_bound_direct_post,
    refused, validate_presentation_generation, ConfirmedPresentation, FencedDirectPost,
    PresentationExecutionError, PresentationExecutionErrorReason, PresentationExecutionResult,
    PresentationReconciliationJournal,
};
use crate::{mark_presentation_matched, FlowResult, PresentationState};

#[path = "dispatch_approved_presentation.rs"]
mod dispatch;
pub use dispatch::{
    PendingPresentationInvocation, PresentationInvocationDispatch, PresentationInvocationReceipt,
};

#[path = "record_approved_presentation.rs"]
mod record;
pub use record::{PresentationRecordApproval, PresentationRecordAuthority};

const INVOCATION_DOMAIN: &[u8] = b"reallyme.wallet/presentation-invocation/v1";
type Binding = [u8; PRESENTATION_INVOCATION_BINDING_BYTES];

/// Host capabilities for the inventory, authenticated holder interaction, and OpenID response.
///
/// Implementations belong to a trusted Wallet installation. Bind every method to the
/// supplied Wallet Unit and use Wallet inventory and key services for authorization.
pub trait PresentationInvocationAuthority {
    /// Match the exact selected records and attributes to the verified request and policy.
    ///
    /// Confirm each record belongs to this Wallet Unit and can satisfy the specified
    /// query. Return the actual disclosure or derivation options for that selection.
    fn prepare_consent(
        &self,
        wallet: &NonEmptyIdentifier,
        request: &VerifiedWalletRequest,
        selection: &[PresentationSelection],
        now: UnixTimestamp,
    ) -> PresentationExecutionResult<PreparedConsentRequest>;

    /// Confirm that the authenticated holder approved this exact challenge and action.
    ///
    /// The supplied bytes are the generated consent envelope previously returned to
    /// the host. Implementations must bind the trusted holder interaction to those
    /// bytes and action index and consume any independent approval evidence.
    fn authenticate_holder(
        &self,
        wallet: &NonEmptyIdentifier,
        challenge: &[u8],
        action_index: u32,
    ) -> PresentationExecutionResult<()>;

    /// Reconfirm that the original holder approval still authorizes this effect.
    ///
    /// Called after the dispatch reservation and recovery journal are durable,
    /// immediately before transmission. Check current holder authority, recipient
    /// eligibility, and the policy in force for the same approved challenge and
    /// action. Reject withdrawn approval, reassignment, revoked or expired
    /// authority, and policy changes. Return the earliest exclusive expiry of
    /// the current approval and its authority. This check must not claim
    /// another approval or contact the verifier.
    fn authorize_dispatch(
        &self,
        authorization: &WalletExecutionAuthorization,
        request: &VerifiedWalletRequest,
        challenge: &[u8],
        action_index: u32,
        now: UnixTimestamp,
    ) -> PresentationExecutionResult<UnixTimestamp>;

    /// Recheck the selected records and their holder keys, then build the protocol response.
    ///
    /// Make only the disclosure allowed by the proof-bearing authorization. The provided
    /// selections are the original scoped inventory records, never fresh caller input.
    fn encode_authorized_response(
        &self,
        wallet: &NonEmptyIdentifier,
        request: &VerifiedWalletRequest,
        selection: &[PresentationSelection],
        disclosure: &AuthorizedDisclosure,
    ) -> FlowResult<Zeroizing<Vec<u8>>>;
}

/// Continuation owned by the Wallet process. The generated challenge is
/// inspectable, while only this handle can advance the fenced state.
pub struct PresentationInvocation<'a> {
    state: PresentationState,
    wallet: NonEmptyIdentifier,
    verified_request: &'a VerifiedWalletRequest,
    authority: &'a dyn PresentationInvocationAuthority,
    journal: &'a dyn PresentationReconciliationJournal,
    clock: &'a dyn TrustedConsentClock,
    prepared: PreparedConsentRequest,
    input: PresentationInvocationInput,
    challenge: Zeroizing<Vec<u8>>,
    binding: Zeroizing<Binding>,
}

impl ZeroizeOnDrop for PresentationInvocation<'_> {}

struct CapturedPresentationInvocation<'a> {
    state: PresentationState,
    wallet: NonEmptyIdentifier,
    verified_request: &'a VerifiedWalletRequest,
    authority: &'a dyn PresentationInvocationAuthority,
    journal: &'a dyn PresentationReconciliationJournal,
    clock: &'a dyn TrustedConsentClock,
    input: PresentationInvocationInput,
    challenge: Zeroizing<Vec<u8>>,
    binding: Zeroizing<Binding>,
    action_index: u32,
    scope: ConsentScope,
}

/// A holder-approved invocation with an exact response ready for guarded dispatch.
///
/// The response bytes remain inside Wallet until execution is reserved and the
/// host rechecks live holder authority for this invocation.
pub struct ApprovedPresentationInvocation<'a> {
    post: FencedDirectPost,
    input: PresentationInvocationInput,
    verified_request: &'a VerifiedWalletRequest,
    authority: &'a dyn PresentationInvocationAuthority,
    journal: &'a dyn PresentationReconciliationJournal,
    clock: &'a dyn TrustedConsentClock,
    challenge: Zeroizing<Vec<u8>>,
    binding: Zeroizing<Binding>,
    action_index: u32,
}

impl ZeroizeOnDrop for ApprovedPresentationInvocation<'_> {}

/// Begin a generated presentation command against trusted host context.
///
/// The verified request and Wallet Unit come from the host's authenticated
/// invocation context. The incoming message supplies only candidate selections.
/// Use the original Wallet Unit's authoritative execution and recovery store.
pub fn begin_presentation_invocation<'a>(
    bytes: &[u8],
    wallet: NonEmptyIdentifier,
    request: &'a VerifiedWalletRequest,
    authority: &'a dyn PresentationInvocationAuthority,
    journal: &'a dyn PresentationReconciliationJournal,
    clock: &'a dyn TrustedConsentClock,
) -> PresentationExecutionResult<PresentationInvocation<'a>> {
    let input = decode_presentation_invocation_input(bytes).map_err(|_| refused())?;
    if !matches!(
        request.request().response_mode,
        Some(ResponseMode::DirectPost | ResponseMode::DirectPostJwt)
    ) || request
        .request()
        .response_uri
        .as_ref()
        .is_none_or(String::is_empty)
    {
        return Err(refused());
    }

    validate_query_assignments(request, input.selections())?;
    let state = mark_presentation_matched(begin_fenced_presentation(wallet.clone(), journal)?)?;
    let generation = state.1.as_ref().ok_or_else(refused)?;
    let prepared = authority.prepare_consent(&wallet, request, input.selections(), clock.now())?;
    prepared
        .validate_presentation_request(request)
        .map_err(|_| refused())?;
    let (challenge, binding) =
        prepare_challenge(&wallet, generation.generation.as_bytes(), &input, &prepared)?;
    Ok(PresentationInvocation {
        state,
        wallet,
        verified_request: request,
        authority,
        journal,
        clock,
        prepared,
        input,
        challenge,
        binding,
    })
}

fn validate_query_assignments(
    request: &VerifiedWalletRequest,
    selections: &[PresentationSelection],
) -> PresentationExecutionResult<()> {
    let mut single_record_queries = BTreeSet::new();
    for selection in selections {
        let query = request
            .request()
            .dcql_query
            .credentials
            .iter()
            .find(|query| query.id.as_str() == selection.query_id().as_str())
            .ok_or_else(refused)?;
        if !query.multiple && !single_record_queries.insert(query.id.as_str()) {
            return Err(refused());
        }
    }
    Ok(())
}

fn prepare_challenge(
    wallet: &NonEmptyIdentifier,
    generation: &Binding,
    input: &PresentationInvocationInput,
    prepared: &PreparedConsentRequest,
) -> PresentationExecutionResult<(Zeroizing<Vec<u8>>, Zeroizing<Binding>)> {
    let offer = prepared.request();
    let selected_attributes: BTreeSet<_> = input
        .selections()
        .iter()
        .flat_map(PresentationSelection::attributes)
        .collect();
    let offered_attributes: BTreeSet<_> = offer.requested_scope.attributes.iter().collect();
    if selected_attributes != offered_attributes {
        return Err(refused());
    }
    let mut challenge = pb::PresentationInvocationConsent {
        binding: Default::default(),
        selections: input
            .selections()
            .iter()
            .map(|selection| pb::PresentationCredentialSelection {
                credential_query_id: selection.query_id().as_str().to_owned().into(),
                credential_id: selection.credential_id().as_str().to_owned().into(),
                claim_attributes: selection
                    .attributes()
                    .iter()
                    .map(|attribute| attribute.as_str().to_owned().into())
                    .collect(),
            })
            .collect(),
        consent: consent_request_to_proto(offer).into(),
        unregistered_attributes: prepared
            .unregistered_attributes()
            .iter()
            .map(|attribute| attribute.as_str().to_owned().into())
            .collect(),
    };
    let content = encode_presentation_invocation_consent(&challenge).map_err(|_| refused())?;
    let binding = Zeroizing::new(
        wallet_execution_input_commitment(&[
            INVOCATION_DOMAIN,
            wallet.as_str().as_bytes(),
            generation,
            input.operation_id(),
            &content,
        ])
        .map_err(|_| refused())?,
    );
    challenge.binding = binding.to_vec().into();
    let encoded = encode_presentation_invocation_consent(&challenge).map_err(|_| refused())?;
    Ok((encoded, binding))
}

impl<'a> PresentationInvocation<'a> {
    /// Borrow the generated consent challenge for rendering to the holder.
    #[must_use]
    pub fn consent_challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// Consume the invocation by authenticating consent and dispatching at most once.
    ///
    /// The consent store must belong to the original Wallet Unit. The transport
    /// runs only after the execution reservation and restart record are committed
    /// together and live approval is confirmed. The transport authenticates the
    /// verifier's terminal receipt and Wallet checks its binding to the original
    /// submission. Unconfirmed delivery can only be reconciled.
    /// The final transport argument is the opaque invocation binding for the
    /// verifier to recompute the commitment alongside the request and body.
    pub fn continue_and_dispatch(
        self,
        bytes: &[u8],
        consent_store: &mut dyn ConsentCaptureStore,
        transport: impl FnOnce(
            &WalletExecutionAuthorization,
            &str,
            &[u8],
            &Binding,
        ) -> PresentationExecutionResult<ConfirmedPresentation<()>>,
    ) -> PresentationExecutionResult<PresentationInvocationDispatch<'a>> {
        self.approve(bytes, consent_store)?.dispatch(transport)
    }

    /// Authenticate the holder, capture consent, and prepare the authorized response.
    ///
    /// This step consumes the invocation and the consent nonce. The returned
    /// value retains the approved response and the original Wallet Unit's
    /// execution authorities for the next step.
    pub fn approve(
        self,
        bytes: &[u8],
        consent_store: &mut dyn ConsentCaptureStore,
    ) -> PresentationExecutionResult<ApprovedPresentationInvocation<'a>> {
        let captured = self.capture_approval(bytes, consent_store)?;
        let post = prepare_bound_direct_post(
            captured.state,
            captured.verified_request,
            captured.scope,
            captured.clock,
            *captured.input.operation_id(),
            Some(&captured.binding),
            |disclosure| {
                captured.authority.encode_authorized_response(
                    &captured.wallet,
                    captured.verified_request,
                    captured.input.selections(),
                    disclosure,
                )
            },
        )?;
        Ok(ApprovedPresentationInvocation {
            post,
            input: captured.input,
            verified_request: captured.verified_request,
            authority: captured.authority,
            journal: captured.journal,
            clock: captured.clock,
            challenge: captured.challenge,
            binding: captured.binding,
            action_index: captured.action_index,
        })
    }

    fn capture_approval(
        self,
        bytes: &[u8],
        consent_store: &mut dyn ConsentCaptureStore,
    ) -> PresentationExecutionResult<CapturedPresentationInvocation<'a>> {
        let decision =
            decode_presentation_invocation_decision(bytes, &self.binding).map_err(|_| refused())?;
        let PresentationInvocationDecision::Approve(index) = decision else {
            return Err(PresentationExecutionError::new(
                PresentationExecutionErrorReason::HolderDenied,
            ));
        };
        let offer = self.prepared.request();
        let action = usize::try_from(index)
            .ok()
            .and_then(|index| offer.actions.get(index))
            .ok_or_else(refused)?;
        let scope = disclosure_scope(action)?;
        validate_presentation_generation(&self.state, self.journal)?;
        self.authority
            .authenticate_holder(&self.wallet, &self.challenge, index)?;
        let decision = ConsentCapture {
            relying_party_id: offer.relying_party_id.clone(),
            requested_scope: offer.requested_scope.clone(),
            selected_action: action.clone(),
            request_nonce: offer.request_nonce.clone(),
            request_digest: offer.request_digest,
            policy_decision: offer.policy_decision,
            user_decision: ConsentDecision::Approved,
            captured_at: self.clock.now(),
        };
        let state = capture_fenced_presentation_consent(
            self.state,
            self.journal,
            self.prepared,
            decision,
            self.clock,
            consent_store,
        )?;
        Ok(CapturedPresentationInvocation {
            state,
            wallet: self.wallet,
            input: self.input,
            verified_request: self.verified_request,
            authority: self.authority,
            journal: self.journal,
            clock: self.clock,
            challenge: self.challenge,
            binding: self.binding,
            action_index: index,
            scope,
        })
    }
}

impl<'a> ApprovedPresentationInvocation<'a> {
    /// Borrow the request authenticated before the holder approved the response.
    #[must_use]
    pub const fn verified_request(&self) -> &VerifiedWalletRequest {
        self.verified_request
    }

    /// Borrow the original inventory assignments matched to that request.
    #[must_use]
    pub fn selections(&self) -> &[PresentationSelection] {
        self.input.selections()
    }

    /// Borrow the final permitted attribute scope, after applying the approved action.
    #[must_use]
    pub const fn disclosed_scope(&self) -> &ConsentScope {
        self.post.disclosure.disclosed_scope()
    }
}

fn disclosure_scope(action: &ConsentAction) -> PresentationExecutionResult<ConsentScope> {
    match action.kind {
        ConsentActionKind::Disclose => Ok(action.scope.clone()),
        ConsentActionKind::Derive => Ok(ConsentScope {
            attributes: action
                .derivation_inputs
                .iter()
                .filter(|input| input.mode == ConsentDerivationMode::Reveal)
                .map(|input| input.attribute.clone())
                .collect(),
        }),
        ConsentActionKind::QualifiedSignature | ConsentActionKind::QualifiedSeal => Err(refused()),
    }
}
