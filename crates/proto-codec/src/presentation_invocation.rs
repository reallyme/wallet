// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Wallet and SDK codecs for the standalone presentation invocation.

use std::collections::BTreeSet;

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{
    AttributeName, ConsentRequest, CredentialRecordId, DisclosurePolicyDecision,
    NonEmptyIdentifier, TransactionLogEntryId, MAX_CONSENT_ACTIONS, MAX_CONSENT_SCOPE_ATTRIBUTES,
    MAX_HISTORY_ATTRIBUTES, MAX_HISTORY_CREDENTIALS,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::convert::consent_request_from_proto;
use crate::{ProtoError, ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES};

/// Fixed width of a presentation operation identity and continuation binding.
pub const PRESENTATION_INVOCATION_BINDING_BYTES: usize = 32;
type Binding = [u8; PRESENTATION_INVOCATION_BINDING_BYTES];

/// A caller-selected inventory record and its requested attributes.
///
/// Construction validates shape and bounds. Inventory ownership, claim
/// matching, and holder authorization are still required.
#[derive(ZeroizeOnDrop)]
pub struct PresentationSelection {
    query_id: NonEmptyIdentifier,
    credential_id: CredentialRecordId,
    attributes: Vec<AttributeName>,
}

impl PresentationSelection {
    /// Query within the verified request that this record satisfies.
    #[must_use]
    pub const fn query_id(&self) -> &NonEmptyIdentifier {
        &self.query_id
    }

    /// Exact Wallet inventory record selected for the query.
    #[must_use]
    pub const fn credential_id(&self) -> &CredentialRecordId {
        &self.credential_id
    }

    /// Attributes selected from this record.
    #[must_use]
    pub fn attributes(&self) -> &[AttributeName] {
        &self.attributes
    }
}

/// Bounded, validated input to begin a presentation invocation.
#[derive(ZeroizeOnDrop)]
pub struct PresentationInvocationInput {
    operation_id: Binding,
    selections: Vec<PresentationSelection>,
}

impl PresentationInvocationInput {
    /// Stable identity used by the execution fence to reject repeated dispatch.
    #[must_use]
    pub const fn operation_id(&self) -> &Binding {
        &self.operation_id
    }

    /// Exact ordered record assignments covered by consent.
    #[must_use]
    pub fn selections(&self) -> &[PresentationSelection] {
        &self.selections
    }
}

/// A decision for the original consent challenge. An approval remains
/// unauthenticated until the Wallet's holder authority confirms it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PresentationInvocationDecision {
    /// Zero-based index of the selected offered action.
    Approve(u32),
    /// The holder declined the challenge.
    Reject,
}

/// Validated consent challenge to render before asking the holder for a decision.
///
/// This preserves the order in which Wallet offered the actions and the
/// assignments they cover. Decoding does not establish the sender's authority.
#[derive(ZeroizeOnDrop)]
pub struct PresentationInvocationConsent {
    binding: Binding,
    selections: Vec<PresentationSelection>,
    consent: ConsentRequest,
    unregistered_attributes: Vec<AttributeName>,
}

impl PresentationInvocationConsent {
    /// Exact correlation value minted for the pending invocation.
    #[must_use]
    pub const fn binding(&self) -> &Binding {
        &self.binding
    }

    /// Original record assignments to display alongside the consent request.
    #[must_use]
    pub fn selections(&self) -> &[PresentationSelection] {
        &self.selections
    }

    /// The requested scope, relying party, and ordered actions to display.
    #[must_use]
    pub const fn consent(&self) -> &ConsentRequest {
        &self.consent
    }

    /// Unregistered attributes the SDK must identify in the holder warning.
    #[must_use]
    pub fn unregistered_attributes(&self) -> &[AttributeName] {
        &self.unregistered_attributes
    }
}

/// Encode a begin command under the same admission rules used by Wallet.
pub fn encode_presentation_invocation_input(
    input: &pb::BeginPresentationInvocationRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    // Check the wire budget before constructing a second copy of the selection.
    let encoded = crate::encode::encode_message_with_limit(input, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    validate_input(input)?;
    Ok(encoded)
}

/// Decode and validate the invocation before evaluating inventory or policy.
pub fn decode_presentation_invocation_input(
    bytes: &[u8],
) -> ProtoResult<PresentationInvocationInput> {
    let input: pb::BeginPresentationInvocationRequest =
        crate::decode::decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    validate_input(&input)
}

fn validate_input(
    input: &pb::BeginPresentationInvocationRequest,
) -> ProtoResult<PresentationInvocationInput> {
    Ok(PresentationInvocationInput {
        operation_id: binding(input.operation_id.as_slice())?,
        selections: validate_selections(&input.selections)?,
    })
}

fn validate_selections(
    input: &[pb::PresentationCredentialSelection],
) -> ProtoResult<Vec<PresentationSelection>> {
    if input.is_empty() || input.len() > MAX_HISTORY_CREDENTIALS {
        return Err(invalid());
    }
    let mut assignments = BTreeSet::new();
    let mut selections = Vec::new();
    selections
        .try_reserve_exact(input.len())
        .map_err(|_| invalid())?;
    for selection in input {
        let query_id = selection.credential_query_id.as_str();
        let credential_id = selection.credential_id.as_str();
        if !assignments.insert((query_id, credential_id))
            || selection.claim_attributes.len() > MAX_HISTORY_ATTRIBUTES
        {
            return Err(invalid());
        }
        let mut seen = BTreeSet::new();
        let mut attributes = Vec::new();
        attributes
            .try_reserve_exact(selection.claim_attributes.len())
            .map_err(|_| invalid())?;
        for attribute in &selection.claim_attributes {
            if !seen.insert(attribute.as_str()) {
                return Err(invalid());
            }
            attributes
                .push(AttributeName::new(attribute.as_str().to_owned()).map_err(|_| invalid())?);
        }
        selections.push(PresentationSelection {
            query_id: NonEmptyIdentifier::try_from(query_id).map_err(|_| invalid())?,
            credential_id: CredentialRecordId::try_from(credential_id).map_err(|_| invalid())?,
            attributes,
        });
    }
    Ok(selections)
}

/// Encode a decision for one decoded consent challenge.
///
/// An approval selects a Wallet-offered action, including index zero. A
/// rejection carries no action. The caller cannot substitute a binding.
pub fn encode_presentation_invocation_decision(
    challenge: &PresentationInvocationConsent,
    decision: PresentationInvocationDecision,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let (decision, action_index) = match decision {
        PresentationInvocationDecision::Approve(index) => {
            let position = usize::try_from(index).map_err(|_| invalid())?;
            if position >= challenge.consent.actions.len() {
                return Err(invalid());
            }
            (pb::ConsentDecision::CONSENT_DECISION_APPROVED, Some(index))
        }
        PresentationInvocationDecision::Reject => {
            (pb::ConsentDecision::CONSENT_DECISION_REJECTED, None)
        }
    };
    let input = pb::ContinuePresentationInvocationRequest {
        binding: challenge.binding.to_vec().into(),
        decision: decision.into(),
        action_index,
    };
    crate::encode::encode_message_with_limit(&input, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Decode the host's decision and check its exact continuation binding.
pub fn decode_presentation_invocation_decision(
    bytes: &[u8],
    expected_binding: &Binding,
) -> ProtoResult<PresentationInvocationDecision> {
    let input: pb::ContinuePresentationInvocationRequest =
        crate::decode::decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    let actual_binding = Zeroizing::new(binding(input.binding.as_slice())?);
    if &*actual_binding != expected_binding {
        return Err(invalid());
    }
    match (input.decision.as_known(), input.action_index) {
        (Some(pb::ConsentDecision::CONSENT_DECISION_APPROVED), Some(index)) => {
            Ok(PresentationInvocationDecision::Approve(index))
        }
        (Some(pb::ConsentDecision::CONSENT_DECISION_REJECTED), None) => {
            Ok(PresentationInvocationDecision::Reject)
        }
        _ => Err(invalid()),
    }
}

/// Encode the consent shown for the original selection and verified request.
///
/// The Wallet also uses this framing while computing the binding, before the
/// binding field is set. SDKs decode only the completed challenge.
pub fn encode_presentation_invocation_consent(
    message: &pb::PresentationInvocationConsent,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    crate::encode::encode_message_with_limit(message, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Decode the consent shown for the original selection and verified request.
pub fn decode_presentation_invocation_consent(
    bytes: &[u8],
) -> ProtoResult<PresentationInvocationConsent> {
    let message: pb::PresentationInvocationConsent =
        crate::decode::decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    let binding = Zeroizing::new(binding(message.binding.as_slice())?);
    let selections = validate_selections(&message.selections)?;
    let consent = message.consent.as_option().ok_or_else(invalid)?;
    validate_consent_bounds(consent)?;
    let consent = consent_request_from_proto(consent).map_err(|_| invalid())?;
    validate_offered_scope(&selections, &consent)?;
    let unregistered = &message.unregistered_attributes;
    let mut seen = BTreeSet::new();
    if unregistered.len() > MAX_CONSENT_SCOPE_ATTRIBUTES
        || !unregistered
            .iter()
            .all(|attribute| seen.insert(attribute.as_str()))
    {
        return Err(invalid());
    }
    match consent.policy_decision {
        DisclosurePolicyDecision::Allowed if unregistered.is_empty() => {}
        DisclosurePolicyDecision::AllowedWithUnregisteredRequest if !unregistered.is_empty() => {}
        _ => return Err(invalid()),
    }
    Ok(PresentationInvocationConsent {
        binding: *binding,
        selections,
        consent,
        unregistered_attributes: unregistered
            .iter()
            .map(|attribute| {
                AttributeName::new(attribute.as_str().to_owned()).map_err(|_| invalid())
            })
            .collect::<ProtoResult<Vec<_>>>()?,
    })
}

fn validate_consent_bounds(consent: &pb::ConsentRequest) -> ProtoResult<()> {
    fn scope_in_bounds(scope: &pb::ConsentScope) -> bool {
        !scope.attributes.is_empty() && scope.attributes.len() <= MAX_CONSENT_SCOPE_ATTRIBUTES
    }

    if consent.actions.is_empty()
        || consent.actions.len() > MAX_CONSENT_ACTIONS
        || !consent
            .requested_scope
            .as_option()
            .is_some_and(scope_in_bounds)
        || consent.actions.iter().any(|action| {
            !action.scope.as_option().is_some_and(scope_in_bounds)
                || action.derivation_inputs.len() > MAX_CONSENT_SCOPE_ATTRIBUTES
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_offered_scope(
    selections: &[PresentationSelection],
    consent: &ConsentRequest,
) -> ProtoResult<()> {
    let selected: BTreeSet<_> = selections
        .iter()
        .flat_map(PresentationSelection::attributes)
        .collect();
    let offered: BTreeSet<_> = consent.requested_scope.attributes.iter().collect();
    if selected != offered || offered.len() != consent.requested_scope.attributes.len() {
        return Err(invalid());
    }
    for action in &consent.actions {
        let scope: BTreeSet<_> = action.scope.attributes.iter().collect();
        if scope.len() != action.scope.attributes.len() || !scope.is_subset(&offered) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Encode acceptance after the flow has committed its audit record.
pub fn encode_presentation_invocation_completion(
    message: &pb::CompletePresentationInvocationResult,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    completion_id(message)?;
    crate::encode::encode_message_with_limit(message, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Decode completion and validate the durable audit identifier.
///
/// Only one audit identifier is returned. Proof of transport and persistence
/// still comes from the Wallet invocation that supplied this result.
pub fn decode_presentation_invocation_completion(
    bytes: &[u8],
) -> ProtoResult<TransactionLogEntryId> {
    let result: pb::CompletePresentationInvocationResult =
        crate::decode::decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    completion_id(&result)
}

fn completion_id(
    result: &pb::CompletePresentationInvocationResult,
) -> ProtoResult<TransactionLogEntryId> {
    TransactionLogEntryId::try_from(result.transaction_log_entry_id.as_str()).map_err(|_| invalid())
}

fn binding(input: &[u8]) -> ProtoResult<Binding> {
    let bytes: Binding = input.try_into().map_err(|_| invalid())?;
    if bytes == [0; PRESENTATION_INVOCATION_BINDING_BYTES] {
        return Err(invalid());
    }
    Ok(bytes)
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
