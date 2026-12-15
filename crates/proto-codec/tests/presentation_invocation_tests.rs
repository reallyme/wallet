// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Protobuf admission and exact approval binding for presentation v1.

use buffa::Message;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::presentation_invocation::{
    decode_presentation_invocation_completion, decode_presentation_invocation_consent,
    decode_presentation_invocation_decision, decode_presentation_invocation_input,
    encode_presentation_invocation_completion, encode_presentation_invocation_consent,
    encode_presentation_invocation_decision, encode_presentation_invocation_input,
    PresentationInvocationDecision,
};
use reallyme_wallet_proto_codec::{ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES};
use reallyme_wallet_types::{ConsentActionKind, MAX_CONSENT_ACTIONS, MAX_HISTORY_CREDENTIALS};

const BINDING: [u8; 32] = [0x41; 32];

fn selection() -> pb::PresentationCredentialSelection {
    pb::PresentationCredentialSelection {
        credential_query_id: "pid".to_owned().into(),
        credential_id: "record-1".to_owned().into(),
        claim_attributes: vec!["age".to_owned().into()].into(),
    }
}

#[test]
#[allow(clippy::expect_used)]
fn validates_selection_and_rejects_malformed_or_oversized_commands() {
    let request = pb::BeginPresentationInvocationRequest {
        operation_id: BINDING.to_vec().into(),
        selections: vec![selection()].into(),
    };
    let bytes = encode_presentation_invocation_input(&request).expect("request encodes");
    // Freeze the public field tags independently of the generated decoder.
    let mut wire = vec![0x0a, 0x20];
    wire.extend_from_slice(&BINDING);
    wire.extend_from_slice(b"\x12\x14\x0a\x03pid\x12\x08record-1\x1a\x03age");
    assert_eq!(bytes.as_slice(), wire);
    let decoded = decode_presentation_invocation_input(&bytes).expect("valid input");
    assert_eq!(decoded.operation_id(), &BINDING);
    assert!(matches!(
        decoded.selections(),
        [selected] if selected.query_id().as_str() == "pid"
            && selected.credential_id().as_str() == "record-1"
            && matches!(selected.attributes(), [attribute] if attribute.as_str() == "age")
    ));
    for malformed in [
        pb::BeginPresentationInvocationRequest::default(),
        pb::BeginPresentationInvocationRequest {
            operation_id: vec![0; 32].into(),
            selections: vec![selection()].into(),
        },
        pb::BeginPresentationInvocationRequest {
            operation_id: BINDING.to_vec().into(),
            selections: vec![selection(), selection()].into(),
        },
        pb::BeginPresentationInvocationRequest {
            operation_id: BINDING.to_vec().into(),
            selections: vec![selection(); MAX_HISTORY_CREDENTIALS + 1].into(),
        },
    ] {
        assert!(matches!(
            encode_presentation_invocation_input(&malformed),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
        let bytes = malformed
            .try_encode_to_vec()
            .expect("typed fixture encodes");
        assert!(matches!(
            decode_presentation_invocation_input(&bytes),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
    }
    let oversized = vec![0; MAX_WALLET_PROTO_MESSAGE_BYTES + 1];
    let oversized_request = pb::BeginPresentationInvocationRequest {
        operation_id: oversized.clone().into(),
        selections: vec![selection()].into(),
    };
    assert!(matches!(
        encode_presentation_invocation_input(&oversized_request),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge
    ));
    assert!(matches!(
        decode_presentation_invocation_input(&oversized),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge
    ));
    assert!(decode_presentation_invocation_input(&[0x0a, 0x20, 0x01]).is_err());
}

#[test]
#[allow(clippy::expect_used)]
fn approval_requires_an_explicit_action_and_an_exact_binding() {
    let approved = pb::ContinuePresentationInvocationRequest {
        binding: BINDING.to_vec().into(),
        decision: pb::ConsentDecision::CONSENT_DECISION_APPROVED.into(),
        action_index: Some(0),
    };
    let bytes = approved.try_encode_to_vec().expect("approval encodes");
    let mut wire = vec![0x0a, 0x20];
    wire.extend_from_slice(&BINDING);
    wire.extend_from_slice(&[0x10, 0x01, 0x18, 0x00]);
    assert_eq!(bytes, wire);
    assert!(matches!(
        decode_presentation_invocation_decision(&bytes, &BINDING),
        Ok(PresentationInvocationDecision::Approve(0))
    ));
    assert!(matches!(
        decode_presentation_invocation_decision(&bytes, &[0x42; 32]),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    for (decision, action_index) in [
        (pb::ConsentDecision::CONSENT_DECISION_APPROVED, None),
        (pb::ConsentDecision::CONSENT_DECISION_REJECTED, Some(0)),
        (pb::ConsentDecision::CONSENT_DECISION_UNSPECIFIED, None),
    ] {
        let invalid = pb::ContinuePresentationInvocationRequest {
            binding: approved.binding.clone(),
            decision: decision.into(),
            action_index,
        };
        let bytes = invalid.try_encode_to_vec().expect("fixture encodes");
        assert!(matches!(
            decode_presentation_invocation_decision(&bytes, &BINDING),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
    }
}

fn consent_scope(attribute: &str) -> pb::ConsentScope {
    pb::ConsentScope {
        attributes: vec![attribute.to_owned().into()].into(),
    }
}

fn action(attribute: &str) -> pb::ConsentAction {
    pb::ConsentAction {
        kind: pb::ConsentActionKind::CONSENT_ACTION_KIND_DISCLOSE.into(),
        scope: consent_scope(attribute).into(),
        derivation_id: Default::default(),
        derivation_inputs: Default::default(),
    }
}

fn challenge() -> pb::PresentationInvocationConsent {
    pb::PresentationInvocationConsent {
        binding: BINDING.to_vec().into(),
        selections: vec![selection()].into(),
        consent: pb::ConsentRequest {
            relying_party_id: "https://verifier.example".to_owned().into(),
            requested_scope: consent_scope("age").into(),
            policy_decision: pb::DisclosurePolicyDecision::DISCLOSURE_POLICY_DECISION_ALLOWED
                .into(),
            actions: vec![action("age")].into(),
            created_at: pb::UnixTimestamp { seconds: 50 }.into(),
            request_nonce: "verifier-nonce".to_owned().into(),
            request_digest: vec![0x44; 32].into(),
        }
        .into(),
        unregistered_attributes: Default::default(),
    }
}

#[test]
fn sdk_challenge_and_decision_round_trip_without_reconstructing_wallet_binding() -> ProtoResult<()>
{
    let message = challenge();
    let wire = encode_presentation_invocation_consent(&message)?;
    let challenge = decode_presentation_invocation_consent(&wire)?;
    assert_eq!(challenge.binding(), &BINDING);
    assert_eq!(
        challenge.consent().relying_party_id.as_str(),
        "https://verifier.example"
    );
    assert!(matches!(
        challenge.selections(),
        [selection] if selection.credential_id().as_str() == "record-1"
    ));
    assert!(challenge.unregistered_attributes().is_empty());
    assert!(matches!(
        challenge.consent().actions.as_slice(),
        [action] if action.kind == ConsentActionKind::Disclose
    ));
    for decision in [
        PresentationInvocationDecision::Approve(0),
        PresentationInvocationDecision::Reject,
    ] {
        let wire = encode_presentation_invocation_decision(&challenge, decision)?;
        let decoded = decode_presentation_invocation_decision(&wire, &BINDING)?;
        assert!(decoded == decision);
    }
    assert!(matches!(
        encode_presentation_invocation_decision(&challenge, PresentationInvocationDecision::Approve(1)),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    Ok(())
}

#[test]
fn challenge_rejects_unrenderable_consent_and_preserves_required_warnings() -> ProtoResult<()> {
    let mut malformed = challenge();
    malformed.binding = vec![0; 32].into();
    reject_challenge(&malformed)?;

    let mut malformed = challenge();
    malformed.consent = Default::default();
    reject_challenge(&malformed)?;

    let mut malformed = challenge();
    let mut wrong_selection = selection();
    wrong_selection.claim_attributes = vec!["name".to_owned().into()].into();
    malformed.selections = vec![wrong_selection].into();
    reject_challenge(&malformed)?;

    let mut malformed = challenge();
    let mut offer = malformed.consent.as_option().cloned().ok_or_else(|| {
        reallyme_wallet_proto_codec::ProtoError::new(ProtoErrorReason::InvalidDto)
    })?;
    offer.actions = vec![action("name")].into();
    malformed.consent = offer.clone().into();
    reject_challenge(&malformed)?;

    offer.actions = vec![action("age"); MAX_CONSENT_ACTIONS + 1].into();
    malformed.consent = offer.clone().into();
    reject_challenge(&malformed)?;

    offer.actions = vec![action("age")].into();
    offer.policy_decision =
        pb::DisclosurePolicyDecision::DISCLOSURE_POLICY_DECISION_ALLOWED_WITH_UNREGISTERED_REQUEST
            .into();
    malformed.consent = offer.into();
    reject_challenge(&malformed)?;

    // Registered-only preparation can retain a warning for an attribute
    // that was removed from the offered scope.
    malformed.unregistered_attributes = vec!["name".to_owned().into()].into();
    let bytes = encode_presentation_invocation_consent(&malformed)?;
    let challenge = decode_presentation_invocation_consent(&bytes)?;
    assert!(matches!(
        challenge.unregistered_attributes(),
        [attribute] if attribute.as_str() == "name"
    ));
    malformed.unregistered_attributes =
        vec!["name".to_owned().into(), "name".to_owned().into()].into();
    reject_challenge(&malformed)
}

fn reject_challenge(challenge: &pb::PresentationInvocationConsent) -> ProtoResult<()> {
    let bytes = encode_presentation_invocation_consent(challenge)?;
    assert!(matches!(
        decode_presentation_invocation_consent(&bytes),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    Ok(())
}

#[test]
fn completion_round_trips_the_validated_audit_identifier() -> ProtoResult<()> {
    let result = pb::CompletePresentationInvocationResult {
        transaction_log_entry_id: "audit-1".to_owned().into(),
    };
    let wire = encode_presentation_invocation_completion(&result)?;
    assert_eq!(wire.as_slice(), b"\x0a\x07audit-1");
    assert_eq!(
        decode_presentation_invocation_completion(&wire)?.as_str(),
        "audit-1"
    );
    for bytes in [b"".as_slice(), b"\x0a\x05../id"] {
        assert!(matches!(
            decode_presentation_invocation_completion(bytes),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
    }
    let oversized = vec![0; MAX_WALLET_PROTO_MESSAGE_BYTES + 1];
    assert!(matches!(
        decode_presentation_invocation_completion(&oversized),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge
    ));
    assert!(matches!(
        decode_presentation_invocation_consent(&oversized),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge
    ));
    assert!(decode_presentation_invocation_consent(&[0x0a, 0x20, 0x01]).is_err());
    assert!(decode_presentation_invocation_completion(&[0x0a, 0x20, 0x01]).is_err());
    Ok(())
}
