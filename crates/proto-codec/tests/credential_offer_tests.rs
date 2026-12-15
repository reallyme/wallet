// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone offer framing and typed failure-classification boundaries.

use buffa::{Enumeration, Message, MessageField};
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as protocol;
use reallyme_ssi_proto::generated::guarded_common::{IdentityStackError, IdentityStackErrorDomain};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::credential_offer::{
    decode_accept_credential_offer_request, decode_accept_credential_offer_response,
    encode_accept_credential_offer_request, encode_accept_credential_offer_response,
    encode_credential_offer_attempt_scope,
};
use reallyme_wallet_proto_codec::{
    ProtoError, ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES,
};

fn request() -> pb::AcceptCredentialOfferRequest {
    pb::AcceptCredentialOfferRequest {
        offer: MessageField::some(protocol::CredentialOfferUri {
            payload: Some(protocol::credential_offer_uri::Payload::CredentialOfferUri(
                "https://issuer.example/offer/fixture".into(),
            )),
        }),
        idempotency_key: vec![7; 32].into(),
    }
}

#[test]
fn attempt_scope_has_a_canonical_bounded_protobuf_encoding() -> ProtoResult<()> {
    let scope = pb::CredentialOfferAttemptScope::default()
        .with_wallet_instance_id("w")
        .with_holder_key_handle_id("h")
        .with_principal_scope(vec![1; 32])
        .with_launch_sha256(vec![2; 32]);
    let wire = encode_credential_offer_attempt_scope(&scope)?;
    let mut expected = vec![0x0a, 1, b'w', 0x12, 1, b'h', 0x1a, 32];
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&[0x22, 32]);
    expected.extend_from_slice(&[2; 32]);
    assert_eq!(wire.as_slice(), expected.as_slice());

    for invalid in [
        scope.clone().with_wallet_instance_id(""),
        scope.clone().with_holder_key_handle_id("../other"),
        scope.clone().with_principal_scope(vec![0; 32]),
        scope.with_launch_sha256(vec![2; 33]),
    ] {
        assert!(
            matches!(encode_credential_offer_attempt_scope(&invalid), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

fn success(id: &str) -> pb::AcceptCredentialOfferResponse {
    pb::AcceptCredentialOfferResponse {
        outcome: Some(
            pb::AcceptCredentialOfferResult {
                credential_id: id.into(),
            }
            .into(),
        ),
        failure_reason: pb::AcceptCredentialOfferFailureReason::Unspecified.into(),
    }
}

fn error_envelope(
    reason: pb::WalletErrorReason,
    detail: Option<pb::wallet_error::Detail>,
) -> ProtoResult<pb::WalletErrorEnvelope> {
    let reason_code = u32::try_from(reason.to_i32())
        .map_err(|_| ProtoError::new(ProtoErrorReason::InvalidDto))?;
    Ok(pb::WalletErrorEnvelope {
        stack: MessageField::some(
            IdentityStackError::default()
                .with_domain(IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_WALLET)
                .with_reason_code(reason_code),
        ),
        wallet: MessageField::some(pb::WalletError {
            reason: reason.into(),
            detail,
        }),
    })
}

#[test]
fn standalone_offer_roundtrips_exact_launch_and_terminal_identifier() -> ProtoResult<()> {
    let encoded = encode_accept_credential_offer_request(&request())?;
    let decoded = decode_accept_credential_offer_request(&encoded)?;
    assert_eq!(
        encode_accept_credential_offer_request(&decoded)?.as_slice(),
        encoded.as_slice()
    );
    let encoded = encode_accept_credential_offer_response(&success("credential-fixture"))?;
    let decoded = decode_accept_credential_offer_response(&encoded)?;
    assert_eq!(
        encode_accept_credential_offer_response(&decoded)?.as_slice(),
        encoded.as_slice()
    );
    Ok(())
}

#[test]
fn invalid_attempt_keys_are_rejected_by_both_codec_directions() {
    for key in [Vec::new(), vec![0; 32], vec![7; 31], vec![7; 33]] {
        let mut request = request();
        request.idempotency_key = key.into();
        assert!(
            matches!(encode_accept_credential_offer_request(&request), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
        assert!(
            matches!(decode_accept_credential_offer_request(&request.encode_to_vec()), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
}

#[test]
fn missing_offer_or_missing_payload_does_not_establish_a_launch() {
    for offer in [
        MessageField::none(),
        MessageField::some(protocol::CredentialOfferUri::default()),
    ] {
        let mut request = request();
        request.offer = offer;
        assert!(
            matches!(decode_accept_credential_offer_request(&request.encode_to_vec()), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
}

#[test]
fn unknown_authority_fields_and_oversized_frames_are_rejected() -> ProtoResult<()> {
    let mut encoded = encode_accept_credential_offer_request(&request())?;
    // Field 3 is deliberately absent: caller authority cannot be an extension
    // silently ignored by an executor that understands only offer and attempt.
    encoded.extend_from_slice(&[0x18, 1]);
    assert!(
        matches!(decode_accept_credential_offer_request(&encoded), Err(error) if error.reason == ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let mut nested_unknown = vec![0x0a, 0x02, 0x18, 1, 0x12, 0x20];
    nested_unknown.extend_from_slice(&[7; 32]);
    assert!(
        matches!(decode_accept_credential_offer_request(&nested_unknown), Err(error) if error.reason == ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let mut outcome = encode_accept_credential_offer_response(&success("credential-fixture"))?;
    outcome.extend_from_slice(&[0x20, 1]);
    assert!(
        matches!(decode_accept_credential_offer_response(&outcome), Err(error) if error.reason == ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let oversized = MAX_WALLET_PROTO_MESSAGE_BYTES
        .checked_add(1)
        .ok_or_else(|| ProtoError::new(ProtoErrorReason::MessageTooLarge))?;
    assert!(
        matches!(decode_accept_credential_offer_request(&vec![0; oversized]), Err(error) if error.reason == ProtoErrorReason::MessageTooLarge)
    );
    assert!(
        matches!(decode_accept_credential_offer_response(&vec![0; oversized]), Err(error) if error.reason == ProtoErrorReason::MessageTooLarge)
    );
    Ok(())
}

#[test]
fn absent_outcomes_and_invalid_record_identifiers_cannot_report_completion() {
    assert!(
        matches!(decode_accept_credential_offer_response(&[]), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    for id in ["", "../credential", "credential\nfixture"] {
        let response = success(id);
        assert!(
            matches!(encode_accept_credential_offer_response(&response), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
        assert!(
            matches!(decode_accept_credential_offer_response(&response.encode_to_vec()), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
}

#[test]
fn terminal_errors_retain_the_existing_typed_error_envelope() -> ProtoResult<()> {
    let response = pb::AcceptCredentialOfferResponse {
        outcome: Some(
            error_envelope(
                pb::WalletErrorReason::WALLET_ERROR_REASON_UNSUPPORTED_FORMAT,
                None,
            )?
            .into(),
        ),
        failure_reason: pb::AcceptCredentialOfferFailureReason::UnsupportedProfile.into(),
    };
    let encoded = encode_accept_credential_offer_response(&response)?;
    assert!(matches!(
        decode_accept_credential_offer_response(&encoded)?.outcome,
        Some(pb::accept_credential_offer_response::Outcome::Error(_))
    ));
    let missing = pb::AcceptCredentialOfferResponse {
        outcome: Some(pb::WalletErrorEnvelope::default().into()),
        failure_reason: pb::AcceptCredentialOfferFailureReason::OperationFailed.into(),
    };
    assert!(
        matches!(encode_accept_credential_offer_response(&missing), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    Ok(())
}

fn control_failure(
    failure: pb::AcceptCredentialOfferFailureReason,
) -> ProtoResult<pb::AcceptCredentialOfferResponse> {
    let (reason, detail) = match failure {
        pb::AcceptCredentialOfferFailureReason::UserRejected => (
            pb::WalletErrorReason::WALLET_ERROR_REASON_USER_REJECTED,
            Some(pb::wallet_error::Detail::Consent(
                pb::ConsentErrorReason::UserRejected.into(),
            )),
        ),
        pb::AcceptCredentialOfferFailureReason::Cancelled => (
            pb::WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED,
            None,
        ),
        pb::AcceptCredentialOfferFailureReason::CapabilityUnavailable => (
            pb::WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
            Some(pb::wallet_error::Detail::Runtime(
                pb::RuntimeErrorReason::ProviderCapabilityUnsupported.into(),
            )),
        ),
        pb::AcceptCredentialOfferFailureReason::UnsupportedProfile => (
            pb::WalletErrorReason::WALLET_ERROR_REASON_UNSUPPORTED_FORMAT,
            None,
        ),
        _ => (
            pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_TRANSITION,
            Some(pb::wallet_error::Detail::Flow(
                pb::FlowErrorReason::InvalidTransition.into(),
            )),
        ),
    };
    Ok(pb::AcceptCredentialOfferResponse {
        outcome: Some(error_envelope(reason, detail)?.into()),
        failure_reason: failure.into(),
    })
}

#[test]
fn control_classifications_cannot_contradict_typed_wallet_causes() -> ProtoResult<()> {
    let reasons = [
        pb::AcceptCredentialOfferFailureReason::UserRejected,
        pb::AcceptCredentialOfferFailureReason::Cancelled,
        pb::AcceptCredentialOfferFailureReason::CapabilityUnavailable,
        pb::AcceptCredentialOfferFailureReason::UnsupportedProfile,
        pb::AcceptCredentialOfferFailureReason::OperationFailed,
    ];
    for expected in reasons {
        let mut response = control_failure(expected)?;
        let encoded = encode_accept_credential_offer_response(&response)?;
        assert_eq!(
            decode_accept_credential_offer_response(&encoded)?
                .failure_reason
                .as_known(),
            Some(expected)
        );
        for claimed in reasons {
            if claimed == expected {
                continue;
            }
            response.failure_reason = claimed.into();
            assert!(
                matches!(decode_accept_credential_offer_response(&response.encode_to_vec()), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
            );
        }
        response.failure_reason = pb::AcceptCredentialOfferFailureReason::Unspecified.into();
        assert!(
            matches!(encode_accept_credential_offer_response(&response), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    let mut response = success("credential-fixture");
    response.failure_reason = pb::AcceptCredentialOfferFailureReason::Cancelled.into();
    assert!(
        matches!(encode_accept_credential_offer_response(&response), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    let mut unknown = encode_accept_credential_offer_response(&success("credential-fixture"))?;
    unknown.extend_from_slice(&[0x18, 127]);
    assert!(
        matches!(decode_accept_credential_offer_response(&unknown), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    Ok(())
}

#[test]
fn stack_mismatches_and_hidden_control_details_are_rejected() -> ProtoResult<()> {
    for stack in [
        IdentityStackError::default()
            .with_domain(IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_CRYPTO)
            .with_reason_code(7),
        IdentityStackError::default()
            .with_domain(IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_WALLET)
            .with_reason_code(0),
    ] {
        let mut error = error_envelope(
            pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_TRANSITION,
            Some(pb::wallet_error::Detail::Flow(
                pb::FlowErrorReason::InvalidTransition.into(),
            )),
        )?;
        error.stack = MessageField::some(stack);
        let response = pb::AcceptCredentialOfferResponse {
            outcome: Some(error.into()),
            failure_reason: pb::AcceptCredentialOfferFailureReason::OperationFailed.into(),
        };
        assert!(
            matches!(decode_accept_credential_offer_response(&response.encode_to_vec()), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    for detail in [
        pb::wallet_error::Detail::Consent(pb::ConsentErrorReason::UserRejected.into()),
        pb::wallet_error::Detail::Runtime(
            pb::RuntimeErrorReason::ProviderCapabilityUnsupported.into(),
        ),
    ] {
        let response = pb::AcceptCredentialOfferResponse {
            outcome: Some(
                error_envelope(
                    pb::WalletErrorReason::WALLET_ERROR_REASON_INVALID_TRANSITION,
                    Some(detail),
                )?
                .into(),
            ),
            failure_reason: pb::AcceptCredentialOfferFailureReason::OperationFailed.into(),
        };
        assert!(
            matches!(encode_accept_credential_offer_response(&response), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}
