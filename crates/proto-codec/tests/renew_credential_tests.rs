// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native renewal framing with an independent typed refusal for predecessor expiry.

use buffa::{EnumValue, Message};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    self as pb, renew_credential_response::Outcome, CredentialRenewalFailureReason as Failure,
};
use reallyme_wallet_proto_codec::{
    refresh_credential::decode_refresh_credential_response,
    renew_credential::{
        decode_renew_credential_request, decode_renew_credential_response,
        encode_renew_credential_request, encode_renew_credential_response,
    },
    ProtoErrorReason, ProtoResult,
};

#[test]
fn renewal_round_trips_the_exact_local_target_key_and_revision() -> ProtoResult<()> {
    let request = request(27);
    let encoded = encode_renew_credential_request(&request)?;
    assert_eq!(decode_renew_credential_request(&encoded)?, request);

    let response = committed(28);
    let encoded = encode_renew_credential_response(&request, &response)?;
    assert_eq!(
        decode_renew_credential_response(&request, &encoded)?,
        response
    );
    for failure in [
        Failure::InvalidTarget,
        Failure::Denied,
        Failure::AuthorizationExpired,
        Failure::Conflict,
        Failure::UnsupportedProfile,
        Failure::Unavailable,
        Failure::PredecessorExpired,
    ] {
        let response = refusal(failure);
        let encoded = encode_renew_credential_response(&request, &response)?;
        assert_eq!(
            decode_renew_credential_response(&request, &encoded)?,
            response
        );
    }
    Ok(())
}

#[test]
fn expired_predecessor_is_a_typed_renewal_refusal() -> ProtoResult<()> {
    let request = request(27);
    let response = refusal(Failure::PredecessorExpired);
    let encoded = encode_renew_credential_response(&request, &response)?;
    assert_eq!(
        decode_renew_credential_response(&request, &encoded)?,
        response
    );

    let refresh = pb::RefreshCredentialRequest::default()
        .with_credential_id(request.credential_id.as_str())
        .with_expected_revision(pb::RecordRevision { value: 27 })
        .with_idempotency_key(request.idempotency_key.clone());
    assert_eq!(
        reason(decode_refresh_credential_response(&refresh, &encoded)),
        Some(ProtoErrorReason::InvalidDto)
    );
    Ok(())
}

#[test]
fn renewal_rejects_invalid_selectors_and_a_nonadvancing_or_untyped_outcome() {
    let original = request(27);
    for invalid in [
        request(0),
        request(u64::MAX),
        original.clone().with_credential_id(""),
        original.clone().with_credential_id("inventory/../other"),
        original.clone().with_idempotency_key(vec![0; 32]),
        original.clone().with_idempotency_key(vec![1; 31]),
        original.clone().with_idempotency_key(vec![1; 33]),
    ] {
        assert_eq!(
            reason(encode_renew_credential_request(&invalid)),
            Some(ProtoErrorReason::InvalidDto)
        );
        assert_eq!(
            reason(decode_renew_credential_request(&invalid.encode_to_vec())),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    for invalid in [
        pb::RenewCredentialResponse::default(),
        committed(0),
        committed(26),
        committed(27),
        refusal(Failure::Unspecified),
        pb::RenewCredentialResponse::default()
            .with_outcome(Outcome::Failure(EnumValue::Unknown(8))),
    ] {
        assert_eq!(
            reason(encode_renew_credential_response(&original, &invalid)),
            Some(ProtoErrorReason::InvalidDto)
        );
        assert_eq!(
            reason(decode_renew_credential_response(
                &original,
                &invalid.encode_to_vec()
            )),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    assert_eq!(
        reason(decode_renew_credential_response(
            &request(29),
            &committed(28).encode_to_vec()
        )),
        Some(ProtoErrorReason::InvalidDto)
    );
}

#[test]
fn renewal_wire_rejects_excess_fields_oversize_and_replaced_outcomes() -> ProtoResult<()> {
    let request = request(27);
    assert_eq!(
        reason(decode_renew_credential_request(&[0; 513])),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    assert_eq!(
        reason(decode_renew_credential_response(&request, &[0; 65])),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    let mut encoded = encode_renew_credential_request(&request)?;
    encoded.extend_from_slice(&[0x12, 2, 0x08, 28]);
    assert_eq!(
        reason(decode_renew_credential_request(&encoded)),
        Some(ProtoErrorReason::InvalidDto)
    );
    let mut encoded = encode_renew_credential_request(&request)?;
    encoded.extend_from_slice(&[0x20, 1]);
    assert_eq!(
        reason(decode_renew_credential_request(&encoded)),
        Some(ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let mut encoded = encode_renew_credential_response(&request, &committed(28))?;
    encoded.extend_from_slice(&[0x10, 7]);
    assert_eq!(
        reason(decode_renew_credential_response(&request, &encoded)),
        Some(ProtoErrorReason::InvalidDto)
    );
    assert_eq!(
        reason(decode_renew_credential_response(&request, &[0x0a, 2, 0x08])),
        Some(ProtoErrorReason::TruncatedInput)
    );
    Ok(())
}

fn request(value: u64) -> pb::RenewCredentialRequest {
    pb::RenewCredentialRequest::default()
        .with_credential_id("wallet-credential-2")
        .with_expected_revision(pb::RecordRevision { value })
        .with_idempotency_key(vec![0x73; 32])
}

fn committed(value: u64) -> pb::RenewCredentialResponse {
    pb::RenewCredentialResponse::default().with_outcome(pb::RecordRevision { value }.into())
}

fn refusal(reason: Failure) -> pb::RenewCredentialResponse {
    pb::RenewCredentialResponse::default().with_outcome(Outcome::Failure(reason.into()))
}

fn reason<T>(result: ProtoResult<T>) -> Option<ProtoErrorReason> {
    result.err().map(|error| error.reason)
}
