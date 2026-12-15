// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native refresh framing without access to protected checkpoint or issuer data.

use buffa::{EnumValue, Message};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    self as pb, refresh_credential_response::Outcome, CredentialRefreshFailureReason as Failure,
};
use reallyme_wallet_proto_codec::{
    refresh_credential::{
        decode_refresh_credential_request, decode_refresh_credential_response,
        encode_refresh_credential_request, encode_refresh_credential_response,
    },
    ProtoErrorReason, ProtoResult,
};

#[test]
fn request_and_response_round_trip_the_exact_local_attempt() -> ProtoResult<()> {
    let request = request();
    let encoded = encode_refresh_credential_request(&request)?;
    assert_eq!(decode_refresh_credential_request(&encoded)?, request);
    let response = committed(8);
    let encoded = encode_refresh_credential_response(&request, &response)?;
    assert_eq!(
        decode_refresh_credential_response(&request, &encoded)?,
        response
    );

    for reason in [
        Failure::InvalidTarget,
        Failure::Denied,
        Failure::AuthorizationExpired,
        Failure::Conflict,
        Failure::UnsupportedProfile,
        Failure::Unavailable,
    ] {
        let response = failure(reason);
        let encoded = encode_refresh_credential_response(&request, &response)?;
        assert_eq!(
            decode_refresh_credential_response(&request, &encoded)?,
            response
        );
    }
    Ok(())
}

#[test]
fn codec_accepts_the_longest_identifier_and_last_advanceable_revision() -> ProtoResult<()> {
    let request = request()
        .with_credential_id("x".repeat(256))
        .with_expected_revision(pb::RecordRevision {
            value: u64::MAX - 1,
        });
    let encoded = encode_refresh_credential_request(&request)?;
    assert_eq!(decode_refresh_credential_request(&encoded)?, request);
    let response = committed(u64::MAX);
    let encoded = encode_refresh_credential_response(&request, &response)?;
    assert_eq!(
        decode_refresh_credential_response(&request, &encoded)?,
        response
    );
    Ok(())
}

#[test]
fn request_rejects_invalid_local_selectors_revisions_and_retry_keys() {
    let request = request();
    for invalid in [
        pb::RefreshCredentialRequest::default(),
        request.clone().with_credential_id(""),
        request.clone().with_credential_id("x".repeat(257)),
        request.clone().with_credential_id("inventory/%2e%2e/other"),
        request
            .clone()
            .with_expected_revision(pb::RecordRevision { value: 0 }),
        request
            .clone()
            .with_expected_revision(pb::RecordRevision { value: u64::MAX }),
        request.clone().with_idempotency_key(vec![0; 32]),
        request.clone().with_idempotency_key(vec![1; 31]),
        request.with_idempotency_key(vec![1; 33]),
    ] {
        assert_eq!(
            reason(encode_refresh_credential_request(&invalid)),
            Some(ProtoErrorReason::InvalidDto)
        );
        assert_eq!(
            reason(decode_refresh_credential_request(&invalid.encode_to_vec())),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
}

#[test]
fn response_rejects_nonadvancing_revisions_and_unknown_refusals() {
    let request = request();
    for invalid in [
        pb::RefreshCredentialResponse::default(),
        committed(0),
        committed(6),
        committed(7),
        failure(Failure::Unspecified),
        pb::RefreshCredentialResponse::default()
            .with_outcome(Outcome::Failure(EnumValue::Unknown(127))),
    ] {
        assert_eq!(
            reason(encode_refresh_credential_response(&request, &invalid)),
            Some(ProtoErrorReason::InvalidDto)
        );
        assert_eq!(
            reason(decode_refresh_credential_response(
                &request,
                &invalid.encode_to_vec()
            )),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    let later_request = request.with_expected_revision(pb::RecordRevision { value: 9 });
    assert_eq!(
        reason(decode_refresh_credential_response(
            &later_request,
            &committed(8).encode_to_vec()
        )),
        Some(ProtoErrorReason::InvalidDto)
    );
}

#[test]
fn wire_rejects_oversized_unknown_truncated_and_ambiguous_fields() -> ProtoResult<()> {
    assert_eq!(
        reason(decode_refresh_credential_request(&[0; 513])),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    let request = request();
    assert_eq!(
        reason(decode_refresh_credential_response(&request, &[0; 65])),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    assert_eq!(
        reason(decode_refresh_credential_request(&[0x1a, 32, 1])),
        Some(ProtoErrorReason::TruncatedInput)
    );
    let mut wire = encode_refresh_credential_request(&request)?;
    // An added selector must not replace the credential used for authorization.
    wire.extend_from_slice(&[0x0a, 1, b'x']);
    assert_eq!(
        reason(decode_refresh_credential_request(&wire)),
        Some(ProtoErrorReason::InvalidDto)
    );
    let mut wire = encode_refresh_credential_request(&request)?;
    wire.extend_from_slice(&[0x20, 1]);
    assert_eq!(
        reason(decode_refresh_credential_request(&wire)),
        Some(ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let mut wire = encode_refresh_credential_response(&request, &committed(8))?;
    // Neither of two encoded outcomes may silently take precedence.
    wire.extend_from_slice(&[0x10, 2]);
    assert_eq!(
        reason(decode_refresh_credential_response(&request, &wire)),
        Some(ProtoErrorReason::InvalidDto)
    );
    Ok(())
}

fn request() -> pb::RefreshCredentialRequest {
    pb::RefreshCredentialRequest::default()
        .with_credential_id("wallet-credential-1")
        .with_expected_revision(pb::RecordRevision { value: 7 })
        .with_idempotency_key(vec![0x53; 32])
}

fn committed(value: u64) -> pb::RefreshCredentialResponse {
    pb::RefreshCredentialResponse::default().with_outcome(pb::RecordRevision { value }.into())
}

fn failure(reason: Failure) -> pb::RefreshCredentialResponse {
    pb::RefreshCredentialResponse::default().with_outcome(Outcome::Failure(reason.into()))
}

fn reason<T>(result: ProtoResult<T>) -> Option<ProtoErrorReason> {
    result.err().map(|error| error.reason)
}
