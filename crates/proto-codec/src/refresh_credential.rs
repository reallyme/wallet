// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use zeroize::Zeroizing;

use crate::{
    credential_successor_binding::invalid,
    decode::decode_message_with_limits,
    encode::encode_message_with_limit,
    native_credential_successor::{
        validate_selector, MAX_ELEMENT_MEMORY_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    },
    ProtoResult,
};

/// Validate the local selector and retry identity before provider authorization.
pub fn validate_refresh_credential_request(
    request: &pb::RefreshCredentialRequest,
) -> ProtoResult<()> {
    validate_selector(
        request.credential_id.as_str(),
        request.expected_revision.value,
        request.idempotency_key.as_slice(),
    )
}

/// Encode a validated request within the native refresh budget.
pub fn encode_refresh_credential_request(
    request: &pb::RefreshCredentialRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_refresh_credential_request(request)?;
    encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

/// Decode a bounded canonical request, rejecting ambiguous retry input.
pub fn decode_refresh_credential_request(
    bytes: &[u8],
) -> ProtoResult<pb::RefreshCredentialRequest> {
    let request = decode_message_with_limits(bytes, MAX_REQUEST_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_refresh_credential_request(&request)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(request)
}

/// Validate framing for a refusal or a revision that advances the original request.
pub fn validate_refresh_credential_response(
    request: &pb::RefreshCredentialRequest,
    response: &pb::RefreshCredentialResponse,
) -> ProtoResult<()> {
    use pb::refresh_credential_response::Outcome;

    validate_refresh_credential_request(request)?;
    match response.outcome.as_ref() {
        Some(Outcome::CommittedRevision(revision))
            if revision.value > request.expected_revision.value =>
        {
            Ok(())
        }
        Some(Outcome::Failure(reason))
            if reason.as_known().is_some_and(|reason| {
                reason != pb::CredentialRefreshFailureReason::Unspecified
            }) =>
        {
            Ok(())
        }
        _ => Err(invalid()),
    }
}

/// Encode the provider's response against the exact original request.
pub fn encode_refresh_credential_response(
    request: &pb::RefreshCredentialRequest,
    response: &pb::RefreshCredentialResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_refresh_credential_response(request, response)?;
    encode_message_with_limit(response, MAX_RESPONSE_BYTES)
}

/// Decode the bounded canonical response against the exact original request.
pub fn decode_refresh_credential_response(
    request: &pb::RefreshCredentialRequest,
    bytes: &[u8],
) -> ProtoResult<pb::RefreshCredentialResponse> {
    let response = decode_message_with_limits(bytes, MAX_RESPONSE_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_refresh_credential_response(request, &response)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(response)
}
