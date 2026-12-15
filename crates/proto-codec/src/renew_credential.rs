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
pub fn validate_renew_credential_request(request: &pb::RenewCredentialRequest) -> ProtoResult<()> {
    validate_selector(
        request.credential_id.as_str(),
        request.expected_revision.value,
        request.idempotency_key.as_slice(),
    )
}

/// Encode a validated request within the native renewal budget.
pub fn encode_renew_credential_request(
    request: &pb::RenewCredentialRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_renew_credential_request(request)?;
    encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

/// Decode a bounded canonical request, rejecting ambiguous retry input.
pub fn decode_renew_credential_request(bytes: &[u8]) -> ProtoResult<pb::RenewCredentialRequest> {
    let request = decode_message_with_limits(bytes, MAX_REQUEST_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_renew_credential_request(&request)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(request)
}

/// Validate framing for a refusal or a revision that advances the original request.
pub fn validate_renew_credential_response(
    request: &pb::RenewCredentialRequest,
    response: &pb::RenewCredentialResponse,
) -> ProtoResult<()> {
    use pb::renew_credential_response::Outcome;

    validate_renew_credential_request(request)?;
    match response.outcome.as_ref() {
        Some(Outcome::CommittedRevision(revision))
            if revision.value > request.expected_revision.value =>
        {
            Ok(())
        }
        Some(Outcome::Failure(reason))
            if reason.as_known().is_some_and(|reason| {
                reason != pb::CredentialRenewalFailureReason::Unspecified
            }) =>
        {
            Ok(())
        }
        _ => Err(invalid()),
    }
}

/// Encode the provider's response against the exact original request.
pub fn encode_renew_credential_response(
    request: &pb::RenewCredentialRequest,
    response: &pb::RenewCredentialResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_renew_credential_response(request, response)?;
    encode_message_with_limit(response, MAX_RESPONSE_BYTES)
}

/// Decode the bounded canonical response against the exact original request.
pub fn decode_renew_credential_response(
    request: &pb::RenewCredentialRequest,
    bytes: &[u8],
) -> ProtoResult<pb::RenewCredentialResponse> {
    let response = decode_message_with_limits(bytes, MAX_RESPONSE_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_renew_credential_response(request, &response)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(response)
}
