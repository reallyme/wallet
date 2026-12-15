// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded framing for the separate offer-acceptance capability.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{CredentialRecordId, OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES};
use zeroize::Zeroizing;

use crate::{ProtoError, ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES};

/// Decode the launch and validate its attempt identity and required offer.
/// Protocol validation and authenticated approval remain the configured
/// executor's responsibility; decoding never authorizes issuance.
pub fn decode_accept_credential_offer_request(
    bytes: &[u8],
) -> ProtoResult<pb::AcceptCredentialOfferRequest> {
    let request = crate::decode::decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    validate_request(&request)?;
    Ok(request)
}

/// Encode the exact launch with the same attempt checks used on admission.
pub fn encode_accept_credential_offer_request(
    request: &pb::AcceptCredentialOfferRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_request(request)?;
    crate::encode::encode_message_with_limit(request, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Encode the authorized scope and complete canonical launch digest for replay binding.
pub fn encode_credential_offer_attempt_scope(
    scope: &pb::CredentialOfferAttemptScope,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier};

    const MAX_SCOPE_BYTES: usize = 640;
    NonEmptyIdentifier::try_from(scope.wallet_instance_id.as_str()).map_err(|_| invalid())?;
    KeyHandleId::try_from(scope.holder_key_handle_id.as_str()).map_err(|_| invalid())?;
    for digest in [&scope.principal_scope, &scope.launch_sha256] {
        if digest.len() != OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES
            || digest.iter().all(|byte| *byte == 0)
        {
            return Err(invalid());
        }
    }
    crate::encode::encode_message_with_limit(scope, MAX_SCOPE_BYTES)
}

/// Encode the minimized stored-stage snapshot included in an atomic issuance commit.
pub fn encode_stored_issuance_snapshot(
    snapshot: &pb::OpenId4VciIssuanceSnapshot,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    if snapshot.stage.as_known() != Some(pb::OpenId4VciIssuanceStage::CredentialStored) {
        return Err(invalid());
    }
    crate::convert::validate_stored_issuance_snapshot(snapshot).map_err(|_| invalid())?;
    crate::encode::encode_message_with_limit(snapshot, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Decode a terminal outcome, refusing absent outcomes or invalid record IDs.
/// A successful DTO does not establish storage or verification provenance.
pub fn decode_accept_credential_offer_response(
    bytes: &[u8],
) -> ProtoResult<pb::AcceptCredentialOfferResponse> {
    let response = crate::decode::decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    validate_response(&response)?;
    Ok(response)
}

/// Encode a terminal outcome after the executor's durable commit and readback.
pub fn encode_accept_credential_offer_response(
    response: &pb::AcceptCredentialOfferResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_response(response)?;
    crate::encode::encode_message_with_limit(response, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}

fn validate_request(request: &pb::AcceptCredentialOfferRequest) -> ProtoResult<()> {
    if request.idempotency_key.len() != OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES
        || request.idempotency_key.iter().all(|byte| *byte == 0)
        || request
            .offer
            .as_option()
            .and_then(|offer| offer.payload.as_ref())
            .is_none()
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_response(response: &pb::AcceptCredentialOfferResponse) -> ProtoResult<()> {
    let failure = response.failure_reason.as_known().ok_or_else(invalid)?;
    match response.outcome.as_ref().ok_or_else(invalid)? {
        pb::accept_credential_offer_response::Outcome::Result(result) => {
            if failure != pb::AcceptCredentialOfferFailureReason::Unspecified {
                return Err(invalid());
            }
            CredentialRecordId::try_from(result.credential_id.as_str()).map_err(|_| invalid())?;
        }
        pb::accept_credential_offer_response::Outcome::Error(error) => {
            crate::credential_offer_failure::validate_failure(failure, error)?;
        }
    }
    Ok(())
}
