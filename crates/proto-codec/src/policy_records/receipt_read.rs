// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded protobuf framing for reading and comparing protected consent receipts.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{ConsentReceipt, ConsentReceiptLookup, NonEmptyIdentifier};
use zeroize::{Zeroize, Zeroizing};

use super::{
    codec::{invalid, nonzero},
    receipt::{receipt_from_proto, receipt_to_proto},
};
use crate::{
    decode::decode_message_with_limit, encode::encode_message_with_limit, ProtoResult,
    MAX_WALLET_PROTO_MESSAGE_BYTES,
};

// Three identifiers of at most 256 bytes, one digest and wire framing.
const MAX_REQUEST_BYTES: usize = 832;
// One tag and one boolean or known error value.
const MAX_VERIFICATION_RESPONSE_BYTES: usize = 2;

/// Encode lookup coordinates without conveying receipt inspection authority.
pub fn encode_get_consent_receipt_request(
    lookup: &ConsentReceiptLookup,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_message_with_limit(&lookup_to_proto(lookup)?, MAX_REQUEST_BYTES)
}

/// Validate and encode generated lookup coordinates for the Wallet executor.
pub fn encode_get_consent_receipt_request_dto(
    request: &pb::GetConsentReceiptRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    lookup_from_proto(request)?;
    encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

fn lookup_to_proto(lookup: &ConsentReceiptLookup) -> ProtoResult<pb::GetConsentReceiptRequest> {
    if lookup.request_digest.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(pb::GetConsentReceiptRequest {
        claim_namespace: lookup.claim_namespace.as_str().into(),
        relying_party_id: lookup.relying_party_id.as_str().into(),
        request_nonce: lookup.request_nonce.as_str().into(),
        request_digest: lookup.request_digest.to_vec().into(),
    })
}

/// Validate the complete lookup before the host can inspect its store.
pub fn decode_get_consent_receipt_request(bytes: &[u8]) -> ProtoResult<ConsentReceiptLookup> {
    let request =
        decode_message_with_limit::<pb::GetConsentReceiptRequest>(bytes, MAX_REQUEST_BYTES)?;
    lookup_from_proto(&request)
}

fn lookup_from_proto(request: &pb::GetConsentReceiptRequest) -> ProtoResult<ConsentReceiptLookup> {
    let id = |text| NonEmptyIdentifier::try_from(text).map_err(|_| invalid());
    let claim_namespace = id(request.claim_namespace.as_str())?;
    let relying_party_id = id(request.relying_party_id.as_str())?;
    let request_nonce = id(request.request_nonce.as_str())?;
    let mut request_digest = nonzero(&request.request_digest)?;
    let lookup = ConsentReceiptLookup {
        claim_namespace,
        relying_party_id,
        request_nonce,
        request_digest,
    };
    request_digest.zeroize();
    Ok(lookup)
}

/// Encode a historical receipt or stable failure using the generated contract.
pub fn encode_get_consent_receipt_response(
    outcome: Result<&ConsentReceipt, pb::ConsentReceiptReadErrorReason>,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    use pb::get_consent_receipt_response::Outcome;
    let outcome = match outcome {
        Ok(receipt) => {
            let dto = receipt_to_proto(receipt)?;
            receipt_from_proto(&dto)?;
            dto.into()
        }
        Err(pb::ConsentReceiptReadErrorReason::Unspecified) => return Err(invalid()),
        Err(reason) => Outcome::Error(reason.into()),
    };
    encode_message_with_limit(
        &pb::GetConsentReceiptResponse {
            outcome: Some(outcome),
        },
        MAX_WALLET_PROTO_MESSAGE_BYTES,
    )
}

/// Decode the receipt or failure received from the configured Wallet executor.
/// The generated message is evidence for inspection and carries no capability.
pub fn decode_get_consent_receipt_response(
    bytes: &[u8],
) -> ProtoResult<pb::GetConsentReceiptResponse> {
    use pb::get_consent_receipt_response::Outcome;
    let response = decode_message_with_limit::<pb::GetConsentReceiptResponse>(
        bytes,
        MAX_WALLET_PROTO_MESSAGE_BYTES,
    )?;
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Receipt(receipt) => {
            receipt_from_proto(receipt)?;
        }
        Outcome::Error(reason) => match reason.as_known() {
            Some(pb::ConsentReceiptReadErrorReason::Unspecified) | None => return Err(invalid()),
            Some(_) => {}
        },
    }
    Ok(response)
}

/// Encode a request to compare the candidate against the authorized receipt.
pub fn encode_verify_consent_receipt_request(
    lookup: &ConsentReceiptLookup,
    candidate: &ConsentReceipt,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_verify_consent_receipt_request_dto(&pb::VerifyConsentReceiptRequest {
        lookup: Some(lookup_to_proto(lookup)?).into(),
        candidate: Some(receipt_to_proto(candidate)?).into(),
    })
}

/// Validate and encode a generated verification request for the Wallet executor.
pub fn encode_verify_consent_receipt_request_dto(
    request: &pb::VerifyConsentReceiptRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let bytes = encode_message_with_limit(request, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    verify_from_proto(request)?;
    Ok(bytes)
}

/// Decode and validate the lookup and complete candidate before store access.
pub fn decode_verify_consent_receipt_request(
    bytes: &[u8],
) -> ProtoResult<(ConsentReceiptLookup, ConsentReceipt)> {
    let request = decode_message_with_limit::<pb::VerifyConsentReceiptRequest>(
        bytes,
        MAX_WALLET_PROTO_MESSAGE_BYTES,
    )?;
    verify_from_proto(&request)
}

fn verify_from_proto(
    request: &pb::VerifyConsentReceiptRequest,
) -> ProtoResult<(ConsentReceiptLookup, ConsentReceipt)> {
    let lookup = lookup_from_proto(request.lookup.as_option().ok_or_else(invalid)?)?;
    let candidate = receipt_from_proto(request.candidate.as_option().ok_or_else(invalid)?)?;
    Ok((lookup, candidate))
}

/// Encode the comparison outcome without the protected receipt.
pub fn encode_verify_consent_receipt_response(
    outcome: Result<bool, pb::ConsentReceiptReadErrorReason>,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    use pb::verify_consent_receipt_response::Outcome;
    let outcome = match outcome {
        Ok(matches) => Outcome::Matches(matches),
        Err(pb::ConsentReceiptReadErrorReason::Unspecified) => return Err(invalid()),
        Err(reason) => Outcome::Error(reason.into()),
    };
    encode_message_with_limit(
        &pb::VerifyConsentReceiptResponse {
            outcome: Some(outcome),
        },
        MAX_VERIFICATION_RESPONSE_BYTES,
    )
}

/// Decode an explicit match, mismatch, or known failure from the Wallet executor.
pub fn decode_verify_consent_receipt_response(
    bytes: &[u8],
) -> ProtoResult<pb::VerifyConsentReceiptResponse> {
    use pb::verify_consent_receipt_response::Outcome;
    let response = decode_message_with_limit::<pb::VerifyConsentReceiptResponse>(
        bytes,
        MAX_VERIFICATION_RESPONSE_BYTES,
    )?;
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Matches(_) => {}
        Outcome::Error(reason) => match reason.as_known() {
            Some(pb::ConsentReceiptReadErrorReason::Unspecified) | None => return Err(invalid()),
            Some(_) => {}
        },
    }
    Ok(response)
}
