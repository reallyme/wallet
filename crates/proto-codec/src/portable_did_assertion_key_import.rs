// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded framing for the separately authorized native DID key import.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::NonEmptyIdentifier;
use zeroize::Zeroizing;

use crate::{
    decode::decode_message_with_limits,
    encode::encode_message_with_limit,
    portable_did_assertion_key::{assertion_method_fragment, MAX_DID_KEY_IDENTIFIER_BYTES},
    ProtoError, ProtoErrorReason, ProtoResult,
};

const MAX_CORE_IDENTIFIER_BYTES: usize = 128;
const CUSTODY_INTENT_REFERENCE_BYTES: usize = 32;
const MAX_REQUEST_BYTES: usize = 2_304;
const MAX_RESPONSE_BYTES: usize = 512;
const MAX_ELEMENT_MEMORY_BYTES: usize = 16_384;

/// Validate request bounds and the exact DID-to-method relationship in the URL.
/// The configured provider owns complete DID parsing, profile selection, and
/// authorization of the currently authenticated head and the method on it.
pub fn validate_portable_did_assertion_key_import_request(
    request: &pb::PortableDidAssertionKeyImportRequest,
) -> ProtoResult<()> {
    let did = request.did.as_str();
    let method = request.verification_method_id.as_str();
    let reference = request.custody_intent_reference.as_slice();
    if !bounded_ascii(did, MAX_DID_KEY_IDENTIFIER_BYTES)
        || !valid_did_shape(did)
        || !bounded_ascii(method, MAX_DID_KEY_IDENTIFIER_BYTES)
        || assertion_method_fragment(did, method).is_none()
        || !bounded_ascii(
            request.expected_current_core.as_str(),
            MAX_CORE_IDENTIFIER_BYTES,
        )
        || reference.len() != CUSTODY_INTENT_REFERENCE_BYTES
        || reference.iter().all(|byte| *byte == 0)
    {
        return Err(invalid());
    }
    Ok(())
}

/// Encode the bounded native request for dispatch to the opened Wallet.
pub fn encode_portable_did_assertion_key_import_request(
    request: &pb::PortableDidAssertionKeyImportRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_portable_did_assertion_key_import_request(request)?;
    encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

/// Decode the exact canonical generated request under fixed bounds.
pub fn decode_portable_did_assertion_key_import_request(
    bytes: &[u8],
) -> ProtoResult<pb::PortableDidAssertionKeyImportRequest> {
    let request = decode_message_with_limits(bytes, MAX_REQUEST_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_portable_did_assertion_key_import_request(&request)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(request)
}

/// Validate a terminal receipt or the exact typed failure from the provider.
pub fn validate_portable_did_assertion_key_import_response(
    response: &pb::PortableDidAssertionKeyImportResponse,
) -> ProtoResult<()> {
    use pb::portable_did_assertion_key_import_response::Outcome;

    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Imported(receipt) => validate_portable_did_assertion_key_import_receipt(receipt)?,
        Outcome::Failure(reason) => {
            if reason.as_known().is_none_or(|reason| {
                reason == pb::PortableDidAssertionKeyImportFailureReason::Unspecified
            }) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

/// Encode the authorized provider response using the generated operation type.
pub fn encode_portable_did_assertion_key_import_response(
    response: &pb::PortableDidAssertionKeyImportResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_portable_did_assertion_key_import_response(response)?;
    encode_message_with_limit(response, MAX_RESPONSE_BYTES)
}

/// Decode the exact canonical generated terminal response under fixed bounds.
pub fn decode_portable_did_assertion_key_import_response(
    bytes: &[u8],
) -> ProtoResult<pb::PortableDidAssertionKeyImportResponse> {
    let response = decode_message_with_limits(bytes, MAX_RESPONSE_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_portable_did_assertion_key_import_response(&response)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(response)
}

pub(super) fn validate_portable_did_assertion_key_import_receipt(
    receipt: &pb::PortableDidAssertionKeyImportReceipt,
) -> ProtoResult<()> {
    NonEmptyIdentifier::try_from(receipt.key_record_id.as_str()).map_err(|_| invalid())?;
    if receipt
        .revision
        .as_option()
        .is_none_or(|revision| revision.value == 0)
    {
        return Err(invalid());
    }
    Ok(())
}

fn bounded_ascii(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn valid_did_shape(value: &str) -> bool {
    value
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(method, id)| {
            !method.is_empty()
                && method
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                && !id.is_empty()
                && !id.contains(['/', '?', '#'])
        })
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
