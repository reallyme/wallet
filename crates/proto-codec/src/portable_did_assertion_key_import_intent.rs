// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical protected state for the portable DID assertion key import.

use crypto_sha2_256::{digest, SHA2_256_DIGEST_LENGTH};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    self as pb, portable_did_assertion_key_import_intent_v1::State,
};
use reallyme_wallet_types::NonEmptyIdentifier;
use zeroize::Zeroizing;

use crate::{
    decode::decode_message_with_limits,
    encode::encode_message_with_limit,
    portable_did_assertion_key::{
        validate_portable_did_assertion_key_binding, validate_portable_did_assertion_key_record,
    },
    portable_did_assertion_key_import::{
        validate_portable_did_assertion_key_import_receipt,
        validate_portable_did_assertion_key_import_request,
    },
    ProtoError, ProtoErrorReason, ProtoResult,
};

/// Maximum canonical owner payload before the adapter applies slot protection.
pub const MAX_PORTABLE_DID_ASSERTION_KEY_IMPORT_INTENT_BYTES: usize = 49_152;
const MAX_ELEMENT_MEMORY_BYTES: usize = 98_304;

/// Validate a protected state's immutable binding and pending or committed body.
/// The authorized storage owner authenticates the state and its freshness before
/// bringing it into use. Structural validation confers no authority to import.
pub fn validate_portable_did_assertion_key_import_intent(
    intent: &pb::PortableDidAssertionKeyImportIntentV1,
) -> ProtoResult<()> {
    let binding = intent.binding.as_option().ok_or_else(invalid)?;
    validate_portable_did_assertion_key_binding(binding)?;
    NonEmptyIdentifier::try_from(binding.wallet_instance_id.as_str()).map_err(|_| invalid())?;
    NonEmptyIdentifier::try_from(binding.key_record_id.as_str()).map_err(|_| invalid())?;
    NonEmptyIdentifier::try_from(binding.did_record_id.as_str()).map_err(|_| invalid())?;
    if ![
        intent.custody_intent_reference.as_slice(),
        intent.principal_scope_sha256.as_slice(),
        intent.request_digest.as_slice(),
        intent.idempotency_key.as_slice(),
    ]
    .into_iter()
    .all(valid_nonzero_32_bytes)
        || intent
            .did_revision
            .as_option()
            .is_none_or(|revision| revision.value == 0)
        || intent
            .lifecycle_revision
            .as_option()
            .is_none_or(|revision| revision.value == 0)
    {
        return Err(invalid());
    }
    match intent.state.as_ref().ok_or_else(invalid)? {
        State::PendingCandidate(candidate) => {
            validate_portable_did_assertion_key_record(candidate, binding)
        }
        State::CommittedReceipt(receipt) => {
            validate_portable_did_assertion_key_import_receipt(receipt)?;
            if receipt.key_record_id != binding.key_record_id {
                return Err(invalid());
            }
            Ok(())
        }
    }
}

/// Validate a freshly prepared intent before its protected insert-if-absent.
/// The host derives the scope from its live admission and supplies a candidate
/// already sealed under the independently provisioned Wallet KEK.
pub fn validate_pending_portable_did_assertion_key_import_intent(
    intent: &pb::PortableDidAssertionKeyImportIntentV1,
) -> ProtoResult<()> {
    if !matches!(intent.state.as_ref(), Some(State::PendingCandidate(_))) {
        return Err(invalid());
    }
    validate_portable_did_assertion_key_import_intent(intent)
}

/// Match a protected intent to the authorized lookup and exact request target.
///
/// Obtain Wallet and principal scope from the authenticated opened session
/// before querying storage. Require the current DID head, Wallet lifecycle,
/// and grant through the live import lease before committing or releasing a
/// receipt. A committed record carries no candidate for a second effect.
pub fn validate_portable_did_assertion_key_import_intent_for_request(
    intent: &pb::PortableDidAssertionKeyImportIntentV1,
    wallet_instance_id: &NonEmptyIdentifier,
    principal_scope_sha256: &[u8; SHA2_256_DIGEST_LENGTH],
    request: &pb::PortableDidAssertionKeyImportRequest,
) -> ProtoResult<()> {
    validate_portable_did_assertion_key_import_request(request)?;
    let binding = intent.binding.as_option().ok_or_else(invalid)?;
    if binding.wallet_instance_id.as_str() != wallet_instance_id.as_str()
        || intent.principal_scope_sha256.as_slice() != principal_scope_sha256
        || intent.custody_intent_reference != request.custody_intent_reference
        || binding.did != request.did
        || binding.verification_method_id != request.verification_method_id
        || binding.admitted_did_head_sha256.as_slice()
            != digest(request.expected_current_core.as_str().as_bytes()).as_bytes()
    {
        return Err(invalid());
    }
    validate_portable_did_assertion_key_import_intent(intent)
}

/// Encode the canonical owner payload for the installation-local sealed slot.
pub fn encode_portable_did_assertion_key_import_intent(
    intent: &pb::PortableDidAssertionKeyImportIntentV1,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_portable_did_assertion_key_import_intent(intent)?;
    encode_message_with_limit(intent, MAX_PORTABLE_DID_ASSERTION_KEY_IMPORT_INTENT_BYTES)
}

/// Decode only bounded, canonical owner payloads after protected slot read.
pub fn decode_portable_did_assertion_key_import_intent(
    bytes: &[u8],
) -> ProtoResult<pb::PortableDidAssertionKeyImportIntentV1> {
    let intent = decode_message_with_limits(
        bytes,
        MAX_PORTABLE_DID_ASSERTION_KEY_IMPORT_INTENT_BYTES,
        MAX_ELEMENT_MEMORY_BYTES,
    )?;
    if encode_portable_did_assertion_key_import_intent(&intent)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(intent)
}

fn valid_nonzero_32_bytes(bytes: &[u8]) -> bool {
    bytes.len() == SHA2_256_DIGEST_LENGTH && bytes.iter().any(|byte| *byte != 0)
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
