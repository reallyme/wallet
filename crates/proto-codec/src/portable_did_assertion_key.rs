// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical framing for the independently wrapped DID assertion key.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1::CredentialFormat;
use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::PlatformKeyPurpose;
use reallyme_ssi_proto::generated::proto::identity::{
    credential::v1::__buffa::oneof::key_assurance::Kind as AssuranceKind,
    did::v1::VerificationMethodType,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use zeroize::Zeroizing;

use crate::{
    decode::decode_message_with_limits,
    encode::encode_message_with_limit,
    key_storage::validate_portable_key_storage_policy,
    key_storage_hardware::{canonical_p256_public_key, key_material_matches_public_key},
    ProtoError, ProtoErrorReason, ProtoResult,
};

const DID_ME_PREFIX: &str = "did:me:me1";
pub(super) const MAX_DID_KEY_IDENTIFIER_BYTES: usize = 1_024;
const MAX_KEY_SET_BYTES: usize = 4_096;
const MAX_ENVELOPE_BYTES: usize = 16_384;
const MAX_BOUND_RECORD_BYTES: usize = 32_768;
const MAX_ELEMENT_MEMORY_BYTES: usize = 65_536;
const SHA256_BYTES: usize = 32;
const COMPRESSED_P256_BYTES: usize = 33;
const KEY_WRAP_BLOCK_BYTES: usize = 8;
const MIN_WRAPPED_ENVELOPE_BYTES: usize = 3 * KEY_WRAP_BLOCK_BYTES;
const MAX_WRAPPED_ENVELOPE_BYTES: usize = MAX_ENVELOPE_BYTES + KEY_WRAP_BLOCK_BYTES;
// Field 3 uses a one-byte tag and a one-byte length for all permitted padding.
const PADDING_FIELD_OVERHEAD_BYTES: usize = 2;

/// Check a trusted binding's shape and borrow the exact did:me method fragment.
///
/// The caller authenticates the Wallet authority, DID head and assertion relationship.
/// The fragment includes its leading `#` and is the verification-method ID
/// used by the SSI export. Shape validation conveys no authority to import or use the key.
pub fn validate_portable_did_assertion_key_binding(
    binding: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<&str> {
    if ![
        binding.wallet_instance_id.as_str(),
        binding.key_record_id.as_str(),
        binding.did_record_id.as_str(),
        binding.did.as_str(),
        binding.verification_method_id.as_str(),
    ]
    .into_iter()
    .all(valid_identifier)
    {
        return Err(invalid_envelope());
    }
    binding
        .did
        .strip_prefix(DID_ME_PREFIX)
        .filter(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        .ok_or_else(invalid_envelope)?;
    let fragment = assertion_method_fragment(
        binding.did.as_str(),
        binding.verification_method_id.as_str(),
    )
    .ok_or_else(invalid_envelope)?;
    if !is_nonzero_digest(&binding.admitted_did_head_sha256)
        || !is_nonzero_digest(&binding.wrapping_key_reference)
        || binding.wrapping_key_epoch == 0
        || binding.credential_format.as_known()
            != Some(CredentialFormat::CREDENTIAL_FORMAT_DC_SD_JWT)
        || binding.p256_public_key_sec1_compressed.len() != COMPRESSED_P256_BYTES
        || canonical_p256_public_key(binding.p256_public_key_sec1_compressed.as_slice()).is_none_or(
            |canonical| canonical.as_slice() != binding.p256_public_key_sec1_compressed.as_slice(),
        )
    {
        return Err(invalid_envelope());
    }
    Ok(fragment)
}

/// Encode zeroizing AES-KW plaintext for a trusted, SSI-validated key-set export.
///
/// The custody provider must wrap these bytes under its independent Wallet KEK before
/// persistence. The codec owns padding so two encodings cannot name the same key.
pub fn encode_portable_did_assertion_key_envelope(
    mut envelope: pb::PortableDidAssertionKeyEnvelopeV1,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_envelope(&envelope)?;
    if !envelope.key_wrap_padding.is_empty() {
        return Err(invalid_envelope());
    }
    let unpadded = encode_message_with_limit(&envelope, MAX_ENVELOPE_BYTES)?;
    let pad = padding_bytes(unpadded.len())?;
    if pad == 0 {
        return Ok(unpadded);
    }
    drop(unpadded);
    envelope.key_wrap_padding = vec![0; pad].into();
    encode_message_with_limit(&envelope, MAX_ENVELOPE_BYTES)
}

/// Check an authenticated inner envelope against the independently admitted binding.
///
/// Pass only authenticated AES-KW plaintext. Before using the key, the SSI owner
/// still validates the canonical export, sole verification method and key pair.
/// The returned generated owner has its framing padding removed.
pub fn decode_portable_did_assertion_key_envelope(
    bytes: &[u8],
    expected: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<pb::PortableDidAssertionKeyEnvelopeV1> {
    if !bytes.len().is_multiple_of(KEY_WRAP_BLOCK_BYTES) {
        return Err(invalid_envelope());
    }
    let mut envelope: pb::PortableDidAssertionKeyEnvelopeV1 =
        decode_message_with_limits(bytes, MAX_ENVELOPE_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    validate_envelope(&envelope)?;
    if envelope.binding.as_option() != Some(expected)
        || envelope.key_wrap_padding.len() > KEY_WRAP_BLOCK_BYTES
        || envelope.key_wrap_padding.iter().any(|byte| *byte != 0)
    {
        return Err(invalid_envelope());
    }
    let padding = core::mem::take(&mut envelope.key_wrap_padding);
    let unpadded = encode_message_with_limit(&envelope, MAX_ENVELOPE_BYTES)?;
    if padding.len() != padding_bytes(unpadded.len())? {
        return Err(invalid_envelope());
    }
    drop(unpadded);
    envelope.key_wrap_padding = padding;
    if encode_message_with_limit(&envelope, MAX_ENVELOPE_BYTES)?.as_slice() != bytes {
        return Err(invalid_envelope());
    }
    envelope.key_wrap_padding.clear();
    Ok(envelope)
}

/// Match the empty record projection to an independently admitted binding before wrapping.
pub fn validate_portable_did_assertion_key_template(
    record: &pb::PortableKeyStorageRecord,
    expected: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<()> {
    if !record.wrapped_identity_key_set.is_empty() {
        return Err(invalid_envelope());
    }
    validate_record_binding(record, expected)
}

/// Validate a wrapped DID record against the original protected admission.
pub fn validate_portable_did_assertion_key_record(
    record: &pb::PortableKeyStorageRecord,
    expected: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<()> {
    let wrapped_len = record.wrapped_identity_key_set.len();
    if !(MIN_WRAPPED_ENVELOPE_BYTES..=MAX_WRAPPED_ENVELOPE_BYTES).contains(&wrapped_len)
        || !wrapped_len.is_multiple_of(KEY_WRAP_BLOCK_BYTES)
    {
        return Err(invalid_envelope());
    }
    validate_record_binding(record, expected)
}

/// Encode a wrapped DID record for the authorized DID import store.
pub fn encode_portable_did_assertion_key_record(
    record: &pb::PortableKeyStorageRecord,
    expected: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_portable_did_assertion_key_record(record, expected)?;
    encode_message_with_limit(record, MAX_BOUND_RECORD_BYTES)
}

/// Decode an authenticated store record against its independent admission binding.
pub fn decode_portable_did_assertion_key_record(
    bytes: &[u8],
    expected: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<pb::PortableKeyStorageRecord> {
    let record =
        decode_message_with_limits(bytes, MAX_BOUND_RECORD_BYTES, MAX_ELEMENT_MEMORY_BYTES)?;
    if encode_portable_did_assertion_key_record(&record, expected)?.as_slice() != bytes {
        return Err(invalid_envelope());
    }
    Ok(record)
}

fn validate_record_binding(
    record: &pb::PortableKeyStorageRecord,
    binding: &pb::PortableDidAssertionKeyBindingV1,
) -> ProtoResult<()> {
    if record.did_assertion_binding.as_option() != Some(binding) {
        return Err(invalid_envelope());
    }
    validate_portable_key_storage_policy(record)?;
    validate_portable_did_assertion_key_binding(binding)?;
    let method = record
        .verification_method
        .as_option()
        .ok_or_else(invalid_envelope)?;
    let key = record
        .credential_subject_key
        .as_option()
        .ok_or_else(invalid_envelope)?;
    if record.record_id != binding.key_record_id
        || record.did_record_id != binding.did_record_id
        || method.id.as_str() != binding.verification_method_id.as_str()
        || method.controller.as_str() != binding.did.as_str()
        || method.r#type.as_known()
            != Some(VerificationMethodType::VERIFICATION_METHOD_TYPE_MULTIKEY)
        || record.purpose.as_known() != Some(PlatformKeyPurpose::PLATFORM_KEY_PURPOSE_SIGNING)
        || record.credential_formats.len() != 1
        || record.credential_formats.first().copied() != Some(binding.credential_format)
        || !matches!(
            key.assurance
                .as_option()
                .and_then(|assurance| assurance.kind.as_ref()),
            Some(AssuranceKind::None(_)),
        )
        || !key_material_matches_public_key(
            key,
            Some(method),
            binding.p256_public_key_sec1_compressed.as_slice(),
        )
    {
        return Err(invalid_envelope());
    }
    Ok(())
}

fn validate_envelope(envelope: &pb::PortableDidAssertionKeyEnvelopeV1) -> ProtoResult<()> {
    let binding = envelope.binding.as_option().ok_or_else(invalid_envelope)?;
    validate_portable_did_assertion_key_binding(binding)?;
    if envelope.ssi_key_set_export.is_empty()
        || envelope.ssi_key_set_export.len() > MAX_KEY_SET_BYTES
    {
        return Err(invalid_envelope());
    }
    Ok(())
}

fn padding_bytes(unpadded: usize) -> ProtoResult<usize> {
    if unpadded.is_multiple_of(KEY_WRAP_BLOCK_BYTES) {
        return Ok(0);
    }
    let with_header = unpadded
        .checked_add(PADDING_FIELD_OVERHEAD_BYTES)
        .ok_or_else(invalid_envelope)?;
    KEY_WRAP_BLOCK_BYTES
        .checked_sub(with_header % KEY_WRAP_BLOCK_BYTES)
        .ok_or_else(invalid_envelope)
}

pub(super) fn assertion_method_fragment<'a>(did: &str, method: &'a str) -> Option<&'a str> {
    let fragment = method.strip_prefix(did)?;
    let body = fragment.strip_prefix('#')?;
    (!body.is_empty() && !body.contains('#')).then_some(fragment)
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_DID_KEY_IDENTIFIER_BYTES
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
}

fn is_nonzero_digest(bytes: &[u8]) -> bool {
    bytes.len() == SHA256_BYTES && bytes.iter().any(|byte| *byte != 0)
}

const fn invalid_envelope() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
