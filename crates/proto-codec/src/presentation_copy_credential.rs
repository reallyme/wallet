// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind once-only presentation copies to protected credential material.

use crypto_sha2_256::Sha2_256Hasher;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{
    CredentialRecord, OnceOnlyPresentationCopy, PresentationCopyCredentialCommitment,
};

use crate::{
    convert::{credential_format_to_proto, encrypted_record_to_proto},
    encode::encode_message_with_limit,
    ProtoError, ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES,
};

const CREDENTIAL_MATERIAL_DOMAIN: &[u8] = b"reallyme.wallet.presentation-copy-credential.v1\0";

/// Commit to the same authenticated credential record used for preparation.
/// The provider recomputes the commitment from the protected parent during
/// admission and claim. Status-only updates preserve it. A new or re-encrypted
/// payload requires preparing a fresh copy.
pub fn presentation_copy_credential_commitment(
    record: &CredentialRecord,
) -> ProtoResult<PresentationCopyCredentialCommitment> {
    let payload = &record.encrypted_payload;
    payload
        .nonce
        .len()
        .checked_add(payload.aad.len())
        .and_then(|length| length.checked_add(payload.ciphertext.len()))
        .filter(|length| *length <= MAX_WALLET_PROTO_MESSAGE_BYTES)
        .ok_or(ProtoError::new(ProtoErrorReason::MessageTooLarge))?;
    let mut material = pb::PresentationCopyCredentialMaterialV1::default()
        .with_credential_id(record.id.as_str())
        .with_issuer_id(record.issuer_id.as_str())
        .with_format(credential_format_to_proto(record.format))
        .with_encrypted_payload(encrypted_record_to_proto(payload));
    if let Some(issuer) = &record.signed_issuer {
        material.signed_issuer = issuer.as_str().into();
    }
    if let Some(holder) = &record.holder_key_handle_id {
        material.holder_key_handle_id = holder.as_str().into();
    }
    let encoded = encode_message_with_limit(&material, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    let mut hasher = Sha2_256Hasher::new();
    hasher
        .update(CREDENTIAL_MATERIAL_DOMAIN)
        .and_then(|()| hasher.update(&encoded))
        .map_err(|_| ProtoError::new(ProtoErrorReason::MessageTooLarge))?;
    let digest = hasher
        .finalize()
        .map_err(|_| ProtoError::new(ProtoErrorReason::InvalidDto))?;
    PresentationCopyCredentialCommitment::from_bytes(digest.into_bytes())
        .ok_or(ProtoError::new(ProtoErrorReason::InvalidDto))
}

/// Check copy lineage against the authenticated parent in the storage
/// transaction that admits or claims the copy. A legacy copy without a
/// commitment cannot acquire lineage from the current parent alone.
pub fn validate_presentation_copy_credential(
    copy: &OnceOnlyPresentationCopy,
    record: &CredentialRecord,
) -> ProtoResult<()> {
    if copy.credential_id != record.id
        || copy.credential_material_commitment.is_none()
        || !copy.is_bound_to_credential_material(&presentation_copy_credential_commitment(record)?)
    {
        return Err(ProtoError::new(ProtoErrorReason::InvalidDto));
    }
    Ok(())
}
