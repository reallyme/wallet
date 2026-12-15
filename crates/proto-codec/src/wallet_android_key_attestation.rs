// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Derive an Android hardware attestation challenge from protected Wallet scope.

/// Hardware custody tiers admitted by Wallet attestation policy.
pub use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::PlatformKeySecurityLevel;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier};
use zeroize::Zeroizing;

use crate::convert::unix_timestamp_from_proto;
use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::wallet_open::WALLET_OPEN_BINDING_BYTES;
use crate::wallet_session::validate_wallet_managed_session_binding;
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

const MAX_SCOPE_BYTES: usize = 2_048;
const MAX_GRANT_BYTES: usize = 2_112;
const CHALLENGE_DOMAIN: &[u8] = b"reallyme-wallet-android-key-attestation-v1\0";

/// Derive the exact bytes to send to Android KeyMint and verify in its certificate.
///
/// The host supplies the scope from an active, redeemed session and an authorized
/// operation. This function binds that scope to the certificate challenge. It
/// does not authenticate the session, consume the nonce, or verify the chain.
pub fn wallet_android_key_attestation_challenge(
    scope: &pb::WalletAndroidKeyAttestationScopeV1,
) -> ProtoResult<Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>> {
    validate_scope(scope)?;
    // KeyMint needs this challenge before the selected key exists. The
    // certificate authenticates its public key and the reserved-handle
    // challenge together. Verify the exact SPKI against custody afterward.
    let scope_bytes = encode_message_with_limit(scope, MAX_SCOPE_BYTES)?;
    let capacity = CHALLENGE_DOMAIN
        .len()
        .checked_add(scope_bytes.len())
        .ok_or_else(too_large)?;
    let mut input = Zeroizing::new(Vec::new());
    input.try_reserve_exact(capacity).map_err(|_| too_large())?;
    input.extend_from_slice(CHALLENGE_DOMAIN);
    input.extend_from_slice(&scope_bytes);
    Ok(Zeroizing::new(crypto_sha2_256::digest(&input).into_bytes()))
}

/// Match the installation device's independently resolved key before hashing.
pub fn wallet_android_key_attestation_challenge_for_device(
    scope: &pb::WalletAndroidKeyAttestationScopeV1,
    device_spki_der: &[u8],
) -> ProtoResult<Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>> {
    if wallet_android_key_attestation_spki_commitment(device_spki_der)?.as_slice()
        != scope.device_spki_sha256.as_slice()
    {
        return Err(invalid());
    }
    wallet_android_key_attestation_challenge(scope)
}

/// Commit an Android P-256 SubjectPublicKeyInfo from independent custody.
///
/// Android uses the named curve and an uncompressed point. Reject other
/// representations before computing the digest used by the grant fence.
#[cfg(feature = "native")]
pub fn wallet_android_key_attestation_spki_commitment(
    spki_der: &[u8],
) -> ProtoResult<Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>> {
    const P256_UNCOMPRESSED_SPKI_BYTES: usize = 91;
    if spki_der.len() != P256_UNCOMPRESSED_SPKI_BYTES {
        return Err(invalid());
    }
    drop(Zeroizing::new(
        crypto_p256::public_key_from_spki_der(spki_der).map_err(|_| invalid())?,
    ));
    Ok(Zeroizing::new(
        crypto_sha2_256::digest(spki_der).into_bytes(),
    ))
}

/// The selected Crypto SPKI parser is available only in the native lane.
#[cfg(not(feature = "native"))]
pub fn wallet_android_key_attestation_spki_commitment(
    _spki_der: &[u8],
) -> ProtoResult<Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>> {
    Err(ProtoError::new(ProtoErrorReason::UnsupportedSchema))
}

/// Encode exactly one validated local attestation grant for the protected store.
pub fn encode_wallet_android_key_attestation_grant(
    grant: &pb::WalletAndroidKeyAttestationGrantV1,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_grant(grant)?;
    encode_message_with_limit(grant, MAX_GRANT_BYTES)
}

/// Recover only canonical bytes from the authenticated local grant slot.
pub fn decode_wallet_android_key_attestation_grant(
    bytes: &[u8],
) -> ProtoResult<pb::WalletAndroidKeyAttestationGrantV1> {
    let grant = decode_message_with_limit(bytes, MAX_GRANT_BYTES)?;
    let canonical = encode_wallet_android_key_attestation_grant(&grant)?;
    if canonical.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(grant)
}

fn validate_grant(grant: &pb::WalletAndroidKeyAttestationGrantV1) -> ProtoResult<()> {
    let scope = grant.scope.as_option().ok_or_else(invalid)?;
    validate_scope(scope)?;
    if let Some(value) = grant.consumed_at.as_option() {
        let consumed_at = timestamp(Some(value))?;
        let attested_key = &grant.attested_key_spki_sha256;
        if consumed_at < timestamp(scope.issued_at.as_option())?
            || consumed_at >= timestamp(scope.expires_at.as_option())?
            || attested_key.len() != WALLET_OPEN_BINDING_BYTES
            || attested_key.iter().all(|byte| *byte == 0)
        {
            return Err(invalid());
        }
    } else if !grant.attested_key_spki_sha256.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

fn validate_scope(scope: &pb::WalletAndroidKeyAttestationScopeV1) -> ProtoResult<()> {
    let session = scope.session.as_option().ok_or_else(invalid)?;
    validate_wallet_managed_session_binding(session)?;
    NonEmptyIdentifier::try_from(scope.wallet_provider_id.as_str()).map_err(|_| invalid())?;
    KeyHandleId::try_from(scope.selected_key_handle_id.as_str()).map_err(|_| invalid())?;
    if !scope
        .session_revision
        .as_option()
        .is_some_and(|revision| revision.value != 0)
        || !matches!(
            scope.minimum_security_level.as_known(),
            Some(
                PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT
                    | PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX
            )
        )
    {
        return Err(invalid());
    }

    for value in [&scope.device_spki_sha256, &scope.request_nonce] {
        if value.len() != WALLET_OPEN_BINDING_BYTES || value.iter().all(|byte| *byte == 0) {
            return Err(invalid());
        }
    }
    let issued_at = timestamp(scope.issued_at.as_option())?;
    let expires_at = timestamp(scope.expires_at.as_option())?;
    if issued_at < timestamp(session.authenticated_at.as_option())?
        || issued_at >= expires_at
        || expires_at > timestamp(session.expires_at.as_option())?
    {
        return Err(invalid());
    }
    Ok(())
}

fn timestamp(value: Option<&pb::UnixTimestamp>) -> ProtoResult<i64> {
    Ok(unix_timestamp_from_proto(value.ok_or_else(invalid)?)?.as_seconds())
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}

const fn too_large() -> ProtoError {
    ProtoError::new(ProtoErrorReason::MessageTooLarge)
}
