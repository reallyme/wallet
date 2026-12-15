// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind presentation signing to Wallet policy and authenticated public-key identity.

use reallyme_wallet_lifecycle::WalletLifecycleRecord;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::sign::{
    authorize_wallet_signing, sign_p256_presentation, AttestedSigningKey, P256_DIGEST_BYTES,
    P256_RAW_SIGNATURE_BYTES,
};
use crate::validate_boundary::{require_attested_algorithm, validate_key_attestation_freshness};
use crate::{
    KeyCustodyKind, KeyHandle, KeystoreError, KeystoreErrorReason, KeystoreResult,
    SigningAlgorithm, SigningPurpose, VerifiedKeyAttestationEvidence, WalletKeystoreBackend,
};

/// Trusted policy for one Wallet Unit's key and its permitted signing purpose.
///
/// Construct this from authenticated Wallet Unit key enrollment or equivalent
/// provider state. Keep the enrolled handle, including its creation time, and
/// expected public-key thumbprint independent of the requested handle and the
/// attestation supplied for the operation.
#[derive(ZeroizeOnDrop)]
pub struct SigningKeyPolicy {
    wallet_instance_id: NonEmptyIdentifier,
    key_handle: KeyHandle,
    purpose: SigningPurpose,
    custody: KeyCustodyKind,
    key_thumbprint: [u8; 32],
}

impl SigningKeyPolicy {
    /// Bind an enrolled handle to its Wallet Unit, purpose, custody and public key.
    pub fn new(
        wallet_instance_id: NonEmptyIdentifier,
        key_handle: KeyHandle,
        purpose: SigningPurpose,
        custody: KeyCustodyKind,
        key_thumbprint: [u8; 32],
    ) -> KeystoreResult<Self> {
        let key_thumbprint = Zeroizing::new(key_thumbprint);
        if key_thumbprint.iter().all(|byte| *byte == 0) {
            return Err(KeystoreError::new(KeystoreErrorReason::OperationRefused));
        }
        Ok(Self {
            wallet_instance_id,
            key_handle,
            purpose,
            custody,
            key_thumbprint: *key_thumbprint,
        })
    }
}

/// Verifies a P-256 prehash signature against the exact authenticated key.
pub trait P256PresentationSignatureVerifier {
    /// Resolve the expected canonical SHA-256 public-key thumbprint to trusted
    /// public-key material and verify the raw P-256 signature over the exact
    /// digest. Implementations must refuse unknown or mismatched keys.
    fn verify_p256_presentation_signature(
        &self,
        expected_key_thumbprint: &[u8; 32],
        digest: &[u8; P256_DIGEST_BYTES],
        signature: &[u8; P256_RAW_SIGNATURE_BYTES],
    ) -> KeystoreResult<()>;
}

/// One signing input and the authenticated evidence presented for it.
#[derive(ZeroizeOnDrop)]
pub struct AttestedP256Presentation<'a> {
    #[zeroize(skip)]
    key_handle: &'a KeyHandle,
    #[zeroize(skip)]
    evidence: &'a VerifiedKeyAttestationEvidence,
    now: UnixTimestamp,
    digest: [u8; P256_DIGEST_BYTES],
}

impl<'a> AttestedP256Presentation<'a> {
    /// Retain the requested handle, checked evidence and exact prehash.
    #[must_use]
    pub const fn new(
        key_handle: &'a KeyHandle,
        evidence: &'a VerifiedKeyAttestationEvidence,
        now: UnixTimestamp,
        digest: [u8; P256_DIGEST_BYTES],
    ) -> Self {
        Self {
            key_handle,
            evidence,
            now,
            digest,
        }
    }
}

/// Sign a presentation digest with a fresh, policy-bound, attested key.
///
/// Read the lifecycle record and policy from trusted Wallet state and supply a
/// fresh trusted time in the request. The backend enforces live key ownership and purpose at
/// the time of signing. The Wallet releases the signature only after the
/// signature verifier checks it against the same public-key identity.
pub fn sign_attested_wallet_p256_presentation_digest(
    backend: &(impl WalletKeystoreBackend + ?Sized),
    verifier: &(impl P256PresentationSignatureVerifier + ?Sized),
    lifecycle: &WalletLifecycleRecord,
    policy: &SigningKeyPolicy,
    request: AttestedP256Presentation<'_>,
) -> KeystoreResult<[u8; P256_RAW_SIGNATURE_BYTES]> {
    let key_handle = request.key_handle;
    let evidence = request.evidence;
    authorize_wallet_signing(lifecycle)?;
    validate_signing_policy(
        &policy.wallet_instance_id,
        lifecycle.wallet_instance_id(),
        KeySelection::from(&policy.key_handle),
        KeySelection::from(key_handle),
        policy.purpose,
    )?;
    // Promotion already checked the original challenge. Recheck time now so
    // a valid token cannot authorize signing after its freshness window.
    validate_key_attestation_freshness(
        key_handle.created_at,
        evidence.evidence().issued_at,
        request.now,
    )?;
    validate_attested_key(
        &key_handle.id,
        &evidence.evidence().key_handle_id,
        key_handle.algorithm,
        evidence.algorithm(),
        CustodyBinding {
            required: policy.custody,
            backend: backend.custody_kind(),
            authenticated: evidence.authenticated_custody(),
        },
        (&policy.key_thumbprint, evidence.key_thumbprint()),
    )?;

    let signature = Zeroizing::new(sign_p256_presentation(
        backend,
        lifecycle.wallet_instance_id(),
        key_handle,
        &request.digest,
        Some(AttestedSigningKey {
            wallet_instance_id: policy.wallet_instance_id.clone(),
            thumbprint: policy.key_thumbprint,
        }),
    )?);
    verifier.verify_p256_presentation_signature(
        &policy.key_thumbprint,
        &request.digest,
        &signature,
    )?;
    Ok(*signature)
}

struct KeySelection<'a, Id> {
    id: &'a Id,
    created_at: UnixTimestamp,
    algorithm: SigningAlgorithm,
}

impl<'a> From<&'a KeyHandle> for KeySelection<'a, reallyme_wallet_types::KeyHandleId> {
    fn from(handle: &'a KeyHandle) -> Self {
        Self {
            id: &handle.id,
            created_at: handle.created_at,
            algorithm: handle.algorithm,
        }
    }
}

fn validate_signing_policy<WalletId: Eq, KeyId: Eq>(
    policy_wallet: &WalletId,
    lifecycle_wallet: &WalletId,
    enrolled: KeySelection<'_, KeyId>,
    requested: KeySelection<'_, KeyId>,
    allowed_purpose: SigningPurpose,
) -> KeystoreResult<()> {
    if policy_wallet != lifecycle_wallet
        || enrolled.id != requested.id
        || enrolled.created_at != requested.created_at
        || allowed_purpose != SigningPurpose::OpenId4VpPresentation
    {
        return Err(KeystoreError::new(KeystoreErrorReason::OperationRefused));
    }
    if enrolled.algorithm != requested.algorithm || requested.algorithm != SigningAlgorithm::Es256 {
        return Err(KeystoreError::new(
            KeystoreErrorReason::UnsupportedAlgorithm,
        ));
    }
    Ok(())
}

struct CustodyBinding {
    required: KeyCustodyKind,
    backend: KeyCustodyKind,
    authenticated: Option<KeyCustodyKind>,
}

fn validate_attested_key<Id: Eq>(
    selected_id: &Id,
    attested_id: &Id,
    selected_algorithm: SigningAlgorithm,
    attested_algorithm: SigningAlgorithm,
    custody: CustodyBinding,
    thumbprints: (&[u8; 32], &[u8; 32]),
) -> KeystoreResult<()> {
    if selected_id != attested_id {
        return Err(KeystoreError::new(
            KeystoreErrorReason::AttestationKeyHandleMismatch,
        ));
    }
    require_attested_algorithm(selected_algorithm, attested_algorithm)?;
    let (enrolled_thumbprint, attested_thumbprint) = thumbprints;
    if custody.authenticated != Some(custody.required)
        || custody.backend != custody.required
        || !bool::from(enrolled_thumbprint.ct_eq(attested_thumbprint))
    {
        return Err(KeystoreError::new(KeystoreErrorReason::OperationRefused));
    }
    Ok(())
}

#[cfg(test)]
#[path = "attested_sign_tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "attested_sign_proof_tests.rs"]
mod proofs;
