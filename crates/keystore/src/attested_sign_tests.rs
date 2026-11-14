// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use reallyme_wallet_lifecycle::{
    restore_wallet_lifecycle, LifecycleError, WalletLifecycleEvent, WalletLifecycleEvidenceKind,
    WalletLifecycleEvidenceRecord, WalletLifecycleRecord, WalletLifecycleState,
};
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier, UnixTimestamp, WalletTypesError};

use super::{
    sign_attested_wallet_p256_presentation_digest, AttestedP256Presentation,
    P256PresentationSignatureVerifier, SigningKeyPolicy, P256_DIGEST_BYTES,
    P256_RAW_SIGNATURE_BYTES,
};
use crate::{
    verify_key_attestation_evidence, KeyAttestationEvidence, KeyAttestationEvidenceVerifier,
    KeyCustodyKind, KeyHandle, KeystoreError, KeystoreErrorReason, KeystoreResult, Signature,
    SigningAlgorithm, SigningInputKind, SigningPurpose, SigningRequest,
    VerifiedKeyAttestationBinding, VerifiedKeyAttestationEvidence, WalletKeystore,
    WalletKeystoreBackend,
};

const KEY_THUMBPRINT: [u8; 32] = [7; 32];
const CHALLENGE: [u8; 32] = [11; 32];
const DIGEST: [u8; P256_DIGEST_BYTES] = [19; P256_DIGEST_BYTES];
const SIGNATURE: [u8; P256_RAW_SIGNATURE_BYTES] = [23; P256_RAW_SIGNATURE_BYTES];

struct Backend {
    expected_key: KeyHandle,
    custody: KeyCustodyKind,
    called: Cell<bool>,
}

impl WalletKeystore for Backend {
    fn sign(&self, handle: &KeyHandle, request: SigningRequest) -> KeystoreResult<Signature> {
        self.called.set(true);
        assert!(handle == &self.expected_key);
        assert_eq!(request.purpose(), SigningPurpose::OpenId4VpPresentation);
        assert_eq!(request.input_kind(), SigningInputKind::P256PrehashedDigest);
        assert_eq!(request.message(), &DIGEST);
        assert!(matches!(
            request.attested_key(),
            Some((wallet, thumbprint)) if wallet.as_str() == "wallet-1" && thumbprint == &KEY_THUMBPRINT
        ));
        Ok(Signature {
            bytes: SIGNATURE.to_vec(),
        })
    }

    fn attest_key(
        &self,
        _handle: &KeyHandle,
        _challenge: [u8; 32],
        _at: UnixTimestamp,
    ) -> KeystoreResult<KeyAttestationEvidence> {
        Err(KeystoreError::new(KeystoreErrorReason::OperationRefused))
    }
}

impl WalletKeystoreBackend for Backend {
    fn custody_kind(&self) -> KeyCustodyKind {
        self.custody
    }
}

struct SignatureVerifier {
    accept: bool,
    called: Cell<bool>,
}

impl P256PresentationSignatureVerifier for SignatureVerifier {
    fn verify_p256_presentation_signature(
        &self,
        expected_key_thumbprint: &[u8; 32],
        digest: &[u8; P256_DIGEST_BYTES],
        signature: &[u8; P256_RAW_SIGNATURE_BYTES],
    ) -> KeystoreResult<()> {
        self.called.set(true);
        assert_eq!(expected_key_thumbprint, &KEY_THUMBPRINT);
        assert_eq!(digest, &DIGEST);
        assert_eq!(signature, &SIGNATURE);
        if !self.accept {
            return Err(KeystoreError::new(KeystoreErrorReason::OperationRefused));
        }
        Ok(())
    }
}

struct AttestationVerifier {
    thumbprint: [u8; 32],
    algorithm: SigningAlgorithm,
    custody: Option<KeyCustodyKind>,
}

impl KeyAttestationEvidenceVerifier for AttestationVerifier {
    fn verify_key_attestation_evidence(
        &self,
        _evidence: &KeyAttestationEvidence,
        _now: UnixTimestamp,
    ) -> KeystoreResult<VerifiedKeyAttestationBinding> {
        let binding = VerifiedKeyAttestationBinding::new(self.algorithm, self.thumbprint)?;
        Ok(match self.custody {
            Some(custody) => binding.with_authenticated_custody(custody),
            None => binding,
        })
    }
}

#[derive(Debug)]
enum TestError {
    Lifecycle,
    Types,
    Keystore,
}

impl From<LifecycleError> for TestError {
    fn from(_error: LifecycleError) -> Self {
        Self::Lifecycle
    }
}

impl From<WalletTypesError> for TestError {
    fn from(_error: WalletTypesError) -> Self {
        Self::Types
    }
}

impl From<KeystoreError> for TestError {
    fn from(_error: KeystoreError) -> Self {
        Self::Keystore
    }
}

fn timestamp(seconds: i64) -> Result<UnixTimestamp, WalletTypesError> {
    UnixTimestamp::from_seconds(seconds)
}

fn key(id: &str, algorithm: SigningAlgorithm) -> Result<KeyHandle, WalletTypesError> {
    Ok(KeyHandle {
        id: KeyHandleId::new(id.to_owned())?,
        algorithm,
        created_at: timestamp(1)?,
    })
}

fn active_wallet(id: &str) -> Result<WalletLifecycleRecord, TestError> {
    let wallet_instance_id = NonEmptyIdentifier::new(id.to_owned())?;
    let occurred_at = timestamp(9)?;
    let evidence = WalletLifecycleEvidenceRecord {
        id: NonEmptyIdentifier::new("provisioned".to_owned())?,
        wallet_instance_id: wallet_instance_id.clone(),
        kind: WalletLifecycleEvidenceKind::Provisioning,
        event: WalletLifecycleEvent::CompleteProvisioning,
        occurred_at,
        authority_id: NonEmptyIdentifier::new("provider".to_owned())?,
        evidence_ref: NonEmptyIdentifier::new("provisioning-evidence".to_owned())?,
        evidence_digest: vec![1],
    };
    Ok(restore_wallet_lifecycle(
        wallet_instance_id,
        WalletLifecycleState::Active,
        occurred_at,
        Some(evidence.event),
        None,
        None,
        Some(evidence),
    )?)
}

fn attestation(
    handle: &KeyHandle,
    custody: Option<KeyCustodyKind>,
    thumbprint: [u8; 32],
) -> Result<VerifiedKeyAttestationEvidence, TestError> {
    let issued_at = timestamp(10)?;
    let evidence = KeyAttestationEvidence {
        key_handle_id: handle.id.clone(),
        evidence: vec![1, 2, 3],
        issued_at,
        challenge: CHALLENGE,
    };
    Ok(verify_key_attestation_evidence(
        handle,
        evidence,
        &CHALLENGE,
        issued_at,
        &AttestationVerifier {
            thumbprint,
            algorithm: handle.algorithm,
            custody,
        },
    )?)
}

fn policy(
    wallet: &WalletLifecycleRecord,
    handle: &KeyHandle,
    purpose: SigningPurpose,
) -> Result<SigningKeyPolicy, TestError> {
    Ok(SigningKeyPolicy::new(
        wallet.wallet_instance_id().clone(),
        handle.clone(),
        purpose,
        KeyCustodyKind::PlatformSecureArea,
        KEY_THUMBPRINT,
    )?)
}

#[test]
fn releases_only_a_signature_verified_against_the_enrolled_key_and_digest() -> Result<(), TestError>
{
    let wallet = active_wallet("wallet-1")?;
    let handle = key("key-1", SigningAlgorithm::Es256)?;
    let policy = policy(&wallet, &handle, SigningPurpose::OpenId4VpPresentation)?;
    let evidence = attestation(
        &handle,
        Some(KeyCustodyKind::PlatformSecureArea),
        KEY_THUMBPRINT,
    )?;

    for accept in [false, true] {
        let backend = Backend {
            expected_key: handle.clone(),
            custody: KeyCustodyKind::PlatformSecureArea,
            called: Cell::new(false),
        };
        let verifier = SignatureVerifier {
            accept,
            called: Cell::new(false),
        };
        let result = sign_attested_wallet_p256_presentation_digest(
            &backend,
            &verifier,
            &wallet,
            &policy,
            AttestedP256Presentation::new(&handle, &evidence, timestamp(310)?, DIGEST),
        );
        if accept {
            assert_eq!(result?, SIGNATURE);
        } else {
            assert!(
                matches!(result, Err(error) if error.reason == KeystoreErrorReason::OperationRefused)
            );
        }
        assert!(backend.called.get());
        assert!(verifier.called.get());
    }
    Ok(())
}

#[test]
fn rejects_mismatched_policy_or_attestation_before_signing() -> Result<(), TestError> {
    use KeyCustodyKind::{PlatformSecureArea, VaultService};
    use KeystoreErrorReason::{
        AttestationAlgorithmMismatch, AttestationKeyHandleMismatch, AttestationStale,
        OperationRefused, UnsupportedAlgorithm, WalletNotActive,
    };
    let wallet = active_wallet("wallet-1")?;
    let other_wallet = active_wallet("wallet-2")?;
    let inactive = reallyme_wallet_lifecycle::new_wallet_lifecycle(
        wallet.wallet_instance_id().clone(),
        timestamp(9)?,
    );
    let handle = key("key-1", SigningAlgorithm::Es256)?;
    let other_key = key("key-2", SigningAlgorithm::Es256)?;
    let wrong_algorithm = key("key-1", SigningAlgorithm::Ed25519)?;
    let mut replaced_key = handle.clone();
    replaced_key.created_at = timestamp(5)?;
    let enrolled_policy = policy(&wallet, &handle, SigningPurpose::OpenId4VpPresentation)?;
    let other_purpose = policy(&wallet, &handle, SigningPurpose::WalletUnitAttestation)?;
    let evidence = attestation(&handle, Some(PlatformSecureArea), KEY_THUMBPRINT)?;
    let other_handle = attestation(&other_key, Some(PlatformSecureArea), KEY_THUMBPRINT)?;
    let other_public_key = attestation(&handle, Some(PlatformSecureArea), [8; 32])?;
    let other_algorithm = attestation(&wrong_algorithm, Some(PlatformSecureArea), KEY_THUMBPRINT)?;
    let other_custody = attestation(&handle, Some(VaultService), KEY_THUMBPRINT)?;
    let no_custody = attestation(&handle, None, KEY_THUMBPRINT)?;
    let verifier = SignatureVerifier {
        accept: true,
        called: Cell::new(false),
    };
    for (lifecycle, policy, selected, proof, custody, now, reason) in [
        (
            &other_wallet,
            &enrolled_policy,
            &handle,
            &evidence,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &inactive,
            &enrolled_policy,
            &handle,
            &evidence,
            PlatformSecureArea,
            11,
            WalletNotActive,
        ),
        (
            &wallet,
            &enrolled_policy,
            &other_key,
            &evidence,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &replaced_key,
            &evidence,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &wrong_algorithm,
            &evidence,
            PlatformSecureArea,
            11,
            UnsupportedAlgorithm,
        ),
        (
            &wallet,
            &other_purpose,
            &handle,
            &evidence,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &other_handle,
            PlatformSecureArea,
            11,
            AttestationKeyHandleMismatch,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &other_public_key,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &other_algorithm,
            PlatformSecureArea,
            11,
            AttestationAlgorithmMismatch,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &other_custody,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &no_custody,
            PlatformSecureArea,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &evidence,
            VaultService,
            11,
            OperationRefused,
        ),
        (
            &wallet,
            &enrolled_policy,
            &handle,
            &evidence,
            PlatformSecureArea,
            311,
            AttestationStale,
        ),
    ] {
        let backend = Backend {
            expected_key: handle.clone(),
            custody,
            called: Cell::new(false),
        };
        let result = sign_attested_wallet_p256_presentation_digest(
            &backend,
            &verifier,
            lifecycle,
            policy,
            AttestedP256Presentation::new(selected, proof, timestamp(now)?, DIGEST),
        );
        assert!(matches!(result, Err(error) if error.reason == reason));
        assert!(!backend.called.get());
        assert!(!verifier.called.get());
    }
    Ok(())
}
