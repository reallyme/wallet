// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generation-bound dispatch through the authority that owns migration cutover.

use reallyme_wallet_lifecycle::{
    wallet_execution_input_commitment, WalletExecutionAuthorization, WalletExecutionFence,
    WalletExecutionKind,
};
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};

use crate::{
    KeyAttestationEvidence, KeyCustodyKind, KeyHandle, KeystoreError, KeystoreErrorReason,
    KeystoreResult, Signature, SigningAlgorithm, SigningInputKind, SigningPurpose, SigningRequest,
    WalletKeystore, WalletKeystoreBackend, KEY_ATTESTATION_CHALLENGE_BYTES,
};

/// Bind one approved presentation prehash to the authority's current Wallet generation.
///
/// The host calls this at approval, then retains the authorization until the signing boundary.
/// The handle and exact digest are part of the operation binding.
pub fn authorize_fenced_p256_signing(
    fence: &dyn WalletExecutionFence,
    wallet: &NonEmptyIdentifier,
    operation_id: [u8; 32],
    handle: &KeyHandle,
    digest: &[u8; 32],
) -> KeystoreResult<WalletExecutionAuthorization> {
    let input = signing_commitment(handle, digest)?;
    let generation = fence
        .execution_generation(wallet, WalletExecutionKind::Signing)
        .map_err(|_| refused())?;
    WalletExecutionAuthorization::new(
        wallet.clone(),
        generation,
        WalletExecutionKind::Signing,
        operation_id,
        input,
    )
    .map_err(|_| refused())
}

/// Keystore adapter for one approved effect in an authority-managed migration scope.
///
/// Install this adapter at the actual custody boundary. The injected backend must return a
/// signature only after the key operation is terminal. An error leaves the durable reservation
/// unresolved until the authority reconciles the exact operation.
pub struct FencedWalletKeystore<'a, K: ?Sized> {
    backend: &'a K,
    fence: &'a dyn WalletExecutionFence,
    authorization: &'a WalletExecutionAuthorization,
}

impl<'a, K: ?Sized> FencedWalletKeystore<'a, K> {
    /// Bind custody and live execution to the exact previously approved effect.
    #[must_use]
    pub const fn new(
        backend: &'a K,
        fence: &'a dyn WalletExecutionFence,
        authorization: &'a WalletExecutionAuthorization,
    ) -> Self {
        Self {
            backend,
            fence,
            authorization,
        }
    }
}

impl<K: WalletKeystore + ?Sized> WalletKeystore for FencedWalletKeystore<'_, K> {
    fn sign(&self, key_handle: &KeyHandle, request: SigningRequest) -> KeystoreResult<Signature> {
        if request.purpose() != SigningPurpose::OpenId4VpPresentation
            || request.input_kind() != SigningInputKind::P256PrehashedDigest
            || request
                .attested_key()
                .is_some_and(|(wallet, _)| wallet != request.wallet_instance_id())
        {
            return Err(refused());
        }
        let input = signing_commitment(key_handle, request.message())?;
        self.authorization
            .require_input(
                request.wallet_instance_id(),
                WalletExecutionKind::Signing,
                &input,
            )
            .map_err(|_| refused())?;
        self.fence
            .reserve_execution(self.authorization)
            .map_err(|_| refused())?;
        let signature = self.backend.sign(key_handle, request)?;
        self.fence
            .finish_execution(self.authorization)
            .map_err(|_| refused())?;
        Ok(signature)
    }

    fn attest_key(
        &self,
        key_handle: &KeyHandle,
        challenge: [u8; KEY_ATTESTATION_CHALLENGE_BYTES],
        issued_at: UnixTimestamp,
    ) -> KeystoreResult<KeyAttestationEvidence> {
        self.backend.attest_key(key_handle, challenge, issued_at)
    }
}

impl<K: WalletKeystoreBackend + ?Sized> WalletKeystoreBackend for FencedWalletKeystore<'_, K> {
    fn custody_kind(&self) -> KeyCustodyKind {
        self.backend.custody_kind()
    }
}

fn signing_commitment(handle: &KeyHandle, digest: &[u8]) -> KeystoreResult<[u8; 32]> {
    if handle.algorithm != SigningAlgorithm::Es256 || digest.len() != crate::sign::P256_DIGEST_BYTES
    {
        return Err(refused());
    }
    wallet_execution_input_commitment(&[
        handle.id.as_str().as_bytes(),
        &handle.created_at.as_seconds().to_be_bytes(),
        digest,
    ])
    .map_err(|_| refused())
}

const fn refused() -> KeystoreError {
    KeystoreError::new(KeystoreErrorReason::OperationRefused)
}
