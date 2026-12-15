// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check that only the signed-list checker can report a status outcome.

use reallyme_credential_status::{
    CredentialStatusError, CredentialStatusInvalidReason, StatusListAlgorithm, StatusListVerifier,
};

use super::{status_from_verified_list, SignatureOnlyVerifier};
use crate::InventoryErrorReason;

struct SignatureResult(Result<(), CredentialStatusError>);

impl StatusListVerifier for SignatureResult {
    fn verify_status_list(
        &self,
        _issuer: &str,
        _algorithm: StatusListAlgorithm,
        _payload: &[u8],
        _signature: &[u8],
    ) -> Result<(), CredentialStatusError> {
        self.0
    }
}

#[kani::proof]
fn signature_verifier_failure_cannot_become_an_authenticated_status() {
    use CredentialStatusError::{
        Expired, InvalidInput, InvalidSignature, NotYetValid, Revoked, Suspended,
    };

    let result = match kani::any::<u8>() {
        0 => Err(Revoked),
        1 => Err(Suspended),
        2 => Err(Expired),
        3 => Err(NotYetValid),
        4 => Err(InvalidInput(CredentialStatusInvalidReason::InvalidIndex)),
        5 => Err(InvalidSignature),
        _ => Ok(()),
    };
    let verifier = SignatureResult(result);
    let normalized = SignatureOnlyVerifier(&verifier).verify_status_list(
        "issuer",
        StatusListAlgorithm::Ed25519,
        &[],
        &[],
    );
    assert_eq!(normalized, result.map_err(|_| InvalidSignature));
    if result.is_err() {
        assert_eq!(
            status_from_verified_list(normalized)
                .err()
                .map(|error| error.reason),
            Some(InventoryErrorReason::InvalidStatusEvidence)
        );
    }
    kani::cover!(result == Err(Revoked));
    kani::cover!(result == Err(Suspended));
    kani::cover!(result.is_ok() && normalized.is_ok());
}
