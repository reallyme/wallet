// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the enrolled policy and attestation checks executed before signing.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{validate_attested_key, validate_signing_policy, CustodyBinding, KeySelection};
use crate::{KeyCustodyKind, KeystoreErrorReason, SigningAlgorithm, SigningPurpose};

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&t| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&t));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
fn signing_requires_the_exact_wallet_key_and_presentation_policy() {
    let policy_wallet: u8 = kani::any();
    let wallet: u8 = kani::any();
    let enrolled_id: u8 = kani::any();
    let requested_id: u8 = kani::any();
    let enrolled = KeySelection {
        id: &enrolled_id,
        created_at: timestamp(),
        algorithm: kani::any(),
    };
    let requested = KeySelection {
        id: &requested_id,
        created_at: timestamp(),
        algorithm: kani::any(),
    };
    let purpose: SigningPurpose = kani::any();
    let same_wallet = wallet == policy_wallet;
    let same_handle = enrolled_id == requested_id;
    let same_creation = enrolled.created_at == requested.created_at;
    let allowed_algorithm = enrolled.algorithm == SigningAlgorithm::Es256
        && requested.algorithm == SigningAlgorithm::Es256;
    let for_presentation = purpose == SigningPurpose::OpenId4VpPresentation;
    let result = validate_signing_policy(&policy_wallet, &wallet, enrolled, requested, purpose);

    let expected = if !same_wallet || !same_handle || !same_creation || !for_presentation {
        Some(KeystoreErrorReason::OperationRefused)
    } else if !allowed_algorithm {
        Some(KeystoreErrorReason::UnsupportedAlgorithm)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected);
    kani::cover!(result.is_ok());
    kani::cover!(
        !same_wallet && same_handle && same_creation && for_presentation && allowed_algorithm
    );
    kani::cover!(
        same_wallet && !same_handle && same_creation && for_presentation && allowed_algorithm
    );
    kani::cover!(
        same_wallet && same_handle && !same_creation && for_presentation && allowed_algorithm
    );
    kani::cover!(
        same_wallet && same_handle && same_creation && !for_presentation && allowed_algorithm
    );
    kani::cover!(
        same_wallet && same_handle && same_creation && for_presentation && !allowed_algorithm
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn attested_signing_requires_the_exact_authenticated_key_and_custody() {
    let (selected_id, attested_id): (u8, u8) = kani::any();
    let (selected_algorithm, attested_algorithm): (SigningAlgorithm, SigningAlgorithm) =
        kani::any();
    let (required, backend): (KeyCustodyKind, KeyCustodyKind) = kani::any();
    let reported: Option<KeyCustodyKind> = kani::any();
    let enrolled_thumbprint: [u8; 32] = kani::any();
    let attested_thumbprint: [u8; 32] = kani::any();

    let result = validate_attested_key(
        &selected_id,
        &attested_id,
        selected_algorithm,
        attested_algorithm,
        CustodyBinding {
            required,
            backend,
            authenticated: reported,
        },
        (&enrolled_thumbprint, &attested_thumbprint),
    );
    let same_handle = selected_id == attested_id;
    let same_algorithm = selected_algorithm == attested_algorithm;
    let same_backend = required == backend;
    let same_custody = reported == Some(required);
    let same_key = enrolled_thumbprint == attested_thumbprint;
    let expected = if !same_handle {
        Some(KeystoreErrorReason::AttestationKeyHandleMismatch)
    } else if !same_algorithm {
        Some(KeystoreErrorReason::AttestationAlgorithmMismatch)
    } else if !same_backend || !same_custody || !same_key {
        Some(KeystoreErrorReason::OperationRefused)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected);
    kani::cover!(result.is_ok());
    kani::cover!(same_handle && same_algorithm && !same_backend && same_custody && same_key);
    kani::cover!(same_handle && same_algorithm && same_backend && reported.is_none() && same_key);
    kani::cover!(same_handle && same_algorithm && same_backend && same_custody && !same_key);
}
