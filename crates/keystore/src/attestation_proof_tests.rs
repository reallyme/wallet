// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Prove metadata binding at key attestation promotion and freshness at use.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{
    validate_attestation_metadata, validate_key_attestation_freshness, AttestationMetadata,
};
use crate::KeystoreErrorReason;

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&t| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&t));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
#[kani::unwind(34)]
fn key_attestation_requires_the_requested_handle_and_nonzero_challenge() {
    let (expected_id, observed_id): (u8, u8) = kani::any();
    let expected: [u8; 32] = kani::any();
    let observed: [u8; 32] = kani::any();
    let document_len: usize = kani::any();
    let at = timestamp();
    let result = validate_attestation_metadata(
        &expected_id,
        at,
        AttestationMetadata {
            key_handle_id: &observed_id,
            issued_at: at,
            challenge: &observed,
            document_len,
        },
        &expected,
        at,
    );
    let valid_document = (1..=65_536).contains(&document_len);
    let bound = expected == observed && expected != [0; 32];
    let expected_error = if expected_id != observed_id {
        Some(KeystoreErrorReason::AttestationKeyHandleMismatch)
    } else if !valid_document {
        Some(KeystoreErrorReason::AttestationUnavailable)
    } else if !bound {
        Some(KeystoreErrorReason::AttestationChallengeMismatch)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected_error);
    kani::cover!(result.is_ok() && document_len == 65_536);
    kani::cover!(expected_id == observed_id && valid_document && expected == observed && !bound);
    kani::cover!(expected_id == observed_id && valid_document && expected != observed);
    kani::cover!(expected_id != observed_id && valid_document && bound);
}

#[kani::proof]
fn key_attestation_requires_current_evidence_for_this_key_generation() {
    let (created, issued, now) = (timestamp(), timestamp(), timestamp());
    let result = validate_key_attestation_freshness(created, issued, now);
    let deadline = issued.as_seconds() + 300;
    let expected_error = if created > issued {
        Some(KeystoreErrorReason::AttestationStale)
    } else if now < issued {
        Some(KeystoreErrorReason::AttestationIssuedInFuture)
    } else if now.as_seconds() > deadline {
        Some(KeystoreErrorReason::AttestationStale)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected_error);
    kani::cover!(created <= issued && now.as_seconds() == deadline && result.is_ok());
    kani::cover!(created <= issued && now.as_seconds() == deadline + 1 && result.is_err());
    kani::cover!(created > issued && issued == now && result.is_err());
    kani::cover!(created <= issued && now < issued && result.is_err());
}
