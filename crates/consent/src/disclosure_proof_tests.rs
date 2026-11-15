// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Symbolic checks for the policy applied before Wallet releases a disclosure capability.

use reallyme_wallet_types::MAX_SAFE_UNIX_TIMESTAMP_SECONDS;

use super::{
    validate_disclosed_scope, validate_live_binding, validate_receipt_context, ConsentActionKind,
    ConsentDerivationMode, ConsentErrorReason, LiveBinding, UnixTimestamp,
    CONSENT_REQUEST_DIGEST_BYTES, MAX_CONSENT_SCOPE_ATTRIBUTES, SIGNER_FINGERPRINT_BYTES,
};

#[kani::proof]
#[kani::unwind(40)]
fn live_request_requires_exact_nonce_digest_and_signer() {
    let approved_digest: [u8; CONSENT_REQUEST_DIGEST_BYTES] = kani::any();
    let live_digest: [u8; CONSENT_REQUEST_DIGEST_BYTES] = kani::any();
    let approved_fingerprint: [u8; SIGNER_FINGERPRINT_BYTES] = kani::any();
    let live_fingerprint: [u8; SIGNER_FINGERPRINT_BYTES] = kani::any();
    let approved_signed: bool = kani::any();
    let live_signed: bool = kani::any();
    let approved_nonce: u8 = kani::any();
    let live_nonce: u8 = kani::any();
    let nonce_matches = approved_nonce == live_nonce;
    let approved = LiveBinding {
        nonce: &approved_nonce,
        request_digest: &approved_digest,
        signer_fingerprint: approved_signed.then_some(&approved_fingerprint),
    };
    let live = LiveBinding {
        nonce: &live_nonce,
        request_digest: &live_digest,
        signer_fingerprint: live_signed.then_some(&live_fingerprint),
    };
    // Independent input bytes cover equality and inequality without an
    // additional aliasing choice for the solver.
    let digest_matches = approved_digest == live_digest;
    let signer_matches = approved_signed == live_signed
        && (!approved_signed || approved_fingerprint == live_fingerprint);
    let result = validate_live_binding(approved, live);

    assert_eq!(
        result.is_ok(),
        nonce_matches && digest_matches && signer_matches
    );
    if let Err(error) = result {
        assert_eq!(error.reason, ConsentErrorReason::RequestBindingMismatch);
    }
    kani::cover!(result.is_ok() && approved_signed && live_signed);
    kani::cover!(result.is_ok() && !approved_signed && !live_signed);
    kani::cover!(!nonce_matches && digest_matches && signer_matches && result.is_err());
    kani::cover!(nonce_matches && !digest_matches && signer_matches && result.is_err());
    kani::cover!(
        nonce_matches && digest_matches && approved_signed && !live_signed && result.is_err()
    );
    kani::cover!(
        nonce_matches && digest_matches && !approved_signed && live_signed && result.is_err()
    );
    kani::cover!(
        nonce_matches
            && digest_matches
            && approved_signed
            && live_signed
            && !signer_matches
            && result.is_err()
    );
}

#[kani::proof]
#[kani::unwind(40)]
fn receipt_disclosure_requires_exact_context_within_approved_window() {
    let approved: [u8; CONSENT_REQUEST_DIGEST_BYTES] = kani::any();
    let live: [u8; CONSENT_REQUEST_DIGEST_BYTES] = kani::any();
    let timestamp =
        || kani::any_where(|&seconds| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&seconds));
    let (now, start, end) = (timestamp(), timestamp(), timestamp());
    let times = (
        UnixTimestamp::from_seconds(now),
        UnixTimestamp::from_seconds(start),
        UnixTimestamp::from_seconds(end),
    );
    let (Ok(observed), Ok(captured), Ok(expires)) = times else {
        assert!(false, "invalid proof fixture");
        return;
    };
    let result = validate_receipt_context(observed, captured, expires, &approved, &live);

    let digest_matches = approved == live;
    assert_eq!(
        result.is_ok(),
        (start..end).contains(&now) && digest_matches
    );
    if let Err(error) = result {
        assert_eq!(error.reason, ConsentErrorReason::PolicyContextMismatch);
    }
    kani::cover!(now == start && result.is_ok());
    kani::cover!(now == end && start < end && digest_matches && result.is_err());
    kani::cover!(now < start && now < end && digest_matches && result.is_err());
    kani::cover!((start..end).contains(&now) && !digest_matches && result.is_err());
}

#[kani::proof]
#[kani::unwind(5)]
fn final_disclosure_rejects_unapproved_duplicate_and_hidden_attributes() {
    // Compare symbolic labels to exercise every equality partition without
    // involving the parser or allocator for Wallet's validated attribute type.
    let approved: [u8; 2] = kani::any();
    kani::assume(approved[0] != approved[1]);
    let disclosed: [u8; 3] = kani::any();
    // Enumerate each length without a symbolic machine-width slice index.
    let disclosed = match (kani::any::<bool>(), kani::any::<bool>()) {
        (false, false) => &disclosed[..0],
        (false, true) => &disclosed[..1],
        (true, false) => &disclosed[..2],
        (true, true) => &disclosed[..],
    };
    let count = disclosed.len();
    let action = arbitrary_action();
    let first_mode = arbitrary_derivation_mode();
    let second_mode = arbitrary_derivation_mode();
    let inputs = [(&approved[0], first_mode), (&approved[1], second_mode)];
    let result = validate_disclosed_scope(disclosed, &approved, action, inputs.into_iter());

    let permits =
        |mode| action != ConsentActionKind::Derive || mode == ConsentDerivationMode::Reveal;
    let eligible = |label| {
        (label == approved[0] && permits(first_mode))
            || (label == approved[1] && permits(second_mode))
    };
    let expected = match (action, disclosed) {
        (ConsentActionKind::QualifiedSignature | ConsentActionKind::QualifiedSeal, _) => false,
        (_, []) => true,
        (_, [only]) => eligible(*only),
        (_, [first, second]) => first != second && eligible(*first) && eligible(*second),
        _ => false,
    };
    assert_eq!(result.is_ok(), expected);
    if let Err(error) = result {
        assert_eq!(error.reason, ConsentErrorReason::FinalDisclosureOutOfScope);
    }
    kani::cover!(action == ConsentActionKind::Disclose && count == 2 && result.is_ok());
    kani::cover!(
        action == ConsentActionKind::Derive
            && count == 1
            && first_mode == ConsentDerivationMode::Reveal
            && disclosed.first() == approved.first()
            && result.is_ok()
    );
    kani::cover!(
        action == ConsentActionKind::Derive
            && count == 1
            && first_mode != ConsentDerivationMode::Reveal
            && disclosed.first() == approved.first()
            && result.is_err()
    );
    kani::cover!(
        action == ConsentActionKind::Disclose && disclosed == [approved[0]; 2] && result.is_err()
    );
    kani::cover!(action == ConsentActionKind::QualifiedSignature && count == 0 && result.is_err());
    kani::cover!(
        action == ConsentActionKind::QualifiedSeal
            && count == 1
            && disclosed.first() == approved.first()
            && result.is_err()
    );
}

#[kani::proof]
#[kani::unwind(4)]
fn final_disclosure_bounds_scope_before_evaluating_attributes() {
    const OVERSIZED: usize = MAX_CONSENT_SCOPE_ATTRIBUTES + 1;
    let disclosed = [0u8; OVERSIZED];
    let result = validate_disclosed_scope(
        &disclosed,
        &[0],
        ConsentActionKind::Disclose,
        core::iter::empty(),
    );
    assert!(matches!(result, Err(error) if error.reason == ConsentErrorReason::ScopeTooLarge));
}

fn arbitrary_action() -> ConsentActionKind {
    match (kani::any::<bool>(), kani::any::<bool>()) {
        (false, false) => ConsentActionKind::Disclose,
        (false, true) => ConsentActionKind::Derive,
        (true, false) => ConsentActionKind::QualifiedSignature,
        (true, true) => ConsentActionKind::QualifiedSeal,
    }
}

fn arbitrary_derivation_mode() -> ConsentDerivationMode {
    let choice = kani::any_where(|&choice: &u8| choice < 7);
    match choice {
        0 => ConsentDerivationMode::Hidden,
        1 => ConsentDerivationMode::Reveal,
        2 => ConsentDerivationMode::Eq,
        3 => ConsentDerivationMode::Gte,
        4 => ConsentDerivationMode::Lte,
        5 => ConsentDerivationMode::Range,
        _ => ConsentDerivationMode::MemberOfSet,
    }
}
