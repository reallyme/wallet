// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded proofs for consent freshness, holder approval and claim failures.

use reallyme_wallet_storage::ConsentCaptureStoreError;
use reallyme_wallet_types::{
    ConsentDecision, DisclosurePolicyDecision as Policy, UnixTimestamp, WalletTypesError,
    MAX_SAFE_UNIX_TIMESTAMP_SECONDS,
};

use super::{
    capture_store_error,
    validate_capture::{ensure_capture_approved, validate_capture_time},
    ConsentCaptureStoreErrorReason as StoreReason, ConsentErrorReason, RegistrationFreshness,
};

fn arbitrary_time() -> Result<UnixTimestamp, WalletTypesError> {
    let seconds =
        kani::any_where(|&seconds| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&seconds));
    UnixTimestamp::from_seconds(seconds)
}

#[kani::proof]
#[kani::unwind(4)]
fn consent_capture_requires_current_authority() {
    assert!(check_capture_time().is_ok(), "invalid proof fixture");
}

fn check_capture_time() -> Result<(), WalletTypesError> {
    let now = arbitrary_time()?;
    let created_at = arbitrary_time()?;
    let captured_at = arbitrary_time()?;
    let entitlement_end = arbitrary_time()?;
    let request_end = kani::any::<bool>().then(arbitrary_time).transpose()?;
    let registration = RegistrationFreshness {
        validated_at: arbitrary_time()?,
        fresh_until: arbitrary_time()?,
    };
    let registration_required: bool = kani::any();
    let registration = registration_required.then_some(&registration);
    let result = validate_capture_time(
        now,
        created_at,
        captured_at,
        entitlement_end,
        request_end,
        registration,
    );
    // The earliest applicable end is exclusive. A registration also sets the
    // earliest time at which this authorization can be used.
    let end = entitlement_end
        .min(request_end.unwrap_or(entitlement_end))
        .min(registration.map_or(entitlement_end, |times| times.fresh_until));
    let start = registration.map_or(created_at, |times| created_at.max(times.validated_at));
    assert_eq!(
        result.is_ok(),
        captured_at == now && start <= now && now < end
    );
    kani::cover!(registration_required && request_end.is_some() && result.is_ok());
    kani::cover!(now == end && captured_at == now && start <= now && result.is_err());
    kani::cover!(now < start && now < end && captured_at == now && result.is_err());
    Ok(())
}

#[kani::proof]
#[kani::unwind(4)]
fn consent_capture_requires_approval_and_maps_replay_failure() {
    let policy = if kani::any() {
        Policy::Denied
    } else if kani::any() {
        Policy::Allowed
    } else {
        Policy::AllowedWithUnregisteredRequest
    };
    let decision = if kani::any() {
        ConsentDecision::Approved
    } else {
        ConsentDecision::Rejected
    };
    let result = ensure_capture_approved(policy, decision);
    assert_eq!(
        result.is_ok(),
        policy != Policy::Denied && decision == ConsentDecision::Approved
    );
    kani::cover!(policy == Policy::AllowedWithUnregisteredRequest && result.is_ok());
    kani::cover!(
        policy == Policy::Allowed && decision == ConsentDecision::Rejected && result.is_err()
    );

    let reason = if kani::any() {
        StoreReason::AlreadyClaimed
    } else if kani::any() {
        StoreReason::Unavailable
    } else {
        StoreReason::ReceiptUnsupported
    };
    let mapped = capture_store_error(ConsentCaptureStoreError::new(reason)).reason;
    assert!(matches!(
        (reason, mapped),
        (
            StoreReason::AlreadyClaimed,
            ConsentErrorReason::CaptureAlreadyUsed
        ) | (
            StoreReason::Unavailable | StoreReason::ReceiptUnsupported,
            ConsentErrorReason::CaptureStoreUnavailable
        )
    ));
}
