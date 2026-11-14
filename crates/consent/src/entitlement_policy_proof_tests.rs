// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the entitlement policy used by consent preparation.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{
    can_keep_scope, keep_registered, registration_decision, ConsentErrorReason,
    DisclosurePolicyDecision, UnregisteredAttributePolicy,
};
use crate::evaluate::{unregistered_attributes, validate_entitlement_scope};
use crate::MAX_CONSENT_SCOPE_ATTRIBUTES;

#[kani::proof]
#[kani::unwind(4)]
fn preparation_rejects_expired_empty_and_oversized_entitlement_scopes() {
    let seconds =
        || kani::any_where(|&value| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&value));
    let (now, end) = (seconds(), seconds());
    let (Ok(observed), Ok(valid_until)) = (
        UnixTimestamp::from_seconds(now),
        UnixTimestamp::from_seconds(end),
    ) else {
        assert!(false, "invalid proof fixture");
        return;
    };
    let registered: usize = kani::any();
    let requested: usize = kani::any();
    let result = validate_entitlement_scope(observed, valid_until, registered, requested);
    let expected = if now >= end {
        Some(ConsentErrorReason::EntitlementExpired)
    } else if requested == 0 {
        Some(ConsentErrorReason::EmptyRequestedScope)
    } else if registered.max(requested) > MAX_CONSENT_SCOPE_ATTRIBUTES {
        Some(ConsentErrorReason::ScopeTooLarge)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected);
    kani::cover!(now == end && expected == Some(ConsentErrorReason::EntitlementExpired));
    kani::cover!(requested == MAX_CONSENT_SCOPE_ATTRIBUTES && result.is_ok());
}

#[kani::proof]
#[kani::unwind(5)]
fn preparation_enforces_registration_and_preserves_warning() {
    use DisclosurePolicyDecision::{Allowed, AllowedWithUnregisteredRequest};
    use UnregisteredAttributePolicy::{RegisteredOnly, RejectRequest, WarnAndAllowAll};

    let has_unregistered: bool = kani::any();
    let policy = if kani::any() {
        RejectRequest
    } else if kani::any() {
        RegisteredOnly
    } else {
        WarnAndAllowAll
    };
    let result = registration_decision(policy, has_unregistered);
    let expected = match (has_unregistered, policy) {
        (false, _) => Ok(Allowed),
        (true, RejectRequest) => Err(ConsentErrorReason::AttributeNotAuthorized),
        (true, RegisteredOnly | WarnAndAllowAll) => Ok(AllowedWithUnregisteredRequest),
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(has_unregistered && policy == RegisteredOnly && result.is_ok());
    kani::cover!(has_unregistered && policy == WarnAndAllowAll && result.is_ok());
    kani::cover!(has_unregistered && policy == RejectRequest && result.is_err());
}

#[kani::proof]
#[kani::unwind(5)]
fn registered_only_keeps_registered_labels_and_preserves_derivations() {
    let registered: [u8; 1] = kani::any();
    let requested: [u8; 1] = kani::any();
    assert_eq!(
        unregistered_attributes(&registered, &requested)
            .next()
            .is_some(),
        registered[0] != requested[0]
    );

    let unregistered = [1];
    let scope: [u8; 2] = kani::any();
    let binds_derivation: bool = kani::any();
    let first_retained = scope[0] != 1;
    let second_retained = scope[1] != 1;
    let eligible = can_keep_scope(&scope, &unregistered, binds_derivation);
    assert_eq!(keep_registered(&scope[0], &unregistered), first_retained);
    assert_eq!(keep_registered(&scope[1], &unregistered), second_retained);
    if binds_derivation {
        assert_eq!(eligible, first_retained && second_retained);
    } else {
        assert_eq!(eligible, first_retained || second_retained);
    }
    assert!(!can_keep_scope(&[], &unregistered, binds_derivation));
    kani::cover!(first_retained && !second_retained && !binds_derivation && eligible);
    kani::cover!(first_retained && !second_retained && binds_derivation && !eligible);
    kani::cover!(!first_retained && !second_retained && !eligible);
}
