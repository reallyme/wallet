// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check receipt metadata and use of each proof key once in an issuance response.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{validate_import_binding, FlowErrorReason, HolderKeyUse};

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&t| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&t));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
fn import_requires_matching_issuer_holder_key_and_receipt_time() {
    let expected_issuer: u8 = kani::any();
    let receipt_issuer: u8 = kani::any();
    let expected_key: u8 = kani::any();
    let receipt_key: Option<u8> = kani::any();
    let already_consumed: bool = kani::any();
    let mut key_use = if already_consumed {
        HolderKeyUse::Consumed
    } else {
        HolderKeyUse::Available
    };
    let (expected_time, receipt_time) = (timestamp(), timestamp());

    // The production map supplies this entry only for an exact key lookup.
    let exact_key = receipt_key == Some(expected_key);
    let result = validate_import_binding(
        &receipt_issuer,
        &expected_issuer,
        receipt_time,
        expected_time,
        exact_key.then_some(&mut key_use),
    );
    let exact_issuer = receipt_issuer == expected_issuer;
    let exact_time = receipt_time == expected_time;
    let accepted = exact_issuer && exact_key && exact_time && !already_consumed;
    assert_eq!(
        result.err().map(|error| error.reason),
        (!accepted).then_some(FlowErrorReason::InvalidCredentialReceipt)
    );
    assert_eq!(
        key_use == HolderKeyUse::Consumed,
        already_consumed || accepted
    );

    kani::cover!(accepted);
    kani::cover!(!exact_issuer && exact_key && exact_time && !already_consumed);
    kani::cover!(exact_issuer && receipt_key.is_none() && exact_time);
    kani::cover!(exact_issuer && receipt_key.is_some() && !exact_key && exact_time);
    kani::cover!(exact_issuer && exact_key && !exact_time && !already_consumed);
    kani::cover!(exact_issuer && exact_key && exact_time && already_consumed);
}

#[kani::proof]
fn import_uses_each_expected_holder_key_at_most_once() {
    let issuer: u8 = kani::any();
    let at = timestamp();
    let mut first = HolderKeyUse::Available;
    let mut second = HolderKeyUse::Available;
    let first_match = validate_import_binding(&issuer, &issuer, at, at, Some(&mut first));
    assert!(first_match.is_ok());

    let use_same_key: bool = kani::any();
    let key_use = if use_same_key {
        &mut first
    } else {
        &mut second
    };
    let next_match = validate_import_binding(&issuer, &issuer, at, at, Some(key_use));
    assert_eq!(next_match.is_ok(), !use_same_key);
    assert!(first == HolderKeyUse::Consumed);
    assert_eq!(second == HolderKeyUse::Consumed, !use_same_key);
    kani::cover!(use_same_key && next_match.is_err());
    kani::cover!(!use_same_key && next_match.is_ok());
}
