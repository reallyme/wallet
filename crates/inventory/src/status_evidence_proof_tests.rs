// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the source binding and time policy used before inventory status changes.

use reallyme_wallet_types::{CredentialStatus, UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{validate_status_observation, validate_status_target, StatusSource};
use crate::InventoryErrorReason;

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&t| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&t));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
#[kani::unwind(34)]
fn status_evidence_requires_exact_credential_issuer_list_and_index() {
    let (id, other_id): (u8, u8) = kani::any();
    let reference_present: bool = kani::any();
    let (issuer, other_issuer): (u8, u8) = kani::any();
    let (list, other_list): ([u8; 32], [u8; 32]) = kani::any();
    let (index, other_index): (u64, u64) = kani::any();
    let result = validate_status_target(
        &id,
        &other_id,
        reference_present.then_some(StatusSource {
            issuer: &issuer,
            list_id: &list,
            index,
        }),
        StatusSource {
            issuer: &other_issuer,
            list_id: &other_list,
            index: other_index,
        },
    );
    let exact_issuer = issuer == other_issuer;
    let exact_list = list == other_list;
    let exact_index = index == other_index;
    let exact_source = exact_issuer && exact_list && exact_index;
    let expected = if id != other_id {
        Some(InventoryErrorReason::CredentialMismatch)
    } else if !reference_present || !exact_source {
        Some(InventoryErrorReason::InvalidStatusEvidence)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected);
    kani::cover!(id != other_id && reference_present && exact_source);
    kani::cover!(id == other_id && !reference_present && exact_source);
    kani::cover!(id == other_id && reference_present && exact_source);
    kani::cover!(id == other_id && reference_present && !exact_issuer && exact_list && exact_index);
    kani::cover!(id == other_id && reference_present && exact_issuer && !exact_list && exact_index);
    kani::cover!(id == other_id && reference_present && exact_issuer && exact_list && !exact_index);
}

#[kani::proof]
fn status_observation_rejects_rollback_staleness_and_remote_deletion() {
    let (issued, checked, expiry, now) = (timestamp(), timestamp(), timestamp(), timestamp());
    let has_watermark: bool = kani::any();
    let watermark = has_watermark.then(timestamp);
    let (current, observed): (CredentialStatus, CredentialStatus) = kani::any();
    let result =
        validate_status_observation(current, observed, watermark, issued, checked, expiry, now);
    let valid_window = issued < expiry && (issued..=now).contains(&checked) && now <= expiry;
    let rolled_back = watermark > Some(issued);
    let expected = if rolled_back {
        Some(InventoryErrorReason::InvalidStatusEvidence)
    } else if !valid_window {
        Some(InventoryErrorReason::StaleStatusEvidence)
    } else if observed == CredentialStatus::Deleted {
        Some(InventoryErrorReason::InvalidStatusEvidence)
    } else if current == CredentialStatus::Deleted {
        Some(InventoryErrorReason::CredentialDeleted)
    } else {
        None
    };
    assert_eq!(result.err().map(|error| error.reason), expected);
    kani::cover!(valid_window && rolled_back);
    kani::cover!(issued <= checked && checked <= expiry && expiry < now && !rolled_back);
    kani::cover!(checked == now && now == expiry && result.is_ok());
    kani::cover!(
        valid_window
            && !rolled_back
            && current == CredentialStatus::Deleted
            && observed == CredentialStatus::Active
            && result.is_err()
    );
}
