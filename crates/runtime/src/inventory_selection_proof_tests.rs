// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the exact active inventory record required before and after a copy claim.

use reallyme_wallet_types::{CredentialStatus, RecordRevision};

use super::{require_same_credential_revision, validate_active_credential, RuntimeErrorReason};

#[kani::proof]
fn presentation_copy_selection_requires_the_exact_active_credential() {
    let (requested, stored): (u8, u8) = kani::any();
    let status: CredentialStatus = kani::any();
    let inactive = if kani::any() {
        RuntimeErrorReason::CredentialNotActive
    } else {
        RuntimeErrorReason::ClaimedCopyDiscarded
    };
    let archived: bool = kani::any();
    let eligible = status == CredentialStatus::Active && !archived;
    let result = validate_active_credential(&requested, &stored, eligible, inactive);
    let permitted = requested == stored && eligible;
    assert_eq!(
        result.err().map(|error| error.reason),
        (!permitted).then_some(inactive)
    );

    kani::cover!(permitted && inactive == RuntimeErrorReason::ClaimedCopyDiscarded);
    kani::cover!(requested != stored && status == CredentialStatus::Active && result.is_err());
    kani::cover!(requested == stored && status == CredentialStatus::Suspended && result.is_err());
    kani::cover!(requested == stored && status == CredentialStatus::Revoked && result.is_err());
    kani::cover!(requested == stored && status == CredentialStatus::Deleted && result.is_err());
    kani::cover!(
        requested == stored && status == CredentialStatus::Active && archived && result.is_err()
    );
}

#[kani::proof]
fn claimed_copy_requires_the_selected_active_revision() {
    let (requested, observed_id): (u8, u8) = kani::any();
    let observed_status: CredentialStatus = kani::any();
    let archived: bool = kani::any();
    let eligible = observed_status == CredentialStatus::Active && !archived;
    let (selected_revision, observed_revision): (u64, u64) = kani::any();
    let result = validate_active_credential(
        &requested,
        &observed_id,
        eligible,
        RuntimeErrorReason::ClaimedCopyDiscarded,
    )
    .and_then(|()| {
        require_same_credential_revision(
            RecordRevision::new(selected_revision),
            RecordRevision::new(observed_revision),
        )
    });
    let same_active_credential = requested == observed_id && eligible;
    let permitted = same_active_credential && selected_revision == observed_revision;
    assert_eq!(
        result.err().map(|error| error.reason),
        (!permitted).then_some(RuntimeErrorReason::ClaimedCopyDiscarded)
    );
    kani::cover!(
        same_active_credential && selected_revision != observed_revision && result.is_err()
    );
    kani::cover!(permitted && result.is_ok());
}
