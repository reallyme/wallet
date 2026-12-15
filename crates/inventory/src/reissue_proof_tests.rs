// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{require_reissuable_status, CredentialStatus};

#[kani::proof]
fn reissuance_requires_an_active_predecessor_with_a_distinct_successor() {
    let (current, observed): (CredentialStatus, CredentialStatus) = kani::any();
    let same_identity: bool = kani::any();
    let allowed = require_reissuable_status(current, observed, same_identity).is_ok();
    assert_eq!(
        allowed,
        current == CredentialStatus::Active
            && observed == CredentialStatus::Active
            && !same_identity
    );
    kani::cover!(allowed);
    kani::cover!(
        current == CredentialStatus::Deleted
            && observed == CredentialStatus::Active
            && !same_identity
    );
    kani::cover!(
        current == CredentialStatus::Active
            && observed == CredentialStatus::Active
            && same_identity
    );
}
