// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the key identity checks used to restore Wallet Unit Attestations.

use super::{require_key_handle, require_key_thumbprint};
use crate::AttestationErrorReason;

#[kani::proof]
#[kani::unwind(34)]
fn wallet_unit_attestation_requires_the_expected_handle_and_thumbprint() {
    let (expected_handle, observed_handle): (u8, u8) = kani::any();
    let expected_thumbprint: [u8; 32] = kani::any();
    let observed_thumbprint: [u8; 32] = kani::any();

    let result = require_key_handle(&expected_handle, &observed_handle)
        .and_then(|()| require_key_thumbprint(&expected_thumbprint, &observed_thumbprint));

    let same_handle = expected_handle == observed_handle;
    let same_key = expected_thumbprint == observed_thumbprint;
    assert_eq!(
        result.err().map(|error| error.reason),
        (!(same_handle && same_key)).then_some(AttestationErrorReason::ProviderBindingMismatch)
    );
    kani::cover!(same_handle && same_key && result.is_ok());
    kani::cover!(!same_handle && same_key && result.is_err());
    kani::cover!(same_handle && !same_key && result.is_err());
}
