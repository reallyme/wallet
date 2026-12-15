// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the attested Wallet Unit key check shared by submission and restore.

use super::{require_attested_wallet_key, FlowErrorReason};

#[kani::proof]
fn issuance_proof_requires_the_attested_wallet_key() {
    let attested: Option<u8> = kani::any();
    let authenticated: u8 = kani::any();
    let result = require_attested_wallet_key(attested.as_ref(), &authenticated)
        .copied()
        .map_err(|error| error.reason);

    let expected = match attested {
        Some(key) if key == authenticated => Ok(key),
        Some(_) => Err(FlowErrorReason::InvalidOpenId4VciState),
        None => Err(FlowErrorReason::WalletUnitAttestationRequired),
    };
    assert_eq!(result, expected);
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(FlowErrorReason::InvalidOpenId4VciState));
    kani::cover!(result == Err(FlowErrorReason::WalletUnitAttestationRequired));
}
