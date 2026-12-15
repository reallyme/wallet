// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A fixed window for querying known issuer-authenticated credential expiry.

use crate::{UnixTimestamp, WalletTypesError, WalletTypesErrorReason};
use zeroize::Zeroize;

/// Absolute expiry bounds shared by the inventory runtime and protected store.
#[derive(Clone, Copy, PartialEq, Eq, Zeroize)]
pub struct CredentialInventoryExpiryWindow {
    from_inclusive: UnixTimestamp,
    before_exclusive: UnixTimestamp,
}

impl CredentialInventoryExpiryWindow {
    /// Require an increasing, nonempty window with a fixed exclusive end.
    pub fn new(
        from_inclusive: UnixTimestamp,
        before_exclusive: UnixTimestamp,
    ) -> Result<Self, WalletTypesError> {
        if from_inclusive >= before_exclusive {
            return Err(WalletTypesError::new(
                WalletTypesErrorReason::TimestampOutOfRange,
            ));
        }
        Ok(Self {
            from_inclusive,
            before_exclusive,
        })
    }

    /// Read the inclusive lower and exclusive upper bound.
    #[must_use]
    pub const fn bounds(self) -> (UnixTimestamp, UnixTimestamp) {
        (self.from_inclusive, self.before_exclusive)
    }

    /// Match only a known deadline within the half-open window.
    #[must_use]
    pub fn contains(self, expiry: UnixTimestamp) -> bool {
        self.from_inclusive <= expiry && expiry < self.before_exclusive
    }
}
