// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected storage contracts for credential refresh and renewal.

#[path = "credential_refresh.rs"]
mod refresh;
#[path = "credential_renewal.rs"]
mod renewal;

pub use refresh::{
    WalletCredentialRefreshStore, WalletCredentialRefreshTransaction, WalletCredentialRefreshWrite,
};
pub use renewal::{
    WalletCredentialRenewalStore, WalletCredentialRenewalTransaction, WalletCredentialRenewalWrite,
};
