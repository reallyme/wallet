// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet unit attestation lifecycle.

#[cfg(feature = "native")]
mod check_status;
mod error;
mod model;
mod obtain;
mod rotate;
mod validate;

#[cfg(feature = "native")]
pub use check_status::{
    check_wallet_attestation_status, verify_wallet_attestation_status_publication,
    WalletAttestationStatusError, WalletAttestationStatusErrorReason,
    WalletAttestationStatusPublicationSource, WalletAttestationStatusResult,
    MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES,
};
pub use error::{AttestationError, AttestationErrorReason, AttestationResult};
pub use model::{
    UnverifiedWalletUnitAttestation, VerifiedWalletKeyThumbprint, WalletUnitAttestation,
};
pub use obtain::{
    obtain_wallet_unit_attestation, verify_wallet_unit_attestation,
    verify_wallet_unit_attestation_for_key, WalletUnitAttestationProvider,
    WalletUnitAttestationVerifier,
};
#[cfg(feature = "native")]
pub use reallyme_credential_status::{TokenStatusListFreshnessPolicy, TokenStatusValue};
#[cfg(feature = "native")]
pub use reallyme_openid_oauth::AuthenticatedWalletAttestationStatusReference;
pub use rotate::rotate_wallet_unit_attestation;
pub use validate::validate_wallet_unit_attestation;
