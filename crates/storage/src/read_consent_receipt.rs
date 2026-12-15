// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected, Wallet Unit-scoped access to captured consent evidence.

use reallyme_wallet_lifecycle::WalletLifecycleRecord;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{ConsentReceipt, ConsentReceiptLookup, NonEmptyIdentifier};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

/// Typed result at the protected consent receipt read boundary.
pub type ConsentReceiptReadResult<T> = Result<T, ConsentReceiptReadError>;

/// A receipt read failure without identifying data or provider error text.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("wallet consent receipt read failed: {reason}")]
pub struct ConsentReceiptReadError {
    /// Stable failure classification.
    pub reason: ConsentReceiptReadErrorReason,
}

/// Reasons for refusing a scoped consent receipt read.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ConsentReceiptReadErrorReason {
    /// The lookup could not be decoded or validated.
    #[error("invalid_request")]
    InvalidRequest,
    /// Current principal or lifecycle policy forbids inspection.
    #[error("denied")]
    Denied,
    /// No authenticated receipt exists for the authorized lookup.
    #[error("not_found")]
    NotFound,
    /// The protected row does not bind to the selected Wallet Unit and request.
    #[error("binding_mismatch")]
    BindingMismatch,
    /// The adapter could not establish a protected and authorized read.
    #[error("unavailable")]
    Unavailable,
}

impl From<ConsentReceiptReadErrorReason> for ConsentReceiptReadError {
    fn from(reason: ConsentReceiptReadErrorReason) -> Self {
        Self { reason }
    }
}

impl From<ConsentReceiptReadErrorReason> for pb::ConsentReceiptReadErrorReason {
    fn from(reason: ConsentReceiptReadErrorReason) -> Self {
        match reason {
            ConsentReceiptReadErrorReason::InvalidRequest => Self::InvalidRequest,
            ConsentReceiptReadErrorReason::Denied => Self::Denied,
            ConsentReceiptReadErrorReason::NotFound => Self::NotFound,
            ConsentReceiptReadErrorReason::BindingMismatch => Self::BindingMismatch,
            ConsentReceiptReadErrorReason::Unavailable => Self::Unavailable,
        }
    }
}

/// Receipt and authenticated coordinates established by the protected store.
#[derive(ZeroizeOnDrop)]
pub struct AuthenticatedConsentReceipt {
    /// Wallet Unit authenticated by the record's protection binding.
    pub wallet_instance_id: NonEmptyIdentifier,
    /// Claim namespace authenticated by the lookup and protection binding.
    pub claim_namespace: NonEmptyIdentifier,
    /// Historical evidence decoded from the protected record.
    pub receipt: ConsentReceipt,
}

/// Reads available inside one protected Wallet Unit snapshot.
pub trait WalletConsentReceiptReadTransaction {
    /// Load the current authenticated lifecycle for the bound Wallet Unit.
    fn wallet_lifecycle(&mut self) -> ConsentReceiptReadResult<WalletLifecycleRecord>;

    /// Authorize the current principal to inspect this exact receipt binding.
    /// An open session, a captured approval or the lookup coordinates alone
    /// cannot confer this authority. Use trusted time for any expiry checks.
    /// Return `Denied` on refusal.
    fn authorize_receipt_read(&mut self) -> ConsentReceiptReadResult<()>;

    /// Read at most the single receipt bound to the transaction's lookup.
    /// Authenticate its contents, Wallet Unit and claim namespace. Integrity,
    /// protection and storage failures must not appear as an absent receipt.
    fn read_receipt(&mut self) -> ConsentReceiptReadResult<Option<AuthenticatedConsentReceipt>>;
}

/// Optional protected read capability for an installation-local receipt store.
pub trait WalletConsentReceiptReadStore {
    /// Bind the operation to the selected Wallet Unit and exact lookup.
    /// Keep read authorization, lifecycle and protected record selection in
    /// one consistent read boundary. Validate them through result release.
    /// Refuse a changed or unavailable authority or storage snapshot even if
    /// the callback has already produced a result.
    fn transact_receipt_read<T>(
        &mut self,
        wallet: &NonEmptyIdentifier,
        lookup: &ConsentReceiptLookup,
        read: impl FnOnce(&mut dyn WalletConsentReceiptReadTransaction) -> ConsentReceiptReadResult<T>,
    ) -> ConsentReceiptReadResult<T>;
}
