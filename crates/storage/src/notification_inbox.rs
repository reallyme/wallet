// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected transaction boundary for a Wallet Unit notification inbox.

use reallyme_wallet_lifecycle::WalletLifecycleRecord;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::WalletNotificationErrorReason;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Operation being authorized in the protected store.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WalletNotificationAccess {
    /// Enable the holder's subscription.
    Subscribe,
    /// Disable the holder's subscription.
    Unsubscribe,
    /// Read pending notifications.
    List,
    /// Acknowledge an observed notification.
    Acknowledge,
    /// Record an event from the configured producer for this inbox.
    Deliver,
}

/// Privacy-safe failure from a Wallet notification operation.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("wallet notification operation failed")]
pub struct WalletNotificationError {
    /// Stable Wallet notification reason.
    pub reason: WalletNotificationErrorReason,
}

impl From<WalletNotificationErrorReason> for WalletNotificationError {
    fn from(reason: WalletNotificationErrorReason) -> Self {
        Self { reason }
    }
}

/// Result within the protected notification boundary.
pub type WalletNotificationResult<T> = Result<T, WalletNotificationError>;

/// Stable holder binding and observation time from a live protected grant.
#[derive(ZeroizeOnDrop)]
pub struct WalletNotificationAuthority {
    /// Host-selected Wallet Unit.
    pub wallet_instance_id: NonEmptyIdentifier,
    /// Stable, independently derived holder scope.
    pub holder_scope_sha256: [u8; 32],
    /// Trusted observation time held with the current grant.
    pub observed_at: UnixTimestamp,
}

/// Operations within one authorized, serializable inbox snapshot.
pub trait WalletNotificationTransaction {
    /// Authenticate the actor and Wallet Unit for the requested access.
    /// Delivery requires a trusted producer bound to this holder's inbox.
    fn authorize(&mut self) -> WalletNotificationResult<WalletNotificationAuthority>;

    /// Read the exact Wallet Unit lifecycle from the same protected snapshot.
    fn wallet_lifecycle(&mut self) -> WalletNotificationResult<WalletLifecycleRecord>;

    /// Return authenticated presence or absence within the authorized scope.
    fn read_inbox(&mut self) -> WalletNotificationResult<Option<Zeroizing<Vec<u8>>>>;

    /// Stage the validated canonical replacement in the same transaction.
    /// A failed write or authority check must discard every staged effect.
    fn write_inbox(&mut self, wire: &[u8]) -> WalletNotificationResult<()>;
}

/// Installation-local inbox storage bound to current Wallet and actor authority.
pub trait WalletNotificationStore {
    /// Serialize concurrent inbox operations, authenticate records and absence,
    /// and hold the applicable grant through durable commit or result release.
    /// Reject rolled-back, substituted or cross-scope state, including after
    /// reopening. A failed operation must discard any staged writes.
    fn transact_notifications<T>(
        &mut self,
        wallet: &NonEmptyIdentifier,
        access: WalletNotificationAccess,
        operation: impl FnOnce(&mut dyn WalletNotificationTransaction) -> WalletNotificationResult<T>,
    ) -> WalletNotificationResult<T>;
}
