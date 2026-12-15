// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected current-grant transactions for a host-selected Wallet Instance.

use reallyme_wallet_lifecycle::WalletLifecycleRecord;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Typed errors originating at the protected consent-grant boundary.
pub type WalletConsentGrantResult<T> = Result<T, WalletConsentGrantError>;

/// A current-grant failure without identifying data or storage details.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("wallet consent grant operation failed")]
pub struct WalletConsentGrantError {
    /// Stable generated reason.
    pub reason: pb::WalletConsentGrantErrorReason,
}

impl From<pb::WalletConsentGrantErrorReason> for WalletConsentGrantError {
    fn from(reason: pb::WalletConsentGrantErrorReason) -> Self {
        Self { reason }
    }
}

/// Exact purpose of the store transaction. A holder approval belongs to the
/// selected Wallet Instance, actor, and create request.
pub enum WalletConsentGrantAccess<'a> {
    /// Validate fresh holder approval for the complete generated create request.
    Create(&'a pb::CreateWalletConsentGrantRequest),
    /// Authorize enumeration in the current principal's scope.
    List,
    /// Authorize withdrawal of the exact grant at its expected revision.
    Withdraw(&'a pb::WithdrawWalletConsentGrantRequest),
    /// Check an existing grant as an additional condition of live use.
    Use {
        /// Exact grant identifier.
        grant_id: &'a [u8; 32],
        /// Current transaction's exact authenticated terms.
        terms: &'a pb::WalletConsentGrantTerms,
    },
}

/// Authenticated Wallet Instance, durable holder scope and current authorization.
#[derive(ZeroizeOnDrop)]
pub struct WalletConsentGrantAuthorization {
    /// Wallet Instance resolved from protected host context.
    pub wallet_instance_id: NonEmptyIdentifier,
    /// Stable holder scope independently derived by the host.
    pub holder_scope_sha256: [u8; 32],
    /// Current query authorization including its grant generation. Rotate it
    /// when the authorized principal or its applicable permission changes.
    pub authorization_scope_sha256: [u8; 32],
    /// Trusted absolute time of this protected snapshot.
    pub observed_at: UnixTimestamp,
}

/// Protected page selected by the store under the authenticated grant scope.
pub struct WalletConsentGrantStoragePage {
    /// At most the requested number of records in ascending grant ID order.
    pub records: Vec<pb::WalletConsentGrantRecord>,
    /// Authenticated continuation, empty at the end of the original snapshot.
    pub next_cursor: Zeroizing<Vec<u8>>,
}

/// Operations available within a protected consent-grant transaction.
pub trait WalletConsentGrantTransaction {
    /// Read the authenticated lifecycle for this exact bound Wallet Instance.
    fn wallet_lifecycle(&mut self) -> WalletConsentGrantResult<WalletLifecycleRecord>;

    /// Authorize the current principal independently of submitted identifiers.
    /// For creation, authenticate fresh approval of the exact grant and the
    /// authenticated policy/transaction context. A historical consent receipt
    /// cannot authorize creating a grant. This method holds the live authority.
    fn authorize(
        &mut self,
        access: WalletConsentGrantAccess<'_>,
    ) -> WalletConsentGrantResult<WalletConsentGrantAuthorization>;

    /// Load a single record under the exact protected holder and Wallet Instance.
    fn read_grant(
        &mut self,
        authority: &WalletConsentGrantAuthorization,
        grant_id: &[u8],
    ) -> WalletConsentGrantResult<Option<pb::WalletConsentGrantRecord>>;

    /// Stage creation only if the protected scoped identifier is unused.
    /// Retain retired keys so a replay cannot reintroduce a withdrawn grant.
    fn insert_grant(
        &mut self,
        record: &pb::WalletConsentGrantRecord,
    ) -> WalletConsentGrantResult<()>;

    /// Compare the exact stored revision and protected identity and stage the
    /// replacement. Preserve immutable historical receipt records.
    fn replace_grant(
        &mut self,
        expected: &pb::WalletConsentGrantRecord,
        replacement: &pb::WalletConsentGrantRecord,
    ) -> WalletConsentGrantResult<()>;

    /// Read at most one bounded page before returning records to Wallet. Verify
    /// continuations against the Wallet Instance, holder, current authorization
    /// scope, page size, original protected snapshot and last grant ID. A
    /// changed or expired snapshot must fail with `InvalidCursor`. Apply the
    /// scope before pagination and authenticate every returned record.
    fn list_grants(
        &mut self,
        authority: &WalletConsentGrantAuthorization,
        request: &pb::ListWalletConsentGrantsRequest,
    ) -> WalletConsentGrantResult<WalletConsentGrantStoragePage>;

    /// Return trusted time immediately before a grant-dependent first write.
    /// Recheck the same authorization while excluding concurrent withdrawal.
    /// Management-only stores fail closed when asked to guard a live effect.
    fn recheck_grant_use(
        &mut self,
        _authority: &WalletConsentGrantAuthorization,
    ) -> WalletConsentGrantResult<UnixTimestamp> {
        Err(pb::WalletConsentGrantErrorReason::Unavailable.into())
    }
}

/// Installation-local grant state scoped to the host's selected Wallet Instance.
pub trait WalletConsentGrantStore {
    /// Hold the authenticated actor and lifecycle through read release or the
    /// durable commit. A failed authorization, read or fence discards staged
    /// writes. At creation, recheck the live approval and grant deadline at
    /// commit using trusted time. Protect grant rows, retired keys and replay
    /// state with serializable commits and rollback protection across restarts.
    /// Keep receipts separate.
    /// When used to guard a live operation, hold this fence through first write.
    fn transact_consent_grants<T>(
        &mut self,
        wallet: &NonEmptyIdentifier,
        operation: impl FnOnce(&mut dyn WalletConsentGrantTransaction) -> WalletConsentGrantResult<T>,
    ) -> WalletConsentGrantResult<T>;
}
