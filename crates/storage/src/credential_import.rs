// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Conditional durability boundary for a verified credential and its replay.

use reallyme_wallet_lifecycle::WalletLifecycleRecord;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES;
use reallyme_wallet_types::{
    CredentialRecord, KeyHandleId, NonEmptyIdentifier, RecordRevision, UnixTimestamp,
};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    CredentialInventoryStorageProfile, OperationIdempotencyKey, OperationRequestDigest,
    OperationReservation,
};

/// Fixed, privacy-safe failures from the atomic import storage capability.
/// This non-serialized domain projection excludes the generated unspecified
/// sentinel. Exhaustive conversions retain the canonical Protobuf reason codes.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum WalletImportStorageErrorReason {
    /// The prepared import or commit bounds were invalid.
    #[error("invalid_import_request")]
    InvalidRequest,
    /// Current wallet or holder authority does not permit this import.
    #[error("import_denied")]
    Denied,
    /// The commit clock rolled back or reached the exclusive deadline.
    #[error("import_authorization_expired")]
    AuthorizationExpired,
    /// The credential or exact operation reservation conflicts.
    #[error("import_conflict")]
    Conflict,
    /// The provider could not establish an authorized durable commit.
    #[error("import_store_unavailable")]
    Unavailable,
}

impl From<WalletImportStorageErrorReason> for pb::WalletImportStorageErrorReason {
    fn from(reason: WalletImportStorageErrorReason) -> Self {
        match reason {
            WalletImportStorageErrorReason::InvalidRequest => Self::InvalidRequest,
            WalletImportStorageErrorReason::Denied => Self::Denied,
            WalletImportStorageErrorReason::AuthorizationExpired => Self::AuthorizationExpired,
            WalletImportStorageErrorReason::Conflict => Self::Conflict,
            WalletImportStorageErrorReason::Unavailable => Self::Unavailable,
        }
    }
}

impl TryFrom<pb::WalletImportStorageErrorReason> for WalletImportStorageErrorReason {
    type Error = Self;

    fn try_from(reason: pb::WalletImportStorageErrorReason) -> Result<Self, Self::Error> {
        match reason {
            pb::WalletImportStorageErrorReason::Unspecified => Err(Self::InvalidRequest),
            pb::WalletImportStorageErrorReason::InvalidRequest => Ok(Self::InvalidRequest),
            pb::WalletImportStorageErrorReason::Denied => Ok(Self::Denied),
            pb::WalletImportStorageErrorReason::AuthorizationExpired => {
                Ok(Self::AuthorizationExpired)
            }
            pb::WalletImportStorageErrorReason::Conflict => Ok(Self::Conflict),
            pb::WalletImportStorageErrorReason::Unavailable => Ok(Self::Unavailable),
        }
    }
}

/// Last checked trusted time and the exclusive limit for committing an import.
/// This in-process guard is not serialized authorization evidence.
#[derive(Clone, Copy)]
pub struct WalletImportCommitWindow {
    checked_at: UnixTimestamp,
    expires_at: UnixTimestamp,
}

impl WalletImportCommitWindow {
    /// Use the earliest expiry of the verified receipt and current holder scope.
    /// The coordinator must also retain the runtime's verification-age bound.
    pub fn new(
        checked_at: UnixTimestamp,
        expires_at: UnixTimestamp,
    ) -> Result<Self, WalletImportStorageErrorReason> {
        if expires_at <= checked_at {
            return Err(WalletImportStorageErrorReason::InvalidRequest);
        }
        Ok(Self {
            checked_at,
            expires_at,
        })
    }

    /// Recheck an independent trusted clock at the engine's commit decision.
    /// Equality with the expiry is already too late; rollback also vetoes commit.
    pub fn validate_at(self, now: UnixTimestamp) -> Result<(), WalletImportStorageErrorReason> {
        if now < self.checked_at || now >= self.expires_at {
            return Err(WalletImportStorageErrorReason::AuthorizationExpired);
        }
        Ok(())
    }
}

/// Bounded generated-message acknowledgment held until the transaction commits.
/// The bytes remain encoded in the invoking provider's authoritative Protobuf
/// response contract. This owner adds no serialized record or receipt format.
pub struct WalletImportCommitDecision {
    window: WalletImportCommitWindow,
    response: Zeroizing<Vec<u8>>,
}

// The only privacy-bearing field is owned by Zeroizing, including when a
// transaction aborts or a prepared acknowledgment is never returned.
impl ZeroizeOnDrop for WalletImportCommitDecision {}

impl WalletImportCommitDecision {
    /// Retain an acknowledgment encoded with the provider's bounded codec.
    pub fn new(
        window: WalletImportCommitWindow,
        response: Zeroizing<Vec<u8>>,
    ) -> Result<Self, WalletImportStorageErrorReason> {
        if response.is_empty() || response.len() > MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES {
            return Err(WalletImportStorageErrorReason::InvalidRequest);
        }
        Ok(Self { window, response })
    }

    /// Return the time guard for the storage engine's final commit hook.
    #[must_use]
    pub const fn window(&self) -> WalletImportCommitWindow {
        self.window
    }

    /// Release the acknowledgment only after both staged writes are durable.
    #[must_use]
    pub fn into_response(self) -> Zeroizing<Vec<u8>> {
        self.response
    }
}

/// Domain operations available within one wallet-scoped import transaction.
/// The view exposes neither SQL nor a general database transaction to callers.
pub trait WalletCredentialImportTransaction {
    /// Read an independent clock while the transaction retains its write scope.
    fn trusted_now(&mut self) -> Result<UnixTimestamp, WalletImportStorageErrorReason>;

    /// Read this Wallet Unit's current lifecycle within the same write boundary.
    fn lifecycle(&mut self) -> Result<WalletLifecycleRecord, WalletImportStorageErrorReason>;

    /// Check the host's current principal, key ownership and delegation state.
    /// Return the exclusive expiry of authority over this wallet-scoped handle.
    /// Authority changes must serialize against this transaction's commit.
    fn authorize_holder_import(
        &mut self,
        holder: &KeyHandleId,
        at: UnixTimestamp,
    ) -> Result<UnixTimestamp, WalletImportStorageErrorReason>;

    /// Require the exact active key, whole-operation digest and reservation.
    /// Completed or conflicting reservations must not authorize another insert.
    fn require_reservation(
        &mut self,
        key: &OperationIdempotencyKey,
        digest: &OperationRequestDigest,
        reservation: &OperationReservation,
    ) -> Result<(), WalletImportStorageErrorReason>;

    /// Stage the full canonical record without replacing an existing record.
    /// Use the same selected inventory and schema as ordinary inventory reads.
    fn insert_credential(
        &mut self,
        record: &CredentialRecord,
    ) -> Result<RecordRevision, WalletImportStorageErrorReason>;

    /// Stage the bounded canonical Wallet `OperationReplayRecord` success.
    /// Bind its request digest and imported identifier to the reserved operation.
    /// Bind its committed revision to the value returned by the original insert.
    /// A later `OperationJournal::commit_operation` must acknowledge identical
    /// terminal bytes and reject any replacement, including after restart.
    fn complete_reservation(
        &mut self,
        reservation: &OperationReservation,
        canonical_outcome: &[u8],
    ) -> Result<(), WalletImportStorageErrorReason>;
}

/// One durability boundary for an authenticated full record and exact replay.
///
/// Bind this capability to the same Wallet Unit, selected full-record inventory,
/// journal, lifecycle and holder authority used by the ordinary provider. The
/// callback is invoked by the trusted admission coordinator, after live issuer
/// and holder verification; never route untrusted SDK requests or serialized
/// receipts directly here.
///
/// Keep both writes invisible until the callback succeeds. Revalidate its time
/// window at the storage engine's commit decision using a trusted clock. Any
/// callback, authorization, time or storage error rolls back both writes. Return
/// the acknowledgment only after a durable commit. A lost acknowledgment must
/// leave the original canonical success recoverable by the operation journal.
pub trait WalletCredentialImportStore {
    /// Return the immutable Wallet Unit selected by the owning installer.
    /// The ordinary provider, inventory, lifecycle and journal must come from
    /// that same owner; a matching identifier alone does not prove co-location.
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier;

    /// Return the explicitly selected canonical full-record storage profile.
    /// Installation checks must not enter a transaction or create a journal
    /// reservation merely to discover a missing or incompatible profile.
    fn storage_profile(&self) -> CredentialInventoryStorageProfile;

    /// Execute the narrow import transaction under the configured wallet scope.
    fn import_transaction(
        &mut self,
        wallet: &NonEmptyIdentifier,
        execute: impl FnOnce(
            &mut dyn WalletCredentialImportTransaction,
        )
            -> Result<WalletImportCommitDecision, WalletImportStorageErrorReason>,
    ) -> Result<Zeroizing<Vec<u8>>, WalletImportStorageErrorReason>;
}

/// Reject an incompatible import store before the host reserves an operation.
///
/// These read-only properties describe the installed capability, not portable
/// authorization evidence. The installer must also construct ordinary reads,
/// inventory, journal and lifecycle from the same protected storage owner.
pub fn validate_credential_import_store_binding(
    store: &impl WalletCredentialImportStore,
    wallet: &NonEmptyIdentifier,
) -> Result<(), WalletImportStorageErrorReason> {
    if store.bound_wallet_instance_id() != wallet {
        return Err(WalletImportStorageErrorReason::Denied);
    }
    match store.storage_profile() {
        CredentialInventoryStorageProfile::FullRecordLocalV1 => Ok(()),
        CredentialInventoryStorageProfile::Unspecified => {
            Err(WalletImportStorageErrorReason::InvalidRequest)
        }
    }
}

#[cfg(test)]
#[path = "credential_import_tests.rs"]
mod tests;
